//! Reads tables from a small SQLite file, as Pi-hole exports it. Nothing else of SQLite: no journal, no
//! query language, no writing. Written from the description of the format at
//! <https://www.sqlite.org/fileformat2.html>.

use std::collections::HashSet;

/// Largest file. An export has some kilobytes; only the working copy with all blocked names is large.
pub const MAX_DATABASE: usize = 16 << 20;
/// Most rows of one table.
const MAX_ROWS: usize = 200_000;
/// Longest text or record.
const MAX_RECORD: usize = 1 << 20;
/// Deeper trees do not fit into the largest file.
const MAX_DEPTH: usize = 12;

/// A value of a row.
#[derive(Clone, Debug, PartialEq)]
pub enum Cell {
    /// Nothing, or something that no import needs.
    Null,
    /// A whole number.
    Number(i64),
    /// A text.
    Text(String),
}

impl Cell {
    /// The number, if it is one.
    pub fn number(&self) -> Option<i64> {
        if let Cell::Number(number) = self { Some(*number) } else { None }
    }

    /// The text, or nothing.
    pub fn text(&self) -> &str {
        if let Cell::Text(text) = self { text } else { "" }
    }
}

type Each<'e> = dyn FnMut(Option<i64>, &[Cell]) -> Found<()> + 'e;
type Found<T> = Result<T, &'static str>;
const DAMAGED: &str = "the database is damaged";

/// A database in memory.
pub struct Database<'a> {
    bytes: &'a [u8],
    page: usize,
    /// Bytes of a page that contain something.
    usable: usize,
    tables: Vec<Table>,
}

struct Table {
    name: String,
    root: usize,
    /// Names in the order of the records.
    columns: Vec<String>,
    /// The column that is stored as the number of the row.
    row_number: Option<usize>,
}

impl<'a> Database<'a> {
    /// Checks the header and reads which tables there are.
    pub fn open(bytes: &'a [u8]) -> Found<Database<'a>> {
        if bytes.len() > MAX_DATABASE {
            return Err("the database is too large for an export; use the export of Pi-hole and not its working files");
        }
        if !bytes.starts_with(b"SQLite format 3\0") || bytes.len() < 512 {
            return Err("this is no SQLite database");
        }
        let page = match u16::from_be_bytes([bytes[16], bytes[17]]) {
            1 => 65_536,
            size if size >= 512 && size.is_power_of_two() => size.into(),
            _ => return Err(DAMAGED),
        };
        if bytes[18] != 1 || bytes[19] != 1 {
            return Err("the database is in use (WAL mode); use the export of Pi-hole and not its working files");
        }
        if bytes[56..60] != [0, 0, 0, 1] {
            return Err("the database has no UTF-8 texts");
        }
        let usable = page - usize::from(bytes[20]);
        if usable < 480 {
            return Err(DAMAGED);
        }
        let mut database = Database { bytes, page, usable, tables: Vec::new() };
        let mut tables = Vec::new();
        database.walk(1, &mut |_, record| {
            let [kind, name, _, root, sql] = record else { return Err(DAMAGED) };
            if kind.text() == "table"
                && let Some(root) = root.number().and_then(|root| usize::try_from(root).ok())
                && let Some((columns, row_number)) = columns(sql.text())
            {
                tables.push(Table { name: name.text().into(), root, columns, row_number });
            }
            Ok(())
        })?;
        database.tables = tables;
        Ok(database)
    }

    /// Whether there is a table with this name.
    pub fn has(&self, table: &str) -> bool {
        self.tables.iter().any(|known| known.name == table)
    }

    /// These columns of all rows. A column that is missing is `Null` everywhere.
    pub fn rows<const N: usize>(&self, table: &str, wanted: [&str; N]) -> Found<Vec<[Cell; N]>> {
        let table = self.tables.iter().find(|known| known.name == table).ok_or("a table is missing")?;
        let places = wanted.map(|name| table.columns.iter().position(|column| column == name));
        let mut rows = Vec::new();
        self.walk(table.root, &mut |number, record| {
            if rows.len() == MAX_ROWS {
                return Err("a table is too long");
            }
            rows.push(places.map(|place| match place {
                Some(place) if table.row_number == Some(place) => number.map_or(Cell::Null, Cell::Number),
                Some(place) => record.get(place).cloned().unwrap_or(Cell::Null),
                None => Cell::Null,
            }));
            Ok(())
        })?;
        Ok(rows)
    }

    fn walk(&self, root: usize, each: &mut Each) -> Found<()> {
        self.visit(root, 0, &mut HashSet::new(), each)
    }

    /// All records below this page. No page may come twice, or a damaged file would never end.
    fn visit(&self, number: usize, depth: usize, seen: &mut HashSet<usize>, each: &mut Each) -> Found<()> {
        if depth > MAX_DEPTH || !seen.insert(number) {
            return Err(DAMAGED);
        }
        let page = self.page(number)?;
        let head = if number == 1 { 100 } else { 0 };
        let short = |at: usize| page.get(at..at + 2).map(|two| usize::from(u16::from_be_bytes([two[0], two[1]])));
        let long = |at: usize| page.get(at..at + 4)?.try_into().ok().map(|four| u32::from_be_bytes(four) as usize);
        let kind = page[head];
        let (inner, index) = match kind {
            2 => (true, true),
            5 => (true, false),
            10 => (false, true),
            13 => (false, false),
            _ => return Err(DAMAGED),
        };
        let cells = short(head + 3).ok_or(DAMAGED)?;
        for cell in 0..cells {
            let mut at = short(head + if inner { 12 } else { 8 } + 2 * cell).ok_or(DAMAGED)?;
            if inner {
                self.visit(long(at).ok_or(DAMAGED)?, depth + 1, seen, each)?;
                at += 4;
            }
            // The inner pages of a table contain only numbers; those of an index contain records too.
            if inner && !index {
                continue;
            }
            let length = varint(page, &mut at)? as usize;
            let row = if index { None } else { Some(varint(page, &mut at)?) };
            let record = self.record(page, at, length, index, seen)?;
            each(row, &cells_of(&record)?)?;
        }
        if inner {
            self.visit(long(head + 8).ok_or(DAMAGED)?, depth + 1, seen, each)?;
        }
        Ok(())
    }

    fn page(&self, number: usize) -> Found<&'a [u8]> {
        let start = number.checked_sub(1).and_then(|before| before.checked_mul(self.page)).ok_or(DAMAGED)?;
        let page = self.bytes.get(start..).and_then(|rest| rest.get(..self.page)).ok_or(DAMAGED)?;
        Ok(&page[..self.usable])
    }

    /// A record, whose end may be on other pages.
    fn record(&self, page: &[u8], at: usize, length: usize, index: bool, seen: &mut HashSet<usize>) -> Found<Vec<u8>> {
        if length > MAX_RECORD {
            return Err("a record is too long");
        }
        let usable = self.usable;
        let most = if index { (usable - 12) * 64 / 255 - 23 } else { usable - 35 };
        let least = (usable - 12) * 32 / 255 - 23;
        let here = if length <= most {
            length
        } else {
            let fitting = least + (length - least) % (usable - 4);
            if fitting <= most { fitting } else { least }
        };
        let mut record = page.get(at..at + here).ok_or(DAMAGED)?.to_vec();
        let mut next = page.get(at + here..at + here + 4);
        while record.len() < length {
            let number = next.and_then(|four| four.try_into().ok()).map(u32::from_be_bytes).ok_or(DAMAGED)? as usize;
            if !seen.insert(number) {
                return Err(DAMAGED);
            }
            let more = self.page(number)?;
            let part = (length - record.len()).min(usable - 4);
            record.extend(&more[4..4 + part]);
            next = more.get(..4);
        }
        Ok(record)
    }
}

/// A number of one to nine bytes.
fn varint(bytes: &[u8], at: &mut usize) -> Found<i64> {
    let mut value = 0u64;
    for index in 0..9 {
        let byte = *bytes.get(*at).ok_or(DAMAGED)?;
        *at += 1;
        if index == 8 {
            value = value << 8 | u64::from(byte);
            break;
        }
        value = value << 7 | u64::from(byte & 0x7f);
        if byte < 0x80 {
            break;
        }
    }
    Ok(value as i64)
}

fn cells_of(record: &[u8]) -> Found<Vec<Cell>> {
    let mut at = 0;
    let head = usize::try_from(varint(record, &mut at)?).ok().filter(|head| *head <= record.len()).ok_or(DAMAGED)?;
    let mut data = head;
    let mut cells = Vec::new();
    while at < head {
        let kind = varint(record, &mut at)?;
        let length = match kind {
            0 | 8 | 9 => 0,
            1..=4 => kind as usize,
            5 => 6,
            6 | 7 => 8,
            12.. => (kind as u64 / 2 - 6) as usize,
            _ => return Err(DAMAGED),
        };
        let bytes = data.checked_add(length).and_then(|end| record.get(data..end)).ok_or(DAMAGED)?;
        data += length;
        cells.push(match kind {
            8 | 9 => Cell::Number(kind - 8),
            1..=6 => {
                let sign = if bytes[0] < 0x80 { 0 } else { -1 };
                Cell::Number(bytes.iter().fold(sign, |value, byte| value << 8 | i64::from(*byte)))
            }
            13.. if kind % 2 == 1 => Cell::Text(String::from_utf8_lossy(bytes).into_owned()),
            _ => Cell::Null,
        });
    }
    Ok(cells)
}

/// The names of the columns in the order of the records, from the text that has made the table, and which
/// one is the number of the row.
fn columns(sql: &str) -> Option<(Vec<String>, Option<usize>)> {
    let words = words(sql);
    let open = words.iter().position(|word| word == "(")?;
    let mut parts: Vec<Vec<&str>> = vec![Vec::new()];
    let mut depth = 0;
    let mut end = words.len();
    for (index, word) in words.iter().enumerate().skip(open) {
        match word.as_str() {
            "(" => depth += 1,
            ")" => depth -= 1,
            _ => {}
        }
        if depth == 0 {
            end = index;
            break;
        }
        match word.as_str() {
            "(" if depth == 1 => {}
            "," if depth == 1 => parts.push(Vec::new()),
            word => parts.last_mut()?.push(word),
        }
    }
    let is = |word: &&str, text: &str| word.eq_ignore_ascii_case(text);
    let (mut names, mut key, mut row_number) = (Vec::new(), Vec::new(), None);
    for part in &parts {
        let first = part.first()?;
        if is(first, "constraint") || is(first, "unique") || is(first, "check") || is(first, "foreign") {
            continue;
        }
        if is(first, "primary") {
            key = part.iter().skip(3).filter(|word| !matches!(**word, "," | ")")).map(|word| plain(word)).collect();
            continue;
        }
        let primary = part.windows(2).any(|two| is(&two[0], "primary") && is(&two[1], "key"));
        if primary {
            key = vec![plain(first)];
            if part.get(1).is_some_and(|kind| is(kind, "integer")) {
                row_number = Some(names.len());
            }
        }
        names.push(plain(first));
    }
    let tail: Vec<&str> = words[end..].iter().map(String::as_str).collect();
    if tail.windows(2).any(|two| is(&two[0], "without") && is(&two[1], "rowid")) {
        // The columns of the key come first.
        row_number = None;
        let rest = names.iter().filter(|name| !key.contains(name)).cloned().collect::<Vec<_>>();
        names = key.into_iter().chain(rest).collect();
    }
    Some((names, row_number))
}

/// A name without its quotation marks.
fn plain(word: &str) -> String {
    word.trim_matches(['"', '`', '[', ']', '\'']).to_string()
}

/// Words, brackets and commas, without comments. Something in quotation marks is one word.
fn words(sql: &str) -> Vec<String> {
    let mut words = Vec::new();
    let mut rest = sql.trim_start();
    while let Some(first) = rest.chars().next() {
        let length = match first {
            '-' if rest.starts_with("--") => rest.find('\n').unwrap_or(rest.len()),
            '/' if rest.starts_with("/*") => rest.find("*/").map_or(rest.len(), |end| end + 2),
            '"' | '`' | '\'' | '[' => {
                let close = if first == '[' { ']' } else { first };
                rest[1..].find(close).map_or(rest.len(), |end| end + 2)
            }
            '(' | ')' | ',' => 1,
            _ => {
                let end = |c: char| c.is_whitespace() || matches!(c, '(' | ')' | ',' | '"' | '`' | '\'' | '[');
                rest.char_indices().skip(1).find(|(_, c)| end(*c)).map_or(rest.len(), |(at, _)| at)
            }
        };
        let (word, more) = rest.split_at(length);
        if !word.starts_with("--") && !word.starts_with("/*") {
            words.push(word.to_string());
        }
        rest = more.trim_start();
    }
    words
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Made with SQLite from tables of our own (see `fixtures/README.md`): long texts, many rows, and a
    /// table without row numbers that needs inner pages.
    const DATABASE: &[u8] = include_bytes!("fixtures/tables.db");

    #[test]
    fn all_rows_of_every_kind_of_table() {
        let database = Database::open(DATABASE).expect("sound");
        assert!(database.has("plain") && !database.has("other"));
        let rows = database.rows("plain", ["id", "text", "missing", "number"]).expect("sound");
        assert_eq!(rows.len(), 300);
        for (index, [id, text, missing, number]) in rows.iter().enumerate() {
            let expected = index as i64 + 1;
            assert_eq!((id.number(), missing), (Some(expected), &Cell::Null));
            assert_eq!(number.number(), Some(expected * 1_000_003 - 150_000_000));
            // Every tenth one is longer than a page.
            let length = if expected % 10 == 0 { 3000 + expected as usize } else { 5 };
            assert!(text.text().len() == length && text.text().bytes().all(|byte| byte == b'x'), "{expected}");
        }
        let mut pairs = database.rows("pairs", ["right one", "left"]).expect("sound");
        pairs.sort_by_key(|[_, left]| left.number());
        assert_eq!(pairs.len(), 2000);
        for (index, [right, left]) in pairs.iter().enumerate() {
            assert_eq!((left.number(), right.number()), (Some(index as i64), Some(index as i64 * 7)));
        }
    }

    #[test]
    fn damaged_files_are_refused_and_never_panic() {
        assert!(Database::open(b"PK").is_err());
        let mut live = DATABASE.to_vec();
        live[18..20].copy_from_slice(&[2, 2]);
        assert!(Database::open(&live).is_err_and(|error| error.contains("WAL")));
        for length in (0..DATABASE.len()).step_by(4999) {
            let _ = Database::open(&DATABASE[..length]).map(|database| database.rows("plain", ["text"]));
        }
        for at in (0..DATABASE.len()).step_by(211) {
            let mut bytes = DATABASE.to_vec();
            bytes[at] ^= 0xff;
            if let Ok(database) = Database::open(&bytes) {
                let _ = (database.rows("plain", ["text"]), database.rows("pairs", ["left"]));
            }
        }
    }

    #[test]
    fn names_of_columns() {
        let found = columns(
            "CREATE TABLE \"a b\" (id INTEGER PRIMARY KEY, -- first, (\n [x y] TEXT DEFAULT (f(1,2)), UNIQUE(id, x))",
        );
        assert_eq!(found, Some((vec!["id".into(), "x y".into()], Some(0))));
        let found = columns("create table t(a int, b int, c int, primary key(c, a)) without rowid");
        assert_eq!(found, Some((vec!["c".into(), "a".into(), "b".into()], None)));
        assert_eq!(columns("CREATE TABLE t AS SELECT 1"), None);
    }
}

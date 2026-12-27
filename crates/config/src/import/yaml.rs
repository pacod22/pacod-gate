//! Reads YAML in the form in which AdGuard Home writes its configuration: blocks by indentation, plain
//! and quoted texts, literal blocks, and empty `[]` and `{}`. Everything else of YAML is refused with the
//! number of the line, because a wrong guess could change what is blocked.

use serde_json::{Map, Value};

/// Largest file.
pub const MAX_YAML: usize = 8 << 20;
const MAX_DEPTH: usize = 20;

struct Line<'a> {
    number: usize,
    indent: usize,
    text: &'a str,
}

/// The content of a file. The error names the line.
pub fn parse(text: &str) -> Result<Value, String> {
    if text.len() > MAX_YAML {
        return Err("the file is too large".into());
    }
    let all: Vec<&str> = text.lines().collect();
    let mut reader = Reader { all: &all, next: 0, pushed: None };
    let Some(first) = reader.peek()? else { return Ok(Value::Null) };
    let value = reader.block(first.indent, 0)?;
    match reader.peek()? {
        Some(line) => Err(wrong(line.number, "the indentation does not fit")),
        None => Ok(value),
    }
}

fn wrong(line: usize, what: &str) -> String {
    format!("line {line}: {what}")
}

struct Reader<'a> {
    all: &'a [&'a str],
    /// Index of the next line.
    next: usize,
    /// The rest of a line behind `- `, with its indentation as if it stood alone.
    pushed: Option<(usize, &'a str)>,
}

impl<'a> Reader<'a> {
    /// The next line with content.
    fn peek(&mut self) -> Result<Option<Line<'a>>, String> {
        if let Some((indent, text)) = self.pushed {
            return Ok(Some(Line { number: self.next, indent, text }));
        }
        while let Some(line) = self.all.get(self.next) {
            let text = line.trim_start_matches(' ');
            if text.trim().is_empty() || text.starts_with('#') || (*line == "---" && self.next == 0) {
                self.next += 1;
                continue;
            }
            if text.starts_with('\t') {
                return Err(wrong(self.next + 1, "a tab is used for the indentation"));
            }
            return Ok(Some(Line { number: self.next + 1, indent: line.len() - text.len(), text: text.trim_end() }));
        }
        Ok(None)
    }

    fn take(&mut self) {
        if self.pushed.take().is_none() {
            self.next += 1;
        }
    }

    /// A mapping, a sequence or a single value with this indentation.
    fn block(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        let Some(first) = self.peek()? else { return Ok(Value::Null) };
        if depth > MAX_DEPTH {
            return Err(wrong(first.number, "too many levels"));
        }
        if first.text == "-" || first.text.starts_with("- ") {
            return self.sequence(indent, depth);
        }
        if split(first.text, first.number)?.is_some() {
            return self.mapping(indent, depth);
        }
        self.take();
        self.scalar(first.text, first.number, indent)
    }

    fn sequence(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        let mut items = Vec::new();
        while let Some(line) = self.peek()?.filter(|line| line.indent == indent) {
            let Some(rest) = line.text.strip_prefix('-').filter(|rest| rest.is_empty() || rest.starts_with(' ')) else {
                break;
            };
            self.take();
            let content = rest.trim_start_matches(' ');
            if content.is_empty() || content.starts_with('#') {
                items.push(self.below(indent, depth)?);
                continue;
            }
            // The content behind the dash is as if it stood on a line of its own.
            let own = indent + 1 + rest.len() - content.len();
            self.pushed = Some((own, content));
            items.push(self.block(own, depth + 1)?);
        }
        Ok(Value::Array(items))
    }

    fn mapping(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        let mut map = Map::new();
        while let Some(line) = self.peek()?.filter(|line| line.indent == indent) {
            if line.text == "-" || line.text.starts_with("- ") {
                break;
            }
            let Some((key, rest)) = split(line.text, line.number)? else {
                return Err(wrong(line.number, "a name with a colon is expected"));
            };
            self.take();
            let value = if rest.is_empty() || rest.starts_with('#') {
                // A sequence may have the same indentation as its name.
                match self.peek()? {
                    Some(next) if next.indent == indent && (next.text == "-" || next.text.starts_with("- ")) => {
                        self.sequence(indent, depth + 1)?
                    }
                    _ => self.below(indent, depth)?,
                }
            } else {
                self.scalar(rest, line.number, indent)?
            };
            if map.insert(key, value).is_some() {
                return Err(wrong(line.number, "this name is there twice"));
            }
        }
        Ok(Value::Object(map))
    }

    /// What is indented further than this, or nothing.
    fn below(&mut self, indent: usize, depth: usize) -> Result<Value, String> {
        match self.peek()? {
            Some(line) if line.indent > indent => self.block(line.indent, depth + 1),
            _ => Ok(Value::Null),
        }
    }

    fn scalar(&mut self, text: &str, line: usize, indent: usize) -> Result<Value, String> {
        let first = text.chars().next().unwrap_or(' ');
        let ends = |rest: &str| rest.trim_start().is_empty() || rest.trim_start().starts_with('#');
        let value = match first {
            '"' | '\'' => {
                let (value, rest) = quoted(text, line)?;
                if !ends(rest) {
                    return Err(wrong(line, "there is something behind the quotation marks"));
                }
                return self.last(Value::String(value), line, indent);
            }
            '|' => return self.literal(text, line, indent),
            '[' if text.starts_with("[]") && ends(&text[2..]) => Value::Array(Vec::new()),
            '{' if text.starts_with("{}") && ends(&text[2..]) => Value::Object(Map::new()),
            '[' | ']' | '{' | '}' | '>' | '&' | '*' | '!' | '%' | '@' | '`' | ',' => {
                return Err(wrong(line, "this form is not understood"));
            }
            _ => {
                let text = text.find(" #").map_or(text, |end| &text[..end]).trim_end();
                match text {
                    "null" | "~" | "Null" | "NULL" => Value::Null,
                    "true" | "True" | "TRUE" => Value::Bool(true),
                    "false" | "False" | "FALSE" => Value::Bool(false),
                    _ => {
                        // Not for example 1_000, 0x10 or 010, which YAML has several opinions about.
                        let digits = text.strip_prefix('-').unwrap_or(text);
                        let usual = digits == "0" || !digits.starts_with('0');
                        let whole = usual && digits.bytes().all(|byte| byte.is_ascii_digit());
                        let number = if whole { text.parse::<i64>().ok() } else { None };
                        number.map_or_else(|| Value::String(text.into()), Value::from)
                    }
                }
            }
        };
        self.last(value, line, indent)
    }

    /// A text over several lines would need more rules.
    fn last(&mut self, value: Value, line: usize, indent: usize) -> Result<Value, String> {
        match self.peek()? {
            Some(next) if next.indent > indent => Err(wrong(line, "a text over several lines is not understood")),
            _ => Ok(value),
        }
    }

    /// `|`, `|-` or `|+`, and then lines that are indented further.
    fn literal(&mut self, text: &str, line: usize, indent: usize) -> Result<Value, String> {
        if !matches!(text, "|" | "|-" | "|+") {
            return Err(wrong(line, "this form is not understood"));
        }
        let mut content: Vec<&str> = Vec::new();
        let mut own = None;
        while let Some(line) = self.all.get(self.next) {
            let blank = line.trim_matches(' ').is_empty();
            let here = line.len() - line.trim_start_matches(' ').len();
            let own = *own.get_or_insert(if blank { usize::MAX } else { here });
            if own == usize::MAX {
                return Err(wrong(self.next + 1, "an empty line at the beginning is not understood"));
            }
            if !blank && (here <= indent || here < own) {
                break;
            }
            content.push(line.get(own..).unwrap_or_default());
            self.next += 1;
        }
        let mut value = content.join("\n");
        if text != "|+" {
            value.truncate(value.trim_end_matches('\n').len());
        }
        if text != "|-" && !content.is_empty() {
            value.push('\n');
        }
        Ok(Value::String(value))
    }
}

/// Name and rest of `name: rest`. `None` if this is a single value.
fn split(text: &str, line: usize) -> Result<Option<(String, &str)>, String> {
    if text.starts_with(['"', '\'']) {
        let (key, rest) = quoted(text, line)?;
        let rest = rest.strip_prefix(':').filter(|rest| rest.is_empty() || rest.starts_with(' '));
        return Ok(rest.map(|rest| (key, rest.trim_start())));
    }
    if text.starts_with(['?', '&', '*', '!', '[', '{', '|', '>', '%', '@', '`']) {
        return if text.starts_with("? ") { Err(wrong(line, "this form is not understood")) } else { Ok(None) };
    }
    let found = text.find(": ").or_else(|| text.ends_with(':').then(|| text.len() - 1));
    // Behind a number sign, it would be a comment.
    let found = found.filter(|at| text.find(" #").is_none_or(|comment| *at < comment));
    Ok(found.map(|at| (text[..at].trim_end().to_string(), text[at + 1..].trim_start())))
}

/// The text in quotation marks, and what is behind it.
fn quoted(text: &str, line: usize) -> Result<(String, &str), String> {
    let open = || wrong(line, "the second quotation mark is missing");
    let mark = text.chars().next().ok_or_else(open)?;
    let mut value = String::new();
    let mut rest = text[1..].chars();
    loop {
        match rest.next().ok_or_else(open)? {
            c if c == mark => {
                if mark == '\'' && rest.as_str().starts_with('\'') {
                    rest.next();
                    value.push('\'');
                    continue;
                }
                return Ok((value, rest.as_str()));
            }
            '\\' if mark == '"' => {
                let c = rest.next().ok_or_else(open)?;
                let mut code = |digits: usize| {
                    let text = rest.as_str().get(..digits)?;
                    let number = u32::from_str_radix(text, 16).ok().filter(|_| !text.starts_with('+'))?;
                    rest = rest.as_str()[digits..].chars();
                    char::from_u32(number)
                };
                let found = match c {
                    'n' => Some('\n'),
                    't' => Some('\t'),
                    'r' => Some('\r'),
                    '0' => Some('\0'),
                    'a' => Some('\u{7}'),
                    'b' => Some('\u{8}'),
                    'v' => Some('\u{b}'),
                    'f' => Some('\u{c}'),
                    'e' => Some('\u{1b}'),
                    'N' => Some('\u{85}'),
                    '_' => Some('\u{a0}'),
                    'L' => Some('\u{2028}'),
                    'P' => Some('\u{2029}'),
                    '"' | '\\' | '/' | ' ' => Some(c),
                    'x' => code(2),
                    'u' => code(4),
                    'U' => code(8),
                    _ => None,
                };
                value.push(found.ok_or_else(|| wrong(line, "an escape sequence is not understood"))?);
            }
            c => value.push(c),
        }
    }
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn everything_that_the_program_writes() {
        let text = "a: 1\nb:\n  - x\n  - 'it''s: #1'\n  - name: \"\\u00fc \\\"q\\\"\\n\"\n    ids:\n      - ::1/128\n      - '*.x'\n    empty: []\n  - - 1\n    - 2\n  -\n    k: v\nsame:\n- 30s\n- -5\nnothing: null\nnone:\nurl: https://a.example/x#y # comment\n# comment\nmap: {}\nyes: true\ntext: |-\n  one\n    two\n\n  three\nlast: |\n  end\n'q: r': 007\n";
        let expected = json!({
            "a": 1,
            "b": ["x", "it's: #1", {"name": "ü \"q\"\n", "ids": ["::1/128", "*.x"], "empty": []}, [1, 2], {"k": "v"}],
            "same": ["30s", -5], "nothing": null, "none": null, "url": "https://a.example/x#y", "map": {}, "yes": true,
            "text": "one\n  two\n\nthree", "last": "end\n", "q: r": "007"
        });
        assert_eq!(parse(text), Ok(expected));
        assert_eq!(parse("# only a comment\n"), Ok(Value::Null));
    }

    #[test]
    fn other_forms_are_refused_with_their_line() {
        for (text, line) in [
            ("a: 1\nb: [1, 2]", 2),
            ("a: {b: 1}", 1),
            ("a: &x 1", 1),
            ("a: *x", 1),
            ("a: !!str 1", 1),
            ("a: >\n  folded", 1),
            ("a: 1\na: 2", 2),
            ("a:\n\tb: 1", 2),
            ("a: 1\n  b: 2", 1),
            ("a:\n    b: 1\n  c: 2", 3),
            ("a: one\n  two", 1),
            ("a: 'open", 1),
            ("a: \"\\q\"", 1),
            ("a: 'x' y", 1),
            ("- 1\nb: 2", 2),
            ("a: 1\n- 2", 2),
            ("? a\n: b", 1),
            ("a: |2\n  x", 1),
        ] {
            let error = parse(text).expect_err(text);
            assert!(error.starts_with(&format!("line {line}: ")), "{text:?}: {error}");
        }
        let deep: String = (0..40).map(|depth| format!("{}a:\n", " ".repeat(depth))).collect();
        assert!(parse(&deep).is_err());
        assert!(parse(&"- ".repeat(40)).is_err());
    }
}

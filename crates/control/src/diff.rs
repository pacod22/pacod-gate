//! The difference between two texts, line by line, for the audit log.

use std::fmt::Write;

/// Lines around a change that are shown too, because `enabled = false` alone says nothing.
const AROUND: usize = 3;
/// Most work for a comparison: the lines of one side times those of the other.
const MOST: usize = 1 << 20;
/// Longest result, in bytes.
pub(crate) const LONGEST: usize = 128 << 10;

/// One line of the result: in both, only in the old text, only in the new one.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Line<'a> {
    Both(&'a str),
    Old(&'a str),
    New(&'a str),
}

/// What must be removed from and added to `old` to get `new`, with the number of the first line of
/// each place. Empty if there is no difference.
pub(crate) fn difference(old: &str, new: &str) -> String {
    let (old, new): (Vec<&str>, Vec<&str>) = (old.lines().collect(), new.lines().collect());
    let lines = compare(&old, &new);
    let changed: Vec<usize> = (0..lines.len()).filter(|at| !matches!(lines[*at], Line::Both(_))).collect();
    let mut text = String::new();
    // Up to here, everything is shown, or was left out on purpose.
    let mut done = 0;
    let mut number = 1;
    for (index, at) in changed.iter().enumerate() {
        let start = at.saturating_sub(AROUND).max(done);
        let next = changed.get(index + 1).map_or(lines.len(), |next| next.saturating_sub(AROUND));
        let end = (at + 1 + AROUND).min(lines.len()).min(next.max(at + 1));
        if start > done || done == 0 {
            number += lines[done..start].iter().filter(|line| !matches!(line, Line::Old(_))).count();
            // Writing into a text cannot fail.
            let _ = writeln!(text, "@ line {number}");
        }
        for line in &lines[start..end] {
            let (sign, content) = match line {
                Line::Both(content) => (' ', content),
                Line::Old(content) => ('-', content),
                Line::New(content) => ('+', content),
            };
            number += usize::from(sign != '-');
            if text.len() + content.len() + 100 > LONGEST {
                let left = changed.len() - index;
                let _ = writeln!(text, "… {left} more changed lines are not shown");
                return text;
            }
            let _ = writeln!(text, "{sign}{content}");
        }
        done = end;
    }
    text
}

/// How many lines a difference adds and removes.
pub(crate) fn count(difference: &str) -> (usize, usize) {
    let with = |sign| difference.lines().filter(|line| line.starts_with(sign)).count();
    (with('+'), with('-'))
}

fn compare<'a>(old: &[&'a str], new: &[&'a str]) -> Vec<Line<'a>> {
    let same = old.iter().zip(new).take_while(|(old, new)| old == new).count();
    let (start, old, new) = (&old[..same], &old[same..], &new[same..]);
    let same = old.iter().rev().zip(new.iter().rev()).take_while(|(old, new)| old == new).count();
    let (old, end) = old.split_at(old.len() - same);
    let new = &new[..new.len() - same];
    let mut lines: Vec<Line> = start.iter().map(|line| Line::Both(line)).collect();
    if old.len().saturating_mul(new.len()) > MOST {
        // Correct, but longer than necessary.
        lines.extend(old.iter().map(|line| Line::Old(line)));
        lines.extend(new.iter().map(|line| Line::New(line)));
    } else {
        // The longest common part of all that follows, for each pair of positions.
        let width = new.len() + 1;
        let mut common = vec![0u32; (old.len() + 1) * width];
        for (i, line) in old.iter().enumerate().rev() {
            for (j, other) in new.iter().enumerate().rev() {
                common[i * width + j] = if line == other {
                    common[(i + 1) * width + j + 1] + 1
                } else {
                    common[(i + 1) * width + j].max(common[i * width + j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < old.len() || j < new.len() {
            if i < old.len() && j < new.len() && old[i] == new[j] {
                lines.push(Line::Both(old[i]));
                (i, j) = (i + 1, j + 1);
            } else if j == new.len() || i < old.len() && common[(i + 1) * width + j] >= common[i * width + j + 1] {
                lines.push(Line::Old(old[i]));
                i += 1;
            } else {
                lines.push(Line::New(new[j]));
                j += 1;
            }
        }
    }
    lines.extend(end.iter().map(|line| Line::Both(line)));
    lines
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn only_what_changes_is_shown_with_its_surroundings() {
        assert_eq!(difference("a\nb\n", "a\nb\n"), "");
        assert_eq!(difference("", "a\nb\n"), "@ line 1\n+a\n+b\n");
        assert_eq!(difference("a\n", ""), "@ line 1\n-a\n");
        let old: String = (1..=30).map(|number| format!("{number}\n")).collect();
        let new = old.replace("\n10\n", "\nten\n").replace("\n12\n", "\n").replace("\n28\n", "\n28\nx\n");
        assert_eq!(
            difference(&old, &new),
            "@ line 7\n 7\n 8\n 9\n-10\n+ten\n 11\n-12\n 13\n 14\n 15\n@ line 25\n 26\n 27\n 28\n+x\n 29\n 30\n"
        );
        assert_eq!(count(&difference(&old, &new)), (2, 2));
    }

    /// Whatever is compared, the old text and the difference give the new text.
    #[test]
    fn nothing_is_missing() {
        let mut seed = 7u32;
        let mut next = || {
            seed = seed.wrapping_mul(1_103_515_245).wrapping_add(12345);
            (seed >> 16) as usize
        };
        let words = ["a", "b", "c", "d"];
        for _ in 0..500 {
            let mut text = || -> Vec<&str> { (0..next() % 12).map(|_| words[next() % 4]).collect() };
            let (old, new) = (text(), text());
            let lines = compare(&old, &new);
            let side = |skip: fn(&Line) -> bool| -> Vec<&str> {
                let content = |line: &Line<'static>| match line {
                    Line::Both(content) | Line::Old(content) | Line::New(content) => *content,
                };
                lines.iter().filter(|line| !skip(line)).map(content).collect()
            };
            assert_eq!(side(|line| matches!(line, Line::New(_))), old);
            assert_eq!(side(|line| matches!(line, Line::Old(_))), new);
        }
    }

    #[test]
    fn large_texts_have_a_limit() {
        let text = |word: &str| -> String { (0..60_000).map(|number| format!("{word} {number}\n")).collect() };
        let found = difference(&text("old"), &text("new"));
        assert!(found.len() <= LONGEST && found.ends_with("more changed lines are not shown\n"));
    }
}

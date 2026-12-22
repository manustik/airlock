#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct LineColumn {
    pub line: u32,
    pub column: u32,
}

/// Computes 1-based line/column for a UTF-8 byte offset.
///
/// Line and column semantics match the TypeScript implementation (columns are
/// counted in UTF-16 code units after the last newline, and the offset is
/// clamped to a valid UTF-8 char boundary).
pub fn line_column_at(text: &str, byte_index: usize) -> LineColumn {
    let mut index = byte_index.min(text.len());
    while index > 0 && !text.is_char_boundary(index) {
        index -= 1;
    }
    let prefix = &text[..index];
    let line = 1 + prefix.bytes().filter(|byte| *byte == b'\n').count();
    let segment = match prefix.rfind('\n') {
        Some(newline) => &prefix[newline + 1..],
        None => prefix,
    };
    let column = segment.encode_utf16().count() + 1;
    LineColumn {
        line: u32::try_from(line).unwrap_or(u32::MAX),
        column: u32::try_from(column).unwrap_or(u32::MAX),
    }
}

fn strip_ansi_and_controls(value: &str) -> String {
    let mut cleaned = String::with_capacity(value.len());
    let mut chars = value.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\u{001b}' && matches!(chars.peek(), Some('[')) {
            chars.next();
            while matches!(
                chars.peek(),
                Some(next) if next.is_ascii_digit() || matches!(next, ';' | '?')
            ) {
                chars.next();
            }
            while matches!(chars.peek(), Some(next) if (' '..='/').contains(next)) {
                chars.next();
            }
            if matches!(chars.peek(), Some(next) if ('@'..='~').contains(next)) {
                chars.next();
            }
            continue;
        }
        let cp = ch as u32;
        let is_control = cp <= 0x08
            || cp == 0x0b
            || cp == 0x0c
            || (0x0e..=0x1f).contains(&cp)
            || (0x7f..=0x9f).contains(&cp);
        if !is_control {
            cleaned.push(ch);
        }
    }
    cleaned
}

fn take_utf16_units(value: &str, max_units: usize) -> String {
    let mut result = String::new();
    let mut used = 0usize;
    for ch in value.chars() {
        let width = ch.len_utf16();
        if used + width > max_units {
            break;
        }
        result.push(ch);
        used += width;
    }
    result
}

/// Removes ANSI escapes and control characters, collapses whitespace and
/// truncates to `max_length` UTF-16 code units with a trailing replacement dot.
pub fn sanitize_for_display(value: &str, max_length: usize) -> String {
    if max_length == 0 {
        return String::new();
    }
    let cleaned = strip_ansi_and_controls(value);
    let collapsed = cleaned.split_whitespace().collect::<Vec<_>>().join(" ");
    if collapsed.encode_utf16().count() <= max_length {
        return collapsed;
    }
    let mut truncated = take_utf16_units(&collapsed, max_length.saturating_sub(1));
    truncated.push('.');
    truncated
}

/// Truncates to `max_length` UTF-16 code units (equivalent to safe JS `slice`).
pub fn truncate_chars(value: &str, max_length: usize) -> String {
    if value.encode_utf16().count() <= max_length {
        return value.to_string();
    }
    take_utf16_units(value, max_length)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn computes_line_and_column() {
        let text = "first\nsecond line\nthird";
        let index = text.find("line").expect("line exists");
        expect_line_column(line_column_at(text, index), 2, 8);
        expect_line_column(line_column_at(text, 0), 1, 1);
        expect_line_column(line_column_at("a\nb", 2), 2, 1);
        expect_line_column(line_column_at("hello", 150), 1, 6);
    }

    #[test]
    fn handles_non_ascii_columns_in_utf16_units() {
        let text = "x\na😀b";
        let index = text.find('b').expect("b exists");
        // "a" (1) + emoji (2 UTF-16 units) + 1 = column 4
        expect_line_column(line_column_at(text, index), 2, 4);
    }

    #[test]
    fn sanitizes_control_characters_and_ansi() {
        assert_eq!(
            sanitize_for_display("  hello \u{001b}[31mred\u{001b}[0m\nworld\u{0007} ", 160),
            "hello red world"
        );
        assert_eq!(
            sanitize_for_display("line\u{0000}\u{001f}break", 160),
            "linebreak"
        );
    }

    #[test]
    fn truncates_like_js_sanitize_for_display() {
        assert_eq!(sanitize_for_display("abcdef", 4), "abc.");
        assert_eq!(sanitize_for_display("abcd", 4), "abcd");
        assert_eq!(truncate_chars("abcdef", 3), "abc");
        assert_eq!(truncate_chars("abc", 10), "abc");
    }

    fn expect_line_column(actual: LineColumn, line: u32, column: u32) {
        assert_eq!(actual.line, line, "line mismatch");
        assert_eq!(actual.column, column, "column mismatch");
    }
}

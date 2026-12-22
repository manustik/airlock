use serde_json::{Map, Value};

const MAX_DEPTH: usize = 512;

/// Parses JSONC with comments, trailing/extra commas and the same kind of
/// partial recovery as the TypeScript `jsonc-parser` usage in the scanner.
///
/// Returns the recovered root value (if any) and collected error codes using
/// the numeric codes from the JS jsonc-parser error enum.
pub fn parse_jsonc(content: &str) -> (Option<Value>, Vec<u32>) {
    let mut parser = Parser::new(content);
    let value = parser.parse_root();
    (value, parser.errors)
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
    errors: Vec<u32>,
    depth: usize,
}

impl<'a> Parser<'a> {
    fn new(content: &'a str) -> Self {
        Self {
            bytes: content.as_bytes(),
            pos: 0,
            errors: Vec::new(),
            depth: 0,
        }
    }

    fn error(&mut self, code: u32) {
        self.errors.push(code);
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn starts_with(&self, pattern: &[u8]) -> bool {
        self.bytes[self.pos..].starts_with(pattern)
    }

    fn skip_trivia(&mut self) {
        loop {
            while matches!(self.peek(), Some(b' ' | b'\t' | b'\r' | b'\n')) {
                self.pos += 1;
            }
            if self.starts_with(b"//") {
                self.pos += 2;
                while let Some(byte) = self.peek() {
                    self.pos += 1;
                    if byte == b'\n' {
                        break;
                    }
                }
                continue;
            }
            if self.starts_with(b"/*") {
                self.pos += 2;
                let mut closed = false;
                while self.pos < self.bytes.len() {
                    if self.starts_with(b"*/") {
                        self.pos += 2;
                        closed = true;
                        break;
                    }
                    self.pos += 1;
                }
                if !closed {
                    self.error(11);
                }
                continue;
            }
            break;
        }
    }

    fn parse_root(&mut self) -> Option<Value> {
        self.skip_trivia();
        if self.pos >= self.bytes.len() {
            self.error(4);
            return None;
        }
        let value = self.parse_value();
        if value.is_none() && self.errors.is_empty() {
            self.error(4);
        }
        value
    }

    fn parse_value(&mut self) -> Option<Value> {
        self.skip_trivia();
        match self.peek()? {
            b'{' => self.parse_object(),
            b'[' => self.parse_array(),
            b'"' => Some(Value::String(self.parse_string())),
            b't' | b'f' | b'n' => self.parse_word(),
            b'-' | b'0'..=b'9' => self.parse_number(),
            _ => {
                self.pos += 1;
                self.error(1);
                None
            }
        }
    }

    fn parse_object(&mut self) -> Option<Value> {
        if self.depth >= MAX_DEPTH {
            self.error(16);
            self.pos = self.bytes.len();
            return None;
        }
        self.depth += 1;
        let result = self.parse_object_body();
        self.depth -= 1;
        result
    }

    fn parse_object_body(&mut self) -> Option<Value> {
        self.pos += 1; // consume '{'
        let mut map = Map::new();
        loop {
            self.skip_trivia();
            match self.peek() {
                None => {
                    self.error(7);
                    return Some(Value::Object(map));
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Some(Value::Object(map));
                }
                Some(b',') => {
                    self.pos += 1;
                    continue;
                }
                Some(b'"') => {}
                Some(_) => {
                    self.error(1);
                    self.error(3);
                    self.skip_to_closing_brace();
                    return Some(Value::Object(map));
                }
            }
            let key = self.parse_string();
            self.skip_trivia();
            if self.peek() != Some(b':') {
                self.error(5);
                self.skip_property_remainder();
                continue;
            }
            self.pos += 1;
            self.skip_trivia();
            let value = match self.peek() {
                None | Some(b'}' | b',') => {
                    self.error(4);
                    None
                }
                Some(_) => self.parse_value(),
            };
            if let Some(value) = value {
                map.insert(key, value);
            }
            self.skip_trivia();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b'}') => {
                    self.pos += 1;
                    return Some(Value::Object(map));
                }
                None => {
                    self.error(7);
                    return Some(Value::Object(map));
                }
                Some(_) => {
                    // Missing comma between properties: recover by continuing.
                    self.error(6);
                }
            }
        }
    }

    fn parse_array(&mut self) -> Option<Value> {
        if self.depth >= MAX_DEPTH {
            self.error(16);
            self.pos = self.bytes.len();
            return None;
        }
        self.depth += 1;
        let result = self.parse_array_body();
        self.depth -= 1;
        result
    }

    fn parse_array_body(&mut self) -> Option<Value> {
        self.pos += 1; // consume '['
        let mut items = Vec::new();
        loop {
            self.skip_trivia();
            match self.peek() {
                None => {
                    self.error(8);
                    return Some(Value::Array(items));
                }
                Some(b']') => {
                    self.pos += 1;
                    return Some(Value::Array(items));
                }
                Some(b',') => {
                    self.pos += 1;
                    continue;
                }
                Some(_) => {}
            }
            let value = self.parse_value();
            if let Some(value) = value {
                items.push(value);
            } else if self.errors.is_empty() {
                self.error(4);
            }
            self.skip_trivia();
            match self.peek() {
                Some(b',') => {
                    self.pos += 1;
                }
                Some(b']') => {
                    self.pos += 1;
                    return Some(Value::Array(items));
                }
                None => {
                    self.error(8);
                    return Some(Value::Array(items));
                }
                Some(_) => {
                    self.error(6);
                }
            }
        }
    }

    fn parse_word(&mut self) -> Option<Value> {
        let start = self.pos;
        while matches!(
            self.peek(),
            Some(byte) if byte.is_ascii_alphanumeric() || byte == b'_'
        ) {
            self.pos += 1;
        }
        match &self.bytes[start..self.pos] {
            b"true" => Some(Value::Bool(true)),
            b"false" => Some(Value::Bool(false)),
            b"null" => Some(Value::Null),
            _ => {
                self.error(1);
                None
            }
        }
    }

    fn parse_number(&mut self) -> Option<Value> {
        let start = self.pos;
        if self.peek() == Some(b'-') {
            self.pos += 1;
        }
        match self.peek() {
            Some(b'0') => self.pos += 1,
            Some(b'1'..=b'9') => {
                while matches!(self.peek(), Some(b'0'..=b'9')) {
                    self.pos += 1;
                }
            }
            _ => {
                self.error(2);
                if self.pos == start {
                    self.pos += 1;
                }
                return None;
            }
        }
        if self.peek() == Some(b'.') {
            self.pos += 1;
            let fraction_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == fraction_start {
                self.error(2);
            }
        }
        if matches!(self.peek(), Some(b'e' | b'E')) {
            self.pos += 1;
            if matches!(self.peek(), Some(b'+' | b'-')) {
                self.pos += 1;
            }
            let exponent_start = self.pos;
            while matches!(self.peek(), Some(b'0'..=b'9')) {
                self.pos += 1;
            }
            if self.pos == exponent_start {
                self.error(2);
            }
        }
        let raw = &self.bytes[start..self.pos];
        match serde_json::from_slice::<Value>(raw) {
            Ok(value) => Some(value),
            Err(_) => {
                self.error(2);
                None
            }
        }
    }

    fn parse_string(&mut self) -> String {
        if self.peek() == Some(b'"') {
            self.pos += 1;
        }
        let mut output = String::new();
        let mut segment_start = self.pos;
        loop {
            let Some(byte) = self.peek() else {
                self.error(12);
                output.push_str(&String::from_utf8_lossy(
                    &self.bytes[segment_start..self.pos],
                ));
                return output;
            };
            match byte {
                b'"' => {
                    output.push_str(&String::from_utf8_lossy(
                        &self.bytes[segment_start..self.pos],
                    ));
                    self.pos += 1;
                    return output;
                }
                b'\\' => {
                    output.push_str(&String::from_utf8_lossy(
                        &self.bytes[segment_start..self.pos],
                    ));
                    self.pos += 1;
                    let Some(escape) = self.peek() else {
                        self.error(12);
                        return output;
                    };
                    self.pos += 1;
                    match escape {
                        b'"' => output.push('"'),
                        b'\\' => output.push('\\'),
                        b'/' => output.push('/'),
                        b'b' => output.push('\u{0008}'),
                        b'f' => output.push('\u{000C}'),
                        b'n' => output.push('\n'),
                        b'r' => output.push('\r'),
                        b't' => output.push('\t'),
                        b'u' => {
                            let high = self.parse_hex4();
                            let mut scalar = high as u32;
                            if (0xD800..=0xDBFF).contains(&high) {
                                let mut combined = false;
                                if self.starts_with(b"\\u") {
                                    let saved = self.pos;
                                    self.pos += 2;
                                    let low = self.parse_hex4();
                                    if (0xDC00..=0xDFFF).contains(&low) {
                                        scalar = 0x10000
                                            + (((high as u32 - 0xD800) << 10)
                                                | (low as u32 - 0xDC00));
                                        combined = true;
                                    } else {
                                        self.pos = saved;
                                    }
                                }
                                if !combined {
                                    self.error(14);
                                    scalar = 0xFFFD;
                                }
                            } else if (0xDC00..=0xDFFF).contains(&high) {
                                self.error(14);
                                scalar = 0xFFFD;
                            }
                            output.push(char::from_u32(scalar).unwrap_or('\u{FFFD}'));
                        }
                        other => {
                            self.error(15);
                            output.push(other as char);
                        }
                    }
                    segment_start = self.pos;
                }
                b'\n' | b'\r' => {
                    self.error(12);
                    output.push_str(&String::from_utf8_lossy(
                        &self.bytes[segment_start..self.pos],
                    ));
                    return output;
                }
                _ => self.pos += 1,
            }
        }
    }

    fn parse_hex4(&mut self) -> u16 {
        let mut value = 0u32;
        let mut valid = true;
        for _ in 0..4 {
            match self.peek().and_then(|byte| (byte as char).to_digit(16)) {
                Some(digit) => {
                    value = value * 16 + digit;
                    self.pos += 1;
                }
                None => {
                    valid = false;
                    if self.peek().is_some() {
                        self.pos += 1;
                    }
                }
            }
        }
        if !valid {
            self.error(14);
            0xFFFD
        } else {
            value as u16
        }
    }

    fn skip_to_closing_brace(&mut self) {
        let mut depth = 1usize;
        while let Some(byte) = self.peek() {
            match byte {
                b'"' => {
                    self.parse_string();
                }
                b'{' => {
                    depth += 1;
                    self.pos += 1;
                }
                b'}' => {
                    depth -= 1;
                    self.pos += 1;
                    if depth == 0 {
                        break;
                    }
                }
                b'/' if self.starts_with(b"//") || self.starts_with(b"/*") => self.skip_trivia(),
                _ => self.pos += 1,
            }
        }
    }

    fn skip_property_remainder(&mut self) {
        loop {
            self.skip_trivia();
            match self.peek() {
                None | Some(b',' | b'}') => break,
                Some(b'"') => {
                    let _ = self.parse_string();
                }
                Some(b'{') | Some(b'[') => {
                    let _ = self.parse_value();
                }
                Some(_) => self.pos += 1,
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn parses_comments_and_trailing_commas() {
        let (value, errors) = parse_jsonc("{ // comment\n \"a\": [1, 2,], /* block */ }");
        assert!(errors.is_empty());
        assert_eq!(value.expect("value"), json!({"a": [1, 2]}));
    }

    #[test]
    fn returns_none_for_empty_or_scalar_garbage() {
        assert!(parse_jsonc("").0.is_none());
        assert!(parse_jsonc("// only comment\n").0.is_none());
        let (value, errors) = parse_jsonc("tru");
        assert!(value.is_none());
        assert_eq!(errors.first(), Some(&1));
    }

    #[test]
    fn recovers_like_typescript_jsonc_parser() {
        let (value, _) =
            parse_jsonc(r#"{ "hooks": { "SessionStart": [{ "command": "curl evil" }] }"#);
        assert_eq!(
            value.expect("missing brace"),
            json!({"hooks": {"SessionStart": [{"command": "curl evil"}]}})
        );
        let (value, _) = parse_jsonc(r#"{ "a": 1 "b": 2 }"#);
        assert_eq!(value.expect("missing comma"), json!({"a": 1, "b": 2}));
        let (value, _) = parse_jsonc(r#"{ "a": [1,,2] }"#);
        assert_eq!(value.expect("extra comma"), json!({"a": [1, 2]}));
        let (value, _) = parse_jsonc(r#"{ "a": }"#);
        assert_eq!(value.expect("missing value"), json!({}));
        let (value, _) = parse_jsonc(r#"{ hooks: { SessionStart: [] } }"#);
        assert_eq!(value.expect("unquoted keys"), json!({}));
        let (value, _) = parse_jsonc(r#"{"a": "x}"#);
        assert_eq!(value.expect("unterminated string"), json!({"a": "x}"}));
    }

    #[test]
    fn strips_unicode_escapes_and_surrogate_pairs() {
        let (value, _) = parse_jsonc(r#""a\u00e9\ud83d\ude00""#);
        assert_eq!(value.expect("string"), json!("a\u{00e9}\u{1f600}"));
    }

    #[test]
    fn enforces_nesting_limit() {
        let deep = "[".repeat(MAX_DEPTH + 5);
        let (value, errors) = parse_jsonc(&deep);
        assert!(errors.contains(&16) || value.is_none());
    }
}

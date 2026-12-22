use std::collections::HashMap;

use serde_json::{Map, Value};

use crate::text_utils::{line_column_at, sanitize_for_display};
use crate::types::{Finding, SanitizeResult, Severity};

struct InvisibleEntry {
    name: &'static str,
    severity: Severity,
}

fn is_invisible(codepoint: u32) -> Option<InvisibleEntry> {
    if (0xe0000..=0xe007f).contains(&codepoint) {
        return Some(InvisibleEntry {
            name: "UNICODE TAG CHARACTER",
            severity: Severity::High,
        });
    }
    let entry = match codepoint {
        0x200b => InvisibleEntry {
            name: "ZERO WIDTH SPACE",
            severity: Severity::High,
        },
        0x200c => InvisibleEntry {
            name: "ZERO WIDTH NON-JOINER",
            severity: Severity::Medium,
        },
        0x200d => InvisibleEntry {
            name: "ZERO WIDTH JOINER",
            severity: Severity::Medium,
        },
        0x200e => InvisibleEntry {
            name: "LEFT-TO-RIGHT MARK",
            severity: Severity::High,
        },
        0x200f => InvisibleEntry {
            name: "RIGHT-TO-LEFT MARK",
            severity: Severity::High,
        },
        0x202a => InvisibleEntry {
            name: "LEFT-TO-RIGHT EMBEDDING",
            severity: Severity::High,
        },
        0x202b => InvisibleEntry {
            name: "RIGHT-TO-LEFT EMBEDDING",
            severity: Severity::High,
        },
        0x202c => InvisibleEntry {
            name: "POP DIRECTIONAL FORMATTING",
            severity: Severity::High,
        },
        0x202d => InvisibleEntry {
            name: "LEFT-TO-RIGHT OVERRIDE",
            severity: Severity::High,
        },
        0x202e => InvisibleEntry {
            name: "RIGHT-TO-LEFT OVERRIDE",
            severity: Severity::High,
        },
        0x2060 => InvisibleEntry {
            name: "WORD JOINER",
            severity: Severity::High,
        },
        0x2066 => InvisibleEntry {
            name: "LEFT-TO-RIGHT ISOLATE",
            severity: Severity::High,
        },
        0x2067 => InvisibleEntry {
            name: "RIGHT-TO-LEFT ISOLATE",
            severity: Severity::High,
        },
        0x2068 => InvisibleEntry {
            name: "FIRST STRONG ISOLATE",
            severity: Severity::High,
        },
        0x2069 => InvisibleEntry {
            name: "POP DIRECTIONAL ISOLATE",
            severity: Severity::High,
        },
        0x061c => InvisibleEntry {
            name: "ARABIC LETTER MARK",
            severity: Severity::High,
        },
        0x034f => InvisibleEntry {
            name: "COMBINING GRAPHEME JOINER",
            severity: Severity::Medium,
        },
        0x180e => InvisibleEntry {
            name: "MONGOLIAN VOWEL SEPARATOR",
            severity: Severity::Medium,
        },
        0x3164 => InvisibleEntry {
            name: "HANGUL FILLER",
            severity: Severity::Medium,
        },
        0xffa0 => InvisibleEntry {
            name: "HALFWIDTH HANGUL FILLER",
            severity: Severity::Medium,
        },
        0xfeff => InvisibleEntry {
            name: "ZERO WIDTH NO-BREAK SPACE / BOM",
            severity: Severity::High,
        },
        _ => return None,
    };
    Some(entry)
}

fn code_point_hex(codepoint: u32) -> String {
    format!("U+{codepoint:04X}")
}

pub fn hidden_unicode_count(text: &str) -> usize {
    text.char_indices()
        .filter(|(index, ch)| {
            let codepoint = *ch as u32;
            let is_leading_bom = codepoint == 0xfeff && *index == 0;
            is_invisible(codepoint).is_some() && !is_leading_bom
        })
        .count()
}

struct Occurrence {
    codepoint: u32,
    byte_index: usize,
    name: &'static str,
    severity: Severity,
    count: u32,
}

fn build_evidence(text: &str, first_byte_index: usize) -> String {
    let chars: Vec<(usize, char)> = text.char_indices().collect();
    let first_char_index = chars
        .iter()
        .position(|(byte_index, _)| *byte_index >= first_byte_index)
        .unwrap_or(chars.len());
    let start = first_char_index.saturating_sub(30);
    let end = (start + 90).min(chars.len());
    let mut snippet = String::new();
    for (_, ch) in &chars[start..end] {
        let codepoint = *ch as u32;
        if is_invisible(codepoint).is_some() {
            snippet.push('[');
            snippet.push_str(&code_point_hex(codepoint));
            snippet.push(']');
        } else {
            snippet.push(*ch);
        }
    }
    sanitize_for_display(&snippet, 180)
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct SanitizeUnicodeOptions {
    pub preserve_leading_bom: bool,
}

/// Removes hidden/invisible Unicode formatting characters and reports one
/// finding per removed character kind with its first position and count.
pub fn strip_hidden_unicode(text: &str, options: SanitizeUnicodeOptions) -> SanitizeResult {
    let mut cleaned = String::with_capacity(text.len());
    let mut occurrences: Vec<Occurrence> = Vec::new();
    let mut occurrence_indexes: HashMap<String, usize> = HashMap::new();

    for (byte_index, ch) in text.char_indices() {
        let codepoint = ch as u32;
        let entry = is_invisible(codepoint);
        let is_leading_bom = codepoint == 0xfeff && byte_index == 0;
        if let Some(entry) = entry {
            if !is_leading_bom {
                let key = format!("{codepoint}:{}", entry.name);
                if let Some(index) = occurrence_indexes.get(&key) {
                    occurrences[*index].count += 1;
                } else {
                    occurrence_indexes.insert(key, occurrences.len());
                    occurrences.push(Occurrence {
                        codepoint,
                        byte_index,
                        name: entry.name,
                        severity: entry.severity,
                        count: 1,
                    });
                }
            } else if options.preserve_leading_bom {
                cleaned.push(ch);
            }
        } else {
            cleaned.push(ch);
        }
    }

    let findings = occurrences
        .into_iter()
        .map(|occurrence| {
            let location = line_column_at(text, occurrence.byte_index);
            let hex = code_point_hex(occurrence.codepoint);
            let mut metadata = Map::new();
            metadata.insert("codepoint".to_string(), Value::String(hex.clone()));
            metadata.insert("count".to_string(), Value::from(occurrence.count));
            metadata.insert(
                "name".to_string(),
                Value::String(occurrence.name.to_string()),
            );
            Finding::new(
                "AIR-HIDDEN-UNICODE",
                occurrence.severity,
                format!("Hidden Unicode character: {} ({hex})", occurrence.name),
                format!(
                    "Removed {} invisible character(s) {hex} ({}) that can hide or smuggle instructions.",
                    occurrence.count, occurrence.name
                ),
                "hidden-content",
            )
            .with_location(location.line, location.column)
            .with_evidence(build_evidence(text, occurrence.byte_index))
            .with_remediation(
                "Strip invisible Unicode formatting characters from untrusted content before passing it to models or tools.",
            )
            .with_metadata(metadata)
        })
        .collect();

    SanitizeResult {
        text: cleaned,
        findings,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn strips_zero_width_and_reports_occurrences() {
        let input = "Hello \u{200B}world\u{200C}!\u{200B}";
        let result = strip_hidden_unicode(input, SanitizeUnicodeOptions::default());
        assert_eq!(result.text, "Hello world!");
        assert_eq!(result.findings.len(), 2);
        let zwsp = result
            .findings
            .iter()
            .find(|finding| finding.title.contains("ZERO WIDTH SPACE"))
            .expect("ZWSP finding");
        assert_eq!(zwsp.rule_id, "AIR-HIDDEN-UNICODE");
        assert_eq!(zwsp.severity, Severity::High);
        assert_eq!(zwsp.line, Some(1));
        assert_eq!(zwsp.column, Some(7));
        assert_eq!(
            zwsp.evidence.as_deref(),
            Some("Hello [U+200B]world[U+200C]![U+200B]")
        );
        let metadata = zwsp.metadata.as_ref().expect("metadata");
        assert_eq!(metadata.get("count"), Some(&Value::from(2)));
        assert_eq!(
            metadata.get("codepoint"),
            Some(&Value::String("U+200B".into()))
        );
    }

    #[test]
    fn removes_leading_bom_without_finding_unless_preserved() {
        let input = "\u{FEFF}hello";
        let removed = strip_hidden_unicode(input, SanitizeUnicodeOptions::default());
        assert_eq!(removed.text, "hello");
        assert!(removed.findings.is_empty());

        let preserved = strip_hidden_unicode(
            input,
            SanitizeUnicodeOptions {
                preserve_leading_bom: true,
            },
        );
        assert_eq!(preserved.text, "\u{FEFF}hello");
        assert!(preserved.findings.is_empty());
    }

    #[test]
    fn detects_unicode_tag_characters_and_bidi_controls() {
        let tag = "\u{E0041}";
        let bidi = "\u{202E}evil";
        let result = strip_hidden_unicode(
            &format!("a{tag}b{bidi}c"),
            SanitizeUnicodeOptions::default(),
        );
        assert_eq!(result.text, "abevilc");
        let tag_finding = result
            .findings
            .iter()
            .find(|finding| finding.title.contains("UNICODE TAG CHARACTER"))
            .expect("tag finding");
        assert_eq!(tag_finding.severity, Severity::High);
        let bidi_finding = result
            .findings
            .iter()
            .find(|finding| finding.title.contains("RIGHT-TO-LEFT OVERRIDE"))
            .expect("bidi finding");
        assert_eq!(bidi_finding.severity, Severity::High);
    }

    #[test]
    fn counts_hidden_characters_without_counting_file_bom() {
        assert_eq!(hidden_unicode_count("\u{FEFF}ok\u{200B}"), 1);
        assert_eq!(hidden_unicode_count("ok"), 0);
    }
}

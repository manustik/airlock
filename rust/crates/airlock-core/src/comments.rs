use std::ops::Range;
use std::sync::LazyLock;

use regex::Regex;

static HTML_COMMENT_RE: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"<!--([\s\S]*?)-->").expect("valid HTML comment regex"));

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct HtmlCommentSpan {
    pub content: String,
    pub start: usize,
    pub end: usize,
}

/// Extracts HTML comments with byte offsets, mirroring `comments.ts`.
pub fn extract_html_comments(source: &str) -> Vec<HtmlCommentSpan> {
    HTML_COMMENT_RE
        .captures_iter(source)
        .filter_map(|captures| {
            let whole = captures.get(0)?;
            let content = captures.get(1).map_or("", |m| m.as_str()).to_string();
            Some(HtmlCommentSpan {
                content,
                start: whole.start(),
                end: whole.end(),
            })
        })
        .collect()
}

/// Removes non-overlapping ranges from `source` (sorted copy).
pub fn strip_ranges(source: &str, ranges: &[Range<usize>], replacement: &str) -> String {
    if ranges.is_empty() {
        return source.to_string();
    }
    let mut sorted: Vec<&Range<usize>> = ranges.iter().collect();
    sorted.sort_by_key(|range| range.start);
    let mut output = String::with_capacity(source.len());
    let mut cursor = 0usize;
    for range in sorted {
        if range.start < cursor || range.end > source.len() || range.start > range.end {
            continue;
        }
        output.push_str(&source[cursor..range.start]);
        output.push_str(replacement);
        cursor = range.end;
    }
    output.push_str(&source[cursor..]);
    output
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn extracts_comment_contents_and_offsets() {
        let source = "a<!-- hello -->b<!--<b>second</b>-->c";
        let comments = extract_html_comments(source);
        assert_eq!(comments.len(), 2);
        assert_eq!(comments[0].content, " hello ");
        assert_eq!(
            &source[comments[0].start..comments[0].end],
            "<!-- hello -->"
        );
        assert_eq!(comments[1].content, "<b>second</b>");
        assert_eq!(
            &source[comments[1].start..comments[1].end],
            "<!--<b>second</b>-->"
        );
    }

    #[test]
    fn strips_sorted_non_overlapping_ranges() {
        let source = "hello <!-- x --> world <!-- y -->!";
        let comments = extract_html_comments(source);
        let ranges: Vec<Range<usize>> = comments
            .iter()
            .map(|comment| comment.start..comment.end)
            .collect();
        assert_eq!(strip_ranges(source, &ranges, ""), "hello  world !");
        assert_eq!(
            strip_ranges(source, &ranges, "[redacted]"),
            "hello [redacted] world [redacted]!"
        );
        assert_eq!(strip_ranges(source, &[], ""), source);
    }
}

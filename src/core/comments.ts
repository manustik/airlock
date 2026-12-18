export interface HtmlCommentSpan {
  content: string;
  start: number;
  end: number;
}

const HTML_COMMENT = /<!--([\s\S]*?)-->/g;

export function extractHtmlComments(source: string): HtmlCommentSpan[] {
  const comments: HtmlCommentSpan[] = [];
  HTML_COMMENT.lastIndex = 0;
  for (const match of source.matchAll(HTML_COMMENT)) {
    const index = match.index ?? 0;
    comments.push({
      content: match[1] ?? '',
      start: index,
      end: index + match[0].length,
    });
  }
  return comments;
}

export function stripRanges(
  source: string,
  ranges: Array<{ start: number; end: number }>,
  replacement = '',
): string {
  if (ranges.length === 0) return source;
  const sorted = [...ranges].sort((a, b) => a.start - b.start);
  let output = '';
  let cursor = 0;
  for (const range of sorted) {
    if (range.start < cursor) continue;
    output += source.slice(cursor, range.start);
    output += replacement;
    cursor = range.end;
  }
  output += source.slice(cursor);
  return output;
}

//! Range anchors inside one stable node (docs/COMMENT-RANGE-ANCHOR-PROPOSAL.md).
//!
//! An anchor is a half-open range of Unicode scalars in a text container's text, checked
//! at a base revision against the node's content hash and the selected quote. It is moved
//! only through verified rich-text patches. Insertion at a boundary stays outside the
//! range, insertion strictly inside extends it, and any deletion that overlaps it, or any
//! edit other than a text or property change of the whole container, leaves it
//! unresolved. Quote and context search only suggests a range for a person to confirm.
//!
//! `map_position` and the quote search come from Asten's `asten-blocks` (MIT, same owner).
//! Its spans keep boundary inserts inside and shrink at deletions; these do not.

use crate::richtext::fingerprint;
use engine_shared::richtext::{RichTextEdit, RichTextPatch, TextOp};
use serde::{Deserialize, Serialize};
use serde_json::Value;

/// Longest quote, and longest context on each side, in UTF-8 bytes.
pub const MAX_QUOTE_BYTES: usize = 4096;
pub const MAX_CONTEXT_BYTES: usize = 256;

/// A checked range in one node's text.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RangeAnchor {
    /// [`fingerprint`] of the node's content at the base revision.
    pub content_hash: String,
    pub start: u32,
    pub end: u32,
    pub quote: String,
}

#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum AnchorError {
    #[error("the content is not a text container without inline nodes")]
    Unsupported,
    #[error("the content does not match the anchor's content hash")]
    HashMismatch,
    #[error("the range is outside the text or reversed")]
    Bounds,
    #[error("the quote is not the text in the range")]
    QuoteMismatch,
    #[error("the quote or its context is too long")]
    TooLong,
}

/// The text a range counts in: a paragraph, heading or code block whose children are all
/// text nodes. Inline nodes (hard breaks, images, equations) are not supported, so no
/// offset can fall inside one.
pub fn text_of(content: &Value) -> Option<String> {
    if !matches!(
        content["type"].as_str(),
        Some("paragraph" | "heading" | "codeBlock")
    ) {
        return None;
    }
    let mut out = String::new();
    for child in content["content"].as_array().map_or(&[][..], Vec::as_slice) {
        if child["type"] != "text" || child.get("content").is_some() {
            return None;
        }
        out.push_str(child["text"].as_str()?);
    }
    Some(out)
}

/// The anchor for `start..end` of `content`, with its quote.
pub fn anchor(content: &Value, start: u32, end: u32) -> Result<RangeAnchor, AnchorError> {
    let text = text_of(content).ok_or(AnchorError::Unsupported)?;
    let quote = slice(&text, start, end).ok_or(AnchorError::Bounds)?;
    if quote.len() > MAX_QUOTE_BYTES {
        return Err(AnchorError::TooLong);
    }
    Ok(RangeAnchor {
        content_hash: fingerprint(content),
        start,
        end,
        quote: quote.into(),
    })
}

/// Check `anchor` against the node's content at its base revision: hash, bounds and
/// quote together.
pub fn check(content: &Value, anchor: &RangeAnchor) -> Result<(), AnchorError> {
    let text = text_of(content).ok_or(AnchorError::Unsupported)?;
    if fingerprint(content) != anchor.content_hash {
        return Err(AnchorError::HashMismatch);
    }
    if anchor.quote.len() > MAX_QUOTE_BYTES {
        return Err(AnchorError::TooLong);
    }
    match slice(&text, anchor.start, anchor.end) {
        None => Err(AnchorError::Bounds),
        Some(q) if q != anchor.quote => Err(AnchorError::QuoteMismatch),
        Some(_) => Ok(()),
    }
}

fn slice(text: &str, start: u32, end: u32) -> Option<&str> {
    if start > end {
        return None;
    }
    let at = |n: u32| {
        text.char_indices()
            .map(|(i, _)| i)
            .chain(std::iter::once(text.len()))
            .nth(n as usize)
    };
    Some(&text[at(start)?..at(end)?])
}

/// Which side of text inserted exactly at a position the position stays on.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Bias {
    /// Before the inserted text.
    Left,
    /// After the inserted text.
    Right,
}

/// Map a scalar position through text ops. `None` when the position is inside deleted text.
pub fn map_position(ops: &[TextOp], position: u32, bias: Bias) -> Option<u32> {
    let mut old = 0u32;
    let mut new = 0u32;
    for op in ops {
        match op {
            TextOp::Retain { count, .. } => {
                let count = *count as u32;
                if position < old + count || (position == old + count && bias == Bias::Left) {
                    return Some(new + (position - old));
                }
                old += count;
                new += count;
            }
            TextOp::Delete { count } => {
                let count = *count as u32;
                if position == old {
                    return Some(new);
                }
                if position < old + count {
                    return None;
                }
                old += count;
                if position == old && bias == Bias::Left {
                    return Some(new);
                }
            }
            TextOp::Insert { text, .. } => {
                if position == old && bias == Bias::Left {
                    return Some(new);
                }
                new += text.chars().count() as u32;
            }
        }
    }
    Some(new + position.saturating_sub(old))
}

/// Map `start..end` through text ops: boundary inserts stay outside, a deletion that
/// overlaps the range (or holds an empty range strictly inside it) leaves it unresolved.
pub fn map_ops(ops: &[TextOp], start: u32, end: u32) -> Option<(u32, u32)> {
    let mut old = 0u32;
    for op in ops {
        match op {
            TextOp::Retain { count, .. } => old += *count as u32,
            TextOp::Delete { count } => {
                let (lo, hi) = (old, old + *count as u32);
                let hit = if start == end {
                    lo < start && start < hi
                } else {
                    lo < end && start < hi
                };
                if hit {
                    return None;
                }
                old = hi;
            }
            TextOp::Insert { .. } => {}
        }
    }
    if start == end {
        let p = map_position(ops, start, Bias::Left)?;
        return Some((p, p));
    }
    Some((
        map_position(ops, start, Bias::Right)?,
        map_position(ops, end, Bias::Left)?,
    ))
}

/// Map `start..end` through one verified patch of the node's content. Only a patch that
/// edits the container's own text (and perhaps its attributes) can move a range; any
/// other edit leaves it unresolved.
pub fn map_patch(patch: &RichTextPatch, start: u32, end: u32) -> Option<(u32, u32)> {
    let mut range = (start, end);
    for edit in &patch.edits {
        match edit {
            RichTextEdit::Props { path, .. } if path.is_empty() => {}
            RichTextEdit::Text { path, ops } if path.is_empty() => {
                range = map_ops(ops, range.0, range.1)?;
            }
            _ => return None,
        }
    }
    Some(range)
}

/// A range found by searching for an anchor's quote. Never applied without a person's
/// confirmation.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Suggestion {
    pub start: u32,
    pub end: u32,
    /// The quote matched exactly rather than approximately.
    pub exact: bool,
    /// Another candidate scored the same, so the choice is ambiguous.
    pub ambiguous: bool,
}

/// Search `text` for `quote`, preferring the occurrence whose surroundings best agree with
/// `before` and `after`, then a close approximate match. Offsets are in scalars.
pub fn suggest(quote: &str, before: &str, after: &str, text: &str) -> Option<Suggestion> {
    let quote_chars: Vec<char> = quote.chars().collect();
    if quote_chars.is_empty()
        || quote.len() > MAX_QUOTE_BYTES
        || before.len() > MAX_CONTEXT_BYTES
        || after.len() > MAX_CONTEXT_BYTES
    {
        return None;
    }
    let text_chars: Vec<char> = text.chars().collect();
    let before_chars: Vec<char> = before.chars().collect();
    let after_chars: Vec<char> = after.chars().collect();
    let mut best = Best::default();
    if text_chars.len() >= quote_chars.len() {
        for start in 0..=text_chars.len() - quote_chars.len() {
            if text_chars[start..start + quote_chars.len()] != quote_chars[..] {
                continue;
            }
            let end = start + quote_chars.len();
            best.offer(
                start,
                end,
                context_agreement(&text_chars, start, end, &before_chars, &after_chars),
            );
        }
    }
    if let Some(s) = best.suggestion(true) {
        return Some(s);
    }

    // Windows within ±25% of the quote length, normalised edit distance ≤ 0.25. Only the
    // head of a long quote is matched (the cost is cubic in its length), and very long
    // texts are not searched.
    const FUZZY_HEAD: usize = 64;
    const FUZZY_MAX_TEXT: usize = 20_000;
    if text_chars.is_empty() || text_chars.len() > FUZZY_MAX_TEXT {
        return None;
    }
    let head: Vec<char> = quote_chars.iter().take(FUZZY_HEAD).copied().collect();
    let tail_len = quote_chars.len() - head.len();
    let min_len = (head.len() * 3 / 4).max(1);
    let max_len = head.len() * 5 / 4 + 1;
    for start in 0..text_chars.len() {
        for len in min_len..=max_len {
            let end = start + len;
            if end > text_chars.len() {
                break;
            }
            let Some(distance) = levenshtein(&text_chars[start..end], &head, head.len() / 4 + 1)
            else {
                continue;
            };
            let normalised = distance as f64 / head.len().max(1) as f64;
            if normalised > 0.25 {
                continue;
            }
            let end = (end + tail_len).min(text_chars.len());
            let score = (1.0 - normalised)
                + 0.5 * context_agreement(&text_chars, start, end, &before_chars, &after_chars);
            best.offer(start, end, score);
        }
    }
    best.suggestion(false)
}

#[derive(Default)]
struct Best {
    top: Option<(usize, usize, f64)>,
    ties: bool,
}

impl Best {
    fn offer(&mut self, start: usize, end: usize, score: f64) {
        match self.top {
            Some((s, e, top)) if score == top && (s, e) != (start, end) => self.ties = true,
            Some((_, _, top)) if score <= top => {}
            _ => {
                self.top = Some((start, end, score));
                self.ties = false;
            }
        }
    }

    fn suggestion(&self, exact: bool) -> Option<Suggestion> {
        self.top.map(|(start, end, _)| Suggestion {
            start: start as u32,
            end: end as u32,
            exact,
            ambiguous: self.ties,
        })
    }
}

/// How much of the remembered context matches around a candidate, in `[0, 1]`.
fn context_agreement(
    text: &[char],
    start: usize,
    end: usize,
    before: &[char],
    after: &[char],
) -> f64 {
    let mut matched = 0usize;
    let mut total = 0usize;
    for (offset, expected) in before.iter().rev().enumerate() {
        total += 1;
        if start > offset && text[start - 1 - offset] == *expected {
            matched += 1;
        }
    }
    for (offset, expected) in after.iter().enumerate() {
        total += 1;
        if end + offset < text.len() && text[end + offset] == *expected {
            matched += 1;
        }
    }
    if total == 0 {
        0.5
    } else {
        matched as f64 / total as f64
    }
}

/// Levenshtein distance, `None` once it exceeds `limit`.
fn levenshtein(a: &[char], b: &[char], limit: usize) -> Option<usize> {
    if a.len().abs_diff(b.len()) > limit {
        return None;
    }
    let mut previous: Vec<usize> = (0..=b.len()).collect();
    let mut current = vec![0; b.len() + 1];
    for (i, ca) in a.iter().enumerate() {
        current[0] = i + 1;
        let mut row_min = current[0];
        for (j, cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            current[j + 1] = (previous[j] + cost)
                .min(previous[j + 1] + 1)
                .min(current[j] + 1);
            row_min = row_min.min(current[j + 1]);
        }
        if row_min > limit {
            return None;
        }
        std::mem::swap(&mut previous, &mut current);
    }
    let distance = previous[b.len()];
    (distance <= limit).then_some(distance)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::richtext::{apply_patch, make_patch};
    use proptest::prelude::*;
    use serde_json::json;

    fn para(text: &str) -> Value {
        if text.is_empty() {
            return json!({"type": "paragraph"});
        }
        json!({"type": "paragraph", "content": [{"type": "text", "text": text}]})
    }

    fn moved(before: &str, after: &str, start: u32, end: u32) -> Option<(u32, u32)> {
        let patch = make_patch(&para(before), &para(after)).unwrap();
        map_patch(&patch, start, end)
    }

    #[test]
    fn boundary_inserts_stay_outside_and_inner_inserts_extend() {
        // "hello world", anchor "world" = 6..11.
        assert_eq!(
            moved("hello world", "hello big world", 6, 11),
            Some((10, 15))
        );
        assert_eq!(moved("hello world", "hello world!", 6, 11), Some((6, 11)));
        assert_eq!(moved("hello world", "hello wo-rld", 6, 11), Some((6, 12)));
        assert_eq!(
            moved("hello world", "say hello world", 6, 11),
            Some((10, 15))
        );
        // An empty range stays empty, before text inserted at it.
        assert_eq!(moved("ab", "aXb", 1, 1), Some((1, 1)));
    }

    #[test]
    fn overlapping_deletes_and_structure_changes_are_unresolved() {
        assert_eq!(moved("hello world", "hello wld", 6, 11), None);
        assert_eq!(moved("hello world", "hello", 6, 11), None);
        assert_eq!(moved("hello world", "world", 6, 11), Some((0, 5)));
        assert_eq!(moved("abc", "c", 1, 1), None);
        // Bold on part of the text restyles retained text; the range keeps its text.
        let bold = json!({"type": "paragraph", "content": [
            {"type": "text", "text": "hello "},
            {"type": "text", "text": "world", "marks": [{"type": "bold"}]}]});
        let patch = make_patch(&para("hello world"), &bold).unwrap();
        assert_eq!(apply_patch(&para("hello world"), &patch).unwrap(), bold);
        let (s, e) = map_patch(&patch, 6, 11).unwrap();
        assert_eq!(slice(&text_of(&bold).unwrap(), s, e), Some("world"));
        // A hard break turns the container into one the text ops cannot address.
        let broken = json!({"type": "paragraph", "content": [
            {"type": "text", "text": "hello"}, {"type": "hardBreak"}, {"type": "text", "text": " world"}]});
        assert_eq!(
            map_patch(&make_patch(&para("hello world"), &broken).unwrap(), 6, 11),
            None
        );
    }

    #[test]
    fn anchors_check_hash_bounds_and_quote_on_scalars() {
        let content = para("বাংলা 👩🏽‍🔬 e\u{301}");
        let a = anchor(&content, 6, 10).unwrap();
        assert_eq!(a.quote, "👩🏽‍🔬");
        assert_eq!(check(&content, &a), Ok(()));
        let mut wrong = a.clone();
        wrong.quote = "x".into();
        assert_eq!(check(&content, &wrong), Err(AnchorError::QuoteMismatch));
        assert_eq!(anchor(&content, 5, 99), Err(AnchorError::Bounds));
        assert_eq!(anchor(&content, 6, 5), Err(AnchorError::Bounds));
        assert_eq!(check(&para("other"), &a), Err(AnchorError::HashMismatch));
        let atom = json!({"type": "paragraph", "content": [
            {"type": "text", "text": "a"}, {"type": "hardBreak"}, {"type": "text", "text": "b"}]});
        assert_eq!(anchor(&atom, 0, 1), Err(AnchorError::Unsupported));
        assert_eq!(
            anchor(&json!({"type": "image"}), 0, 0),
            Err(AnchorError::Unsupported)
        );
        assert!(anchor(&para(""), 0, 0).is_ok());
    }

    #[test]
    fn suggestions_prefer_context_and_flag_ties() {
        let text = "Later, Mira pushed her black hair out of her eyes and smiled.";
        let s = suggest("black hair", "pushed her ", " out", text).unwrap();
        assert_eq!(
            (s.start, s.end, s.exact, s.ambiguous),
            (23, 33, true, false)
        );
        let s = suggest("blak hair", "pushed her ", " out", text).unwrap();
        assert_eq!((s.start, s.end, s.exact), (23, 33, false));
        assert_eq!(suggest("auburn braid", "", "", text), None);
        let s = suggest("ring", "the ", " again", "the ring, the ring again").unwrap();
        assert_eq!((s.start, s.end, s.ambiguous), (14, 18, false));
        let s = suggest("ring", "", "", "a ring, a ring").unwrap();
        assert_eq!((s.start, s.ambiguous), (2, true));
    }

    /// Reference: tag each old scalar with its index, replay the ops, and read the range
    /// back from where the tags land.
    fn reference(ops: &[TextOp], old_len: u32, start: u32, end: u32) -> Option<(u32, u32)> {
        let mut tags: Vec<Option<u32>> = Vec::new();
        let mut old = 0u32;
        for op in ops {
            match op {
                TextOp::Retain { count, .. } => {
                    tags.extend((old..old + *count as u32).map(Some));
                    old += *count as u32;
                }
                TextOp::Delete { count } => {
                    let hi = old + *count as u32;
                    let hit = if start == end {
                        old < start && start < hi
                    } else {
                        old < end && start < hi
                    };
                    if hit {
                        return None;
                    }
                    old = hi;
                }
                TextOp::Insert { text, .. } => {
                    tags.extend(std::iter::repeat_n(None, text.chars().count()))
                }
            }
        }
        tags.extend((old..old_len).map(Some));
        // The first kept scalar at or after `start`, and the position after the last kept
        // scalar before `end`; inserted scalars between them are inside.
        let s = tags
            .iter()
            .position(|t| t.is_some_and(|t| t >= start))
            .unwrap_or(tags.len()) as u32;
        let e = tags
            .iter()
            .rposition(|t| t.is_some_and(|t| t < end))
            .map_or(0, |i| i + 1) as u32;
        if start == end {
            // Before anything inserted at the position.
            let p = tags
                .iter()
                .position(|t| t.is_some_and(|t| t >= start))
                .unwrap_or(tags.len());
            let p = tags[..p]
                .iter()
                .rposition(Option::is_some)
                .map_or(0, |i| i + 1) as u32;
            return Some((p, p));
        }
        Some((s, e.max(s)))
    }

    proptest! {
        #![proptest_config(ProptestConfig::with_cases(512))]
        #[test]
        fn mapping_matches_replaying_the_patch(
            before in "[ab ]{0,12}", after in "[ab ]{0,12}", a in 0u32..13, b in 0u32..13
        ) {
            let n = before.chars().count() as u32;
            let (start, end) = (a.min(b).min(n), a.max(b).min(n));
            // `make_patch` refuses a patch whose replay would not equal `after` (to an
            // empty paragraph, for one); only verified patches move anchors.
            let patch = make_patch(&para(&before), &para(&after));
            prop_assume!(patch.is_some());
            let patch = patch.unwrap();
            prop_assume!(patch.edits.iter().all(|e| matches!(e, RichTextEdit::Text { path, .. } if path.is_empty())));
            let ops: Vec<TextOp> = patch.edits.iter().flat_map(|e| match e {
                RichTextEdit::Text { ops, .. } => ops.clone(),
                _ => vec![],
            }).collect();
            let got = map_patch(&patch, start, end);
            prop_assert_eq!(got, reference(&ops, n, start, end));
            if let Some((s, e)) = got {
                prop_assert!(s <= e && e <= after.chars().count() as u32);
            }
        }
    }
}

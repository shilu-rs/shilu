//! Dynamic ranges keep the original commitments even when a sentence
//! straddles two witnesses. A range is never hashed as a synthetic quote.
use super::span_page::{Anchor, Page};
use super::*;
use std::ops::Range;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Slice {
    w: Id,
    offset: usize,
    length: usize,
}

fn sentence(text: &str, hit: Range<usize>, len: usize) -> Range<usize> {
    let boundary = |i: usize, c: char| {
        if c == '.'
            && text
                .as_bytes()
                .get(i + 1)
                .is_some_and(u8::is_ascii_alphanumeric)
        {
            return false;
        }
        matches!(
            c,
            '\n' | '\r' | '.' | '?' | '!' | ';' | '。' | '！' | '？' | '；'
        )
    };
    // Bound context inspection even for long lines with thousands of hits.
    let lower = text.ceil_char_boundary(hit.start.saturating_sub(len));
    let upper = text.floor_char_boundary((hit.end + len).min(text.len()));
    let lo = text[lower..hit.start]
        .char_indices()
        .rev()
        .find(|&(i, c)| boundary(lower + i, c))
        .map_or(lower, |(i, c)| lower + i + c.len_utf8());
    let hi = text[hit.end..upper]
        .char_indices()
        .find(|&(i, c)| boundary(hit.end + i, c))
        .map_or(upper, |(i, c)| hit.end + i + c.len_utf8());
    let hi = hit.end + text[hit.end..hi].trim_end().len();
    let lo = hit.start - text[lo..hit.start].trim_start().len();
    let len = len.max(hit.len());
    let start = hit
        .start
        .saturating_sub((len - hit.len()) / 2)
        .min(hi.saturating_sub(len))
        .max(lo);
    let start = text.ceil_char_boundary(start);
    start..text.floor_char_boundary((start + len).min(hi))
}

fn hits(text: &str, query: &str, focus: Range<usize>, len: usize) -> BTreeSet<(usize, usize)> {
    // ASCII case folding preserves all UTF-8 byte offsets. Prefer the literal
    // phrase, then individual query words for natural-language probes.
    let lower = text.to_ascii_lowercase();
    let needle = query.trim().to_ascii_lowercase();
    let mut out = BTreeSet::<(usize, usize)>::new();
    let mut collect = |term: &str| {
        let mut found = false;
        for (at, _) in lower.match_indices(term) {
            let end = at + term.len();
            if end > focus.start && at < focus.end {
                found = true;
                // Repeated terms already covered by a selected sentence
                // should not create a sliding window for every byte.
                if out
                    .range(..=(at, usize::MAX))
                    .next_back()
                    .is_some_and(|&(_, hi)| hi >= end)
                {
                    continue;
                }
                let span = sentence(text, at..end, len);
                out.insert((span.start, span.end));
            }
        }
        found
    };
    if !collect(&needle) {
        // Use original byte substrings for the fallback, including
        // overlapping CJK bigrams when a question has no word separators.
        let tokens = lexical::tokenize(&needle);
        let words = tokens.split_whitespace().collect::<Vec<_>>();
        let mut terms = BTreeSet::new();
        let single = |word: &str| !word.is_ascii() && word.chars().count() == 1;
        for (i, &word) in words.iter().enumerate() {
            if single(word) {
                if let Some(next) = words.get(i + 1).filter(|s| single(s)) {
                    terms.insert(format!("{word}{next}"));
                }
            } else if !matches!(
                word,
                "a" | "an"
                    | "the"
                    | "and"
                    | "of"
                    | "to"
                    | "in"
                    | "is"
                    | "on"
                    | "at"
                    | "what"
                    | "which"
                    | "did"
                    | "who"
                    | "when"
                    | "where"
                    | "how"
            ) {
                terms.insert(word.to_owned());
            }
        }
        for term in terms {
            collect(&term);
        }
    }
    out
}

impl Page<'_> {
    pub(super) fn spans(&mut self) -> Result<()> {
        let r = self.request;
        ensure!(
            r.ranges.is_some() == r.query.trim().is_empty(),
            "choose query or ranges"
        );
        let slices = if let Some(ranges) = &r.ranges {
            ensure!(
                r.witnesses.is_none()
                    && r.witness == 0
                    && r.offset == 0
                    && (1..=32).contains(&ranges.len()),
                "range batch bounds"
            );
            ranges
                .iter()
                .cloned()
                .map(serde_json::from_value)
                .collect::<serde_json::Result<Vec<Slice>>>()?
        } else {
            ensure!(
                r.witnesses.is_none() || r.witness == 0,
                "ambiguous witnesses"
            );
            let ids = r
                .witnesses
                .as_deref()
                .unwrap_or(std::slice::from_ref(&r.witness));
            ensure!(
                !ids.is_empty() && ids.len() <= 32 && ids.iter().all(|&w| w > 0) && r.offset == 0,
                "spans requires witnesses"
            );
            ids.iter()
                .map(|&w| Slice {
                    w,
                    offset: r.offset,
                    length: r.length.unwrap_or(384),
                })
                .collect()
        };
        let mut anchors = BTreeMap::new();
        for slice in &slices {
            let Some(a) = self.anchor(slice.w)? else {
                self.block();
                return Ok(());
            };
            ensure!(
                (1..=6000).contains(&slice.length) && slice.offset < a.info.len,
                "range bounds"
            );
            if r.ranges.is_some() {
                ensure!(
                    slice.length <= a.info.len - slice.offset,
                    "range exceeds witness"
                );
            }
            anchors.insert(a.w, a);
        }
        let mut pos = 0;
        if r.ranges.is_some() {
            let mut items = vec![];
            for slice in &slices {
                let a = &anchors[&slice.w];
                let bytes = self.read(a, slice.offset, slice.length)?;
                items.push(a.slice(slice.offset, &bytes)?);
            }
            for (pos, item) in items.into_iter().enumerate().skip(r.start) {
                if !self.push(vec![item], pos)? {
                    break;
                }
            }
            return Ok(());
        }
        let mut seen = BTreeSet::new();
        for slice in slices {
            let center = &anchors[&slice.w];
            let len = slice.length;
            let prev = self.adjacent(center, true)?;
            let next = self.adjacent(center, false)?;
            let mut blocks = vec![];
            let mut bytes = vec![];
            let mut focus = 0..0;
            for a in prev.iter().chain([center]).chain(next.iter()) {
                let start = bytes.len();
                ensure!(a.info.len <= 65536, "oversize text witness");
                for offset in (0..a.info.len).step_by(6000) {
                    bytes.extend(self.read(a, offset, 6000)?);
                }
                ensure!(hash(&bytes[start..]) == a.meta.quote, "quote mismatch");
                if a.w == center.w {
                    focus = start..bytes.len()
                }
                blocks.push((a, start..bytes.len()));
            }
            let origin = blocks[0].0.unit_start();
            for (lo, hi) in hits(std::str::from_utf8(&bytes)?, &r.query, focus, len) {
                if !seen.insert((center.info.u, origin + lo, origin + hi)) {
                    continue;
                }
                if pos >= r.start {
                    let mut group = vec![];
                    for (a, range) in &blocks {
                        let start = lo.max(range.start);
                        let end = hi.min(range.end);
                        if start < end {
                            let mut item = a.slice(start - range.start, &bytes[start..end])?;
                            item["span_start"] = json!(origin + lo);
                            item["span_end"] = json!(origin + hi);
                            group.push(item);
                        }
                    }
                    if !self.push(group, pos)? {
                        return Ok(());
                    }
                }
                pos += 1;
            }
        }
        Ok(())
    }

    fn adjacent(&mut self, center: &Anchor, prev: bool) -> Result<Option<Anchor>> {
        let i = &center.info;
        if i.kind != 1 {
            return Ok(None);
        }
        let sql = if prev {
            "SELECT max(w) FROM doc WHERE u=? AND kind=1 AND w<?"
        } else {
            "SELECT min(w) FROM doc WHERE u=? AND kind=1 AND w>?"
        };
        let id: Option<Id> = self
            .index
            .db
            .prepare_cached(sql)?
            .query_row(params![i.u, center.w], |row| row.get(0))?;
        let Some(w) = id else { return Ok(None) };
        Ok(self.anchor(w)?.filter(|a| {
            let j = &a.info;
            i.u == j.u
                && i.r == j.r
                && i.ns == j.ns
                && i.source == j.source
                && j.kind == 1
                && if prev {
                    j.start + j.len == i.start
                } else {
                    i.start + i.len == j.start
                }
        }))
    }
}

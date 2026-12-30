//! Evidence annotations. All coordinates refer to the unmodified unit.
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct Injection(pub usize, pub usize, pub String);

const TAGS: [&str; 4] = [
    "system-reminder",
    "environment_context",
    "user_instructions",
    "user_memories",
];

/// Recognize complete outer elements on line boundaries. Only contiguous
/// runs touching a document edge are host envelopes.
pub fn detect_injection_spans(raw: &str) -> Vec<Injection> {
    if !raw.contains('<') {
        return vec![];
    }
    let mut fence = None;
    let mut stack = Vec::new();
    let mut found = Vec::new();
    let mut pos = 0;
    for line in raw.split_inclusive('\n') {
        let base = pos;
        pos += line.len();
        let body = line.trim_start();
        if let Some((delimiter, n)) = fence {
            if body.trim().len() >= n && body.trim().trim_matches(delimiter).is_empty() {
                fence = None
            }
            continue;
        }
        if body.starts_with("```") || body.starts_with("~~~") {
            let c = body.chars().next().unwrap();
            fence = Some((c, body.len() - body.trim_start_matches(c).len()));
            continue;
        }
        for (i, _) in line.match_indices('<') {
            let rest = &line[i + 1..];
            let close = rest.starts_with('/');
            let rest = rest.strip_prefix('/').unwrap_or(rest);
            let Some(tag) = TAGS
                .into_iter()
                .find(|t| rest.strip_prefix(t).is_some_and(|r| r.starts_with('>')))
            else {
                continue;
            };
            if !close {
                stack.push((tag, base + i, line[..i].trim().is_empty()));
            } else if let Some((open, start, alone)) = stack.pop() {
                if open != tag {
                    return vec![];
                }
                let end = i + tag.len() + 3;
                if stack.is_empty() && alone && line[end..].trim().is_empty() {
                    found.push(Injection(start, base + end, tag.into()));
                }
            }
        }
    }
    let mut left = 0;
    let mut right = raw.len();
    for span in &found {
        if !raw[left..span.0].trim().is_empty() {
            break;
        }
        left = span.1;
    }
    for span in found.iter().rev() {
        if !raw[span.1..right].trim().is_empty() {
            break;
        }
        right = span.0;
    }
    found.retain(|s| s.1 <= left || s.0 >= right);
    found
}

pub fn relative(
    spans: &[Injection],
    offset: usize,
    len: usize,
) -> impl Iterator<Item = Injection> + '_ {
    spans.iter().filter_map(move |Injection(a, b, tag)| {
        let lo = a.saturating_sub(offset);
        let hi = b.saturating_sub(offset).min(len);
        (lo < hi).then(|| Injection(lo, hi, tag.clone()))
    })
}

pub fn masked(bytes: &[u8], spans: &[Injection]) -> Vec<u8> {
    let mut v = bytes.to_vec();
    for Injection(a, b, _) in relative(spans, 0, bytes.len()) {
        v[a..b].fill(b' ');
    }
    v
}

pub fn display(raw: &str, offset: usize, spans: &[Injection]) -> String {
    let mut text = String::new();
    let mut last = 0;
    for Injection(a, b, tag) in relative(spans, offset, raw.len()) {
        text.push_str(&raw[last..a]);
        text.push_str(&format!(
            "[host-injected span: <{tag}>, {} bytes, not user-authored]",
            b - a
        ));
        last = b;
    }
    text.push_str(&raw[last..]);
    text
}

pub fn echoes(reply: &str, injected: &str) -> bool {
    let chars = |s: &str| crate::text::fold(s).chars().collect::<Vec<_>>();
    let reference = chars(injected);
    let grams: HashSet<_> = reference.windows(5).collect();
    let reply = chars(reply);
    reply.len() >= 5
        && reply.windows(5).filter(|g| grams.contains(*g)).count() * 5 >= (reply.len() - 4) * 3
}

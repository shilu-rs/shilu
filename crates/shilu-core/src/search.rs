//! Pure lexical query parsing and byte-coordinate excerpt selection.
use crate::text::{self, tokenize, unspaced as cjk_char};
use std::collections::BTreeSet;
pub fn cjk(word: &str) -> bool {
    word.chars().next().is_some_and(cjk_char)
}

fn stop(word: &str) -> bool {
    const STOP: &str = "a an the and or but of from in on to by at into for with as this these those that which what who when where why how is was were are be been being has have had did do does can could would should will may might about there here me my i am we you your he she his her their they them it its s t re ve ll d any some tell please much many most more than";
    STOP.split_ascii_whitespace().any(|w| w == word)
}
fn term(w: &str) -> String {
    // Preserve prefix retrieval for long ASCII identifiers. FTS5 owns
    // inflection handling and the unstemmed surface controls exact boosts.
    if w.len() >= 4 && w.bytes().all(|c| c.is_ascii_alphabetic()) {
        format!("\"{w}\"*")
    } else {
        format!("\"{w}\"")
    }
}

fn cjk_stop(word: &str) -> bool {
    "的了是吗呢啊在和与我他她有过请不".contains(word)
}

// Mark both positions of a stop phrase. Dropping only the phrase itself
// still leaves overlaps like 次讨 in 上次讨论. Never join across a gap.
fn cjk_topics(words: &[&str]) -> Vec<bool> {
    let mut content: Vec<_> = words.iter().map(|w| cjk(w)).collect();
    for (i, pair) in words.windows(2).enumerate() {
        const PHRASES: &str = "什么 怎么 哪些 如何 是否 时候 哪里 哪个 可以 多少 为何 请问 目前 最近 一个 这个 那个 他们 我们 现在 有关 关于 以及 中的 上次 讨论";
        if cjk(pair[0])
            && PHRASES
                .split_whitespace()
                .any(|phrase| phrase.strip_prefix(pair[0]) == Some(pair[1]))
        {
            content[i] = false;
            content[i + 1] = false;
        }
    }
    // Keep particles inside lexical compounds. In a discussion question,
    // avoid matching across the conjunction between two multi-character topics.
    let discussion = words.windows(2).any(|w| w == ["讨", "论"]);
    for i in 0..words.len() {
        if (words[i] == "的" && (i == 0 || !content[i - 1]))
            || (discussion
                && words[i] == "和"
                && i >= 2
                && i + 2 < words.len()
                && words[i + 1] != "平")
        {
            content[i] = false;
        }
    }
    content
}

// Preserve punctuation until we know which token runs form a single anchor.
// FTS stores the components adjacently, so require the entire phrase. Multiple
// identifiers are alternatives (comparison queries may span several sources).
pub fn identifiers(text: &str) -> impl Iterator<Item = &str> {
    let separator = |c| matches!(c, '-' | '.' | '_');
    text.split(move |c: char| !c.is_ascii_alphanumeric() && !separator(c))
        .map(move |part| part.trim_matches(separator))
        .filter(move |p| {
            (4..=96).contains(&p.len())
                && p.contains(separator)
                && p.bytes().any(|b| b.is_ascii_digit())
                && p.bytes().any(|b| b.is_ascii_alphabetic())
                && !p.split(separator).any(str::is_empty)
        })
}

pub fn topic_terms(query: &str) -> BTreeSet<String> {
    Query::parse(query).map_or_else(BTreeSet::new, |q| q.needles())
}

pub struct Query {
    pub short: bool,
    identifiers: BTreeSet<String>,
    literals: BTreeSet<String>,
    pub exact: String,
    pub terms: BTreeSet<String>,
    pub phrases: BTreeSet<String>,
}
fn endpoints(mut terms: Vec<String>) -> BTreeSet<String> {
    let mut seen = BTreeSet::new();
    terms.retain(|t| seen.insert(t.clone()));
    if terms.len() > 128 {
        terms.drain(64..terms.len() - 64);
    }
    terms.into_iter().collect()
}

impl Query {
    pub fn parse(text: &str) -> Option<Self> {
        let lower = text.to_lowercase();
        let identifiers = endpoints(identifiers(&lower).map(str::to_owned).collect());
        let tokens = tokenize(&lower);
        let words: Vec<_> = tokens.split_whitespace().collect();
        if words.is_empty()
            || (words.len() == 1 && (cjk_stop(words[0]) || text::fold(words[0]).is_empty()))
        {
            return None;
        }
        let exact = format!("\"{}\"", words[..words.len().min(128)].join(" "));
        let mut terms = Vec::new();
        let mut phrases = BTreeSet::new();
        let topics = cjk_topics(&words);
        let mut skip = 0;
        let mut literals = identifiers.clone();
        for part in lower.split(|c: char| !c.is_ascii_digit() && c != '-') {
            if part.len() == 10
                && part.as_bytes()[4] == b'-'
                && part.as_bytes()[7] == b'-'
                && part.matches('-').count() == 2
            {
                literals.insert(part.to_owned());
            }
        }
        let codes: Vec<Vec<_>> = literals
            .iter()
            .map(|id| id.split(['-', '_', '.']).collect())
            .collect();
        for (i, &word) in words.iter().enumerate() {
            if i < skip {
                continue;
            }
            if let Some(code) = codes.iter().find(|parts| words[i..].starts_with(parts)) {
                terms.push(format!("\"{}\"", code.join(" ")));
                skip = i + code.len();
                continue;
            }
            let next = words.get(i + 1).copied();
            let n = word.bytes().take_while(u8::is_ascii_digit).count();
            let unit = if n == word.len() {
                next.unwrap_or_default()
            } else {
                &word[n..]
            };
            if n > 0
                && "ms us ns s min h kb mb gb tb kib mib gib hz khz mhz ghz kg km mm cm"
                    .split_whitespace()
                    .any(|x| x == unit)
            {
                let number = &word[..n];
                terms.push(format!("\"{number}{unit}\""));
                terms.push(format!("\"{number} {unit}\""));
                skip = i + 1 + usize::from(n == word.len());
                continue;
            }
            if cjk(word) {
                if word.starts_with(|c| matches!(c, '\u{e00}'..='\u{e7f}'))
                    && next.is_none_or(|w| !cjk(w))
                    && (i == 0 || !cjk(words[i - 1]))
                {
                    terms.push(term(word));
                }
                if let Some(b) = next.filter(|_| topics[i] && topics[i + 1]) {
                    terms.push(format!("\"{word} {b}\""));
                }
            } else if !stop(word) {
                terms.push(term(word));
                if let Some(b) = next.filter(|b| !cjk(b) && !stop(b)) {
                    phrases.insert(format!("\"{word} {b}\""));
                }
            }
        }
        // A single character may be the entire topic (猫, 关于猫), but
        // stripping individual function characters must never reduce 和平
        // to 平 or 不存在 to 存. Otherwise use only the literal phrase.
        if terms.is_empty() && words.iter().all(|w| cjk(w)) {
            let mut remaining = words.iter().zip(topics).filter(|(_, keep)| *keep);
            if let Some((word, _)) = remaining.next()
                && remaining.next().is_none()
                && !cjk_stop(word)
            {
                terms.push(term(word));
            } else {
                terms.push(exact.clone());
            }
        }

        Some(Self {
            short: words.len() <= 3 || (words.len() == 4 && words.iter().all(|word| cjk(word))),
            exact,
            identifiers,
            literals,
            terms: endpoints(terms),
            phrases,
        })
    }

    /// Explicit clauses have their own budget and are never truncated by free text.
    pub fn structured(text: &str, clauses: &[String]) -> Option<Self> {
        if clauses.is_empty() {
            return Self::parse(text);
        }
        let mut parsed = Self::parse(text).unwrap_or_else(|| Self {
            short: false,
            exact: clauses[0].clone(),
            terms: BTreeSet::new(),
            phrases: BTreeSet::new(),
            literals: BTreeSet::new(),
            identifiers: BTreeSet::new(),
        });
        parsed.identifiers.clear();
        parsed.terms.extend(clauses.iter().cloned());
        Some(parsed)
    }

    pub fn restrict(&self, expr: String) -> String {
        // Hard-AND code gating applies to targeted lookups, not long natural-language
        // prompts that introduce a brand-new ID (e.g. a new API key or license number).
        if self.identifiers.is_empty() || self.terms.len() > 8 {
            return expr;
        }
        let ids = self
            .identifiers
            .iter()
            .map(|id| bridge(&format!("\"{}\"", tokenize(id))))
            .collect::<Vec<_>>()
            .join(" OR ");
        format!("({ids}) AND ({expr})")
    }

    fn needles(&self) -> BTreeSet<String> {
        self.terms
            .iter()
            .map(|t| t.trim_matches(['"', '*']))
            .filter(|t| !t.is_ascii() || !t.contains(' ') || t.split_whitespace().count() == 2)
            .map(|t| {
                if t.is_ascii() {
                    t.to_owned()
                } else {
                    t.replace(' ', "")
                }
            })
            .chain(self.literals.iter().cloned())
            .collect()
    }

    pub fn expression(&self) -> String {
        let clauses = std::iter::once(&self.exact)
            .chain(&self.terms)
            .chain(self.phrases.iter().take(8))
            .map(|s| bridge(&text::fold(s)))
            .collect::<Vec<_>>();
        self.restrict(clauses.join(" OR "))
    }
}

/// Choose a short UTF-8 excerpt around the densest set of distinct
/// query terms within one bounded prefix. Always return witness offsets.
pub fn excerpt(bytes: &[u8], query: &str, length: usize) -> std::ops::Range<usize> {
    let Ok(text) = text::utf8_prefix(bytes) else {
        return 0..bytes.len().min(length);
    };
    if text.len() <= length {
        return 0..text.len();
    }
    let fallback = 0..text.floor_char_boundary(length.min(text.len()));
    let Some(q) = Query::parse(query) else {
        return fallback;
    };
    let folded = text::Folded::new(text);
    let lower = &folded.text;
    let mut positions = Vec::new();
    let needles = q.needles();
    for (i, term) in needles.iter().enumerate() {
        let term = text::fold(term);
        if term.is_empty() {
            continue;
        }
        let mut matches = lower.match_indices(&term).peekable();
        if matches.peek().is_none()
            && term.len() >= 5
            && term.bytes().all(|b| b.is_ascii_alphabetic())
        {
            // Porter can match a different inflection. Prefer a shared leading
            // word stem to an unrelated excerpt at byte zero.
            for n in (4..term.len()).rev() {
                let previous = positions.len();
                for (start, _) in lower.match_indices(&term[..n]) {
                    if start == 0 || !lower.as_bytes()[start - 1].is_ascii_alphabetic() {
                        positions.push((start, i, n));
                    }
                }
                if positions.len() != previous {
                    break;
                }
            }
        } else {
            positions.extend(matches.map(|(start, _)| (start, i, term.len())));
        }
    }
    for (start, _, len) in &mut positions {
        let raw = folded.raw(*start..*start + *len);
        *start = raw.start;
        *len = raw.len();
    }
    positions.sort_unstable();
    let mut counts = vec![0usize; needles.len()];
    let (mut left, mut distinct, mut best, mut start) = (0, 0, 0, 0);
    for (right, &(pos, id, len)) in positions.iter().enumerate() {
        distinct += usize::from(counts[id] == 0);
        counts[id] += 1;
        while left <= right && pos + len - positions[left].0 > length {
            let old = positions[left].1;
            counts[old] -= 1;
            distinct -= usize::from(counts[old] == 0);
            left += 1;
        }
        if distinct > best {
            best = distinct;
            start = text.ceil_char_boundary(
                (pos + len)
                    .saturating_sub(length)
                    .max(positions[left].0.saturating_sub(length / 4)),
            );
        }
    }
    let end = text.floor_char_boundary((start + length).min(text.len()));
    if end <= start { fallback } else { start..end }
}

// tokenize never emits private-use characters. FTS keeps them inside tokens.
// A bridge must end in real right-hand tokens or a word cut across the seam.
const LEFT: char = '\u{e000}';
const SPLIT: char = '\u{e001}';
const CONTEXT: usize = 64;
pub fn bridge(clause: &str) -> String {
    let mut rest = clause.trim_matches(['"', '*']).trim();
    let mut choices = vec![clause.to_owned()];
    let mut prefix = String::new();
    for n in 0..=CONTEXT {
        let Some(word) = rest.split_whitespace().next() else {
            break;
        };
        if n > 0 {
            choices.push(format!(r#""{prefix}{rest}""#));
        }
        if word.len() > 1 && word.is_ascii() {
            let tail = &rest[word.len()..];
            choices.push(format!(r#""{prefix}{SPLIT}{word}{SPLIT}{tail}""#));
        }
        prefix.push_str(&format!("{LEFT}{word} "));
        rest = rest[word.len()..].trim_start();
    }
    format!("({})", choices.join(" OR "))
}

#[derive(Default)]
pub struct Seam {
    suffix: String,
}
impl Seam {
    pub fn tokens(&mut self, text: &str, contiguous: bool) -> String {
        let mut tokens = tokenize(text);
        let tail = &text[text.ceil_char_boundary(text.len().saturating_sub(4096))..];
        let prior = std::mem::replace(&mut self.suffix, tail.to_owned());
        if contiguous && !prior.is_empty() && !tokens.trim().is_empty() {
            let ascii = |c: char| c.is_ascii_alphanumeric();
            let split = prior.ends_with(ascii) && text.starts_with(ascii);
            let left = tokenize(&prior);
            let mut words = left.split_whitespace().rev();
            if split {
                // Seal both ends so stemming cannot turn a split word into a left-only hit.
                tokens.insert(tokens.find(' ').unwrap_or(tokens.len()), SPLIT);
                tokens.insert_str(0, &format!("{SPLIT}{}", words.next().unwrap()));
            }
            let context = words.take(CONTEXT).collect::<Vec<_>>();
            let mut prefix = String::new();
            for word in context.into_iter().rev() {
                prefix.push(LEFT);
                prefix.push_str(word);
                prefix.push(' ');
            }
            tokens.insert_str(0, &prefix);
        }
        tokens
    }
}

pub fn has_surface(tokens: &str) -> bool {
    tokens.chars().any(|c| c.is_alphabetic() && !cjk_char(c))
}

/// Build quoted tokenizer output only. The first list feeds BM25, the other
/// two are required postings (folded and unstemmed, respectively).
pub fn clauses(
    must_terms: &Option<Vec<String>>,
    must_phrases: &Option<Vec<String>>,
    should_terms: &Option<Vec<String>>,
) -> anyhow::Result<(Vec<String>, Vec<String>, Vec<String>)> {
    let mut clauses = vec![];
    let mut bytes = 0;
    let mut hard = vec![];
    let mut exact = vec![];
    for (required, list) in [
        (true, must_terms),
        (true, must_phrases),
        (false, should_terms),
    ] {
        for term in list.iter().flatten() {
            let tokens = tokenize(term);
            let tokens = tokens.trim();
            anyhow::ensure!(
                !tokens.is_empty() && !text::fold(tokens).is_empty(),
                "empty search clause"
            );
            let phrase = format!("\"{tokens}\"");
            bytes += phrase.len();
            anyhow::ensure!(
                clauses.len() < 128 && bytes <= 16384,
                "search clause bounds"
            );
            if required {
                if has_surface(tokens) {
                    exact.push(bridge(&phrase));
                }
                hard.push(bridge(&text::fold(&phrase)));
            }
            clauses.push(phrase);
        }
    }
    Ok((clauses, hard, exact))
}

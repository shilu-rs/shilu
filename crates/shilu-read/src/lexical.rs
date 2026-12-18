use super::*;
pub(super) const SCHEMA:&str="
CREATE TABLE IF NOT EXISTS doc(w INTEGER PRIMARY KEY,u INTEGER,s INTEGER,ns TEXT,label TEXT,kind INTEGER,quote BLOB);
CREATE INDEX IF NOT EXISTS doc_unit ON doc(u);
CREATE INDEX IF NOT EXISTS doc_seq ON doc(s);
CREATE VIRTUAL TABLE IF NOT EXISTS terms USING fts5(tokens,content='',contentless_delete=1,tokenize='unicode61 remove_diacritics 0');
";
pub(super) const RESET: &str = "DELETE FROM doc; DELETE FROM terms;";

/// Keep Latin words intact, split mixed-script boundaries and tokenize each
/// CJK character. Phrase queries then support arbitrary CJK substrings.
pub(super) fn tokenize(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '\u{3040}'..='\u{30ff}'
            | '\u{3400}'..='\u{9fff}'
            | '\u{ac00}'..='\u{d7af}'
            | '\u{f900}'..='\u{faff}'
            | '\u{20000}'..='\u{323af}' => {
                out.push(' ');
                out.push(c);
                out.push(' ')
            }
            _ if c.is_alphanumeric() => out.push(c),
            _ => out.push(' '),
        }
    }
    out
}
pub(super) fn build(db: &Connection, src: &Store, last: Id, top: Id) -> Result<()> {
    let mut doc = db.prepare_cached("INSERT INTO doc VALUES(?,?,?,?,?,?,?)")?;
    let mut terms = db.prepare_cached("INSERT INTO terms(rowid,tokens) VALUES(?,?)")?;

    if last == 0 {
        db.execute_batch("INSERT INTO terms(terms,rank) VALUES('secure-delete',1)")?;
    }
    src.documents(last, top, |d| {
        let text = String::from_utf8_lossy(d.bytes);
        doc.execute(params![
            d.w,
            d.u,
            d.seq,
            d.ns,
            d.access,
            d.kind,
            hash(d.bytes)
        ])?;
        terms.execute(params![d.w, tokenize(&text)])?;
        Ok(())
    })
}

fn cjk(word: &str) -> bool {
    word.chars().next().is_some_and(|c| {
        matches!(c,
        '\u{3040}'..='\u{30ff}' | '\u{3400}'..='\u{9fff}' | '\u{ac00}'..='\u{d7af}' |
        '\u{f900}'..='\u{faff}' | '\u{20000}'..='\u{323af}')
    })
}
fn stop(word: &str) -> bool {
    const STOP: &str = "a an the and or but of from in on to by at into for with as this these those that which what who when where why how is was were are be been being has have had did do does can could would should will may might about there here me my i am we you your he she his her their they them it its s t re ve ll d any some tell please much many most more than";
    STOP.split_ascii_whitespace().any(|w| w == word)
}
fn term(w: &str) -> String {
    // Expand common English inflections without rewriting the stored quotation.
    let root = if w.len() >= 6 && w.is_ascii() {
        w.strip_suffix("ing")
            .or_else(|| w.strip_suffix("ed"))
            .or_else(|| w.strip_suffix('s'))
            .unwrap_or(w)
    } else {
        w
    };
    if root.len() >= 4 && root.bytes().all(|b| b.is_ascii_alphabetic()) {
        format!("\"{root}\"*")
    } else {
        format!("\"{w}\"")
    }
}

struct Query {
    exact: String,
    terms: BTreeSet<String>,
    phrases: BTreeSet<String>,
}
impl Query {
    fn parse(text: &str) -> Option<Self> {
        let tokens = tokenize(&text.to_lowercase());
        let words: Vec<_> = tokens.split_whitespace().take(64).collect();
        if words.is_empty() {
            return None;
        }
        let exact = format!("\"{}\"", words.join(" "));
        let mut terms = BTreeSet::new();
        let mut phrases = BTreeSet::new();
        for (i, &word) in words.iter().enumerate() {
            let prev = i.checked_sub(1).map(|j| words[j]);
            let next = words.get(i + 1).copied();
            if cjk(word) {
                // Overlapping bigrams retain Chinese substrings without requiring a dictionary.
                if let Some(b) = next.filter(|b| cjk(b)) {
                    let pair = format!("{word}{b}");
                    if !matches!(
                        pair.as_str(),
                        "什么"
                            | "怎么"
                            | "哪些"
                            | "如何"
                            | "是否"
                            | "时候"
                            | "哪里"
                            | "哪个"
                            | "可以"
                            | "多少"
                            | "为何"
                            | "请问"
                            | "目前"
                            | "最近"
                            | "一个"
                            | "这个"
                            | "他的"
                            | "她的"
                            | "我的"
                            | "他们"
                            | "我们"
                            | "现在"
                            | "有关"
                            | "关于"
                            | "以及"
                            | "中的"
                            | "的是"
                    ) {
                        terms.insert(format!("\"{word} {b}\""));
                    }
                } else if !prev.is_some_and(cjk) && !"的了是吗呢啊在和与我他她有过请".contains(word)
                {
                    terms.insert(term(word));
                }
            } else if !stop(word) {
                terms.insert(term(word));
                if let Some(b) = next.filter(|b| !cjk(b) && !stop(b)) {
                    phrases.insert(format!("\"{word} {b}\""));
                }
            }
        }
        Some(Self {
            exact,
            terms,
            phrases,
        })
    }
}

// Unary + keeps SQLite from turning IN into one FTS cursor per candidate.
// Intersect each posting list with the scoped pool inside SQLite. The bounds
// let FTS5 skip unrelated ranges without changing membership.
const PRESENCE: &str = "SELECT rowid FROM terms WHERE terms MATCH ?1
    AND rowid BETWEEN ?2 AND ?3 AND +rowid IN (SELECT value FROM json_each(?4))";

#[derive(Default)]
struct Coverage {
    count: usize,
    scripts: u8,
    exact: bool,
}

fn rerank(db: &Connection, q: &Query, hits: &mut [(Id, f64)]) -> Result<()> {
    if hits.len() < 2 || q.terms.is_empty() {
        return Ok(());
    }
    let mut coverage: BTreeMap<_, _> = hits
        .iter()
        .map(|&(w, _)| (w, Coverage::default()))
        .collect();
    let ids: Vec<_> = coverage.keys().copied().collect();
    let pool = serde_json::to_string(&ids)?;
    let mut probe = db.prepare_cached(PRESENCE)?;
    for (clause, exact) in q.terms.iter().map(|t| (t, false)).chain([(&q.exact, true)]) {
        let script = if cjk(&clause[1..]) { 1 } else { 2 };
        let mut rows = probe.query(params![clause, ids[0], ids[ids.len() - 1], pool])?;
        while let Some(row) = rows.next()? {
            let w: Id = row.get(0)?;
            let matched = coverage.get_mut(&w).context("outside candidate pool")?;
            if exact {
                matched.exact = true;
            } else {
                matched.count += 1;
                matched.scripts |= script;
            }
        }
    }
    for (w, score) in hits.iter_mut() {
        let matched = &coverage[w];
        if matched.scripts == 3 {
            *score *= 2.0;
        }
        let fraction = matched.count as f64 / q.terms.len() as f64;
        *score *= 1.0 + 0.7 * fraction + if matched.exact { 1.0 } else { 0.0 };
    }
    hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    Ok(())
}

/// Apply the read plan before the BM25 cutoff. Reranking only sees these IDs.
pub(super) fn rank(
    db: &Connection,
    query: &str,
    p: &ReadPlan,
    scopes: &str,
    pool: usize,
    kind: Option<Id>,
) -> Result<Option<Vec<Id>>> {
    let Some(q) = Query::parse(query) else {
        return Ok(None);
    };
    let mut clauses = vec![q.exact.clone()];
    clauses.extend(q.terms.iter().cloned());
    clauses.extend(q.phrases.iter().take(8).cloned());
    let expr = clauses.join(" OR ");
    let mut st = db.prepare_cached(
        "SELECT d.w,rank FROM terms JOIN doc d ON d.w=terms.rowid
        WHERE terms MATCH ? AND d.label=? AND d.s<=? AND instr(?,','||hex(d.ns)||',')>0
        AND ((?5 IS NULL AND d.kind<>3) OR d.kind=?5)
        ORDER BY rank,d.w LIMIT ?6",
    )?;
    let mut hits = st
        .query_map(
            params![expr, p.capability, p.known_at, scopes, kind, pool],
            |r| Ok((r.get::<_, Id>(0)?, -r.get::<_, f64>(1)?)),
        )?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    rerank(db, &q, &mut hits)?;
    Ok(Some(hits.into_iter().map(|x| x.0).collect()))
}

pub(super) fn fuse(lex: Vec<Id>, dense: Vec<Id>) -> Vec<Id> {
    let mut scores = BTreeMap::new();
    for channel in [lex, dense] {
        for (i, id) in channel.into_iter().enumerate() {
            *scores.entry(id).or_insert(0.0f64) += 1.0 / (61 + i) as f64;
        }
    }
    let mut hits: Vec<_> = scores.into_iter().collect();
    hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    hits.into_iter().map(|x| x.0).collect()
}

/// Choose a short UTF-8 excerpt around the densest set of distinct
/// query terms within one bounded prefix. Always return witness offsets.
pub(super) fn excerpt(bytes: &[u8], query: &str, length: usize) -> std::ops::Range<usize> {
    let fallback = 0..bytes.len().min(length);
    if bytes.len() <= length {
        return fallback;
    }
    let text = match std::str::from_utf8(bytes) {
        Ok(t) => t,
        Err(e) if e.error_len().is_none() => {
            std::str::from_utf8(&bytes[..e.valid_up_to()]).unwrap()
        }
        Err(_) => return fallback,
    };
    let Some(q) = Query::parse(query) else {
        return fallback;
    };
    let lower = text.to_ascii_lowercase();
    let mut positions = Vec::new();
    for (i, t) in q.terms.iter().enumerate() {
        let term = t.replace(['"', '*', ' '], "");
        for (start, _) in lower.match_indices(&term) {
            positions.push((start, i, term.len()));
        }
    }
    positions.sort_unstable();
    let mut counts = vec![0usize; q.terms.len()];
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

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn batched_coverage_matches_point_probes_on_sparse_scoped_ids() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        let high = Id::MAX - 10;
        for (w, text) in [
            (1, "北辰 launch"),
            (3, "launch 北辰"),
            (4, "北辰 launch"), // outside the pool, inside its rowid range
            (5, "launches launches"),
            (7, "北辰 重复 北辰"),
            (high, "北辰 launch"),
        ] {
            db.execute(
                "INSERT INTO terms(rowid,tokens) VALUES(?,?)",
                params![w, tokenize(text)],
            )?;
        }
        let mut point =
            db.prepare("SELECT EXISTS(SELECT 1 FROM terms WHERE rowid=? AND terms MATCH ?)")?;
        for text in [
            "北辰 launch",
            "北辰",
            "launch",
            "北辰 北辰",
            "launching 北辰",
        ] {
            let q = Query::parse(text).unwrap();
            let mut actual = vec![(high, 1.0), (7, 1.5), (5, 1.5), (3, 1.0), (1, 1.0)];
            let mut expected = actual.clone();
            for (w, score) in &mut expected {
                let mut matched =
                    |t: &str| point.query_row(params![*w, t], |r| r.get::<_, bool>(0));
                let (mut count, mut scripts) = (0, 0);
                for t in &q.terms {
                    if matched(t)? {
                        count += 1;
                        scripts |= if cjk(&t[1..]) { 1 } else { 2 };
                    }
                }
                if scripts == 3 {
                    *score *= 2.0;
                }
                let fraction = count as f64 / q.terms.len() as f64;
                *score *= 1.0 + 0.7 * fraction + if matched(&q.exact)? { 1.0 } else { 0.0 };
            }
            rerank(&db, &q, &mut actual)?;
            expected.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
            assert_eq!(actual, expected, "{text}");
        }
        Ok(())
    }

    #[test]
    fn presence_scans_one_posting_list_per_clause() -> Result<()> {
        let db = Connection::open_in_memory()?;
        db.execute_batch(SCHEMA)?;
        let mut plan = db.prepare(&format!("EXPLAIN QUERY PLAN {PRESENCE}"))?;
        let steps = plan
            .query_map(params!["launch", 1, 5, "[1,3,5]"], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // With a bare rowid IN, SQLite restarts FTS5 at each equality constraint.
        let fts = steps
            .iter()
            .find(|s| s.contains("terms VIRTUAL TABLE"))
            .unwrap();
        // FTS5 encodes a table-wide MATCH as M followed by the column count.
        let columns = db.prepare("SELECT * FROM terms")?.column_count();
        assert!(
            fts.contains(&format!("M{columns}")) && !fts.contains('='),
            "{steps:?}"
        );
        Ok(())
    }

    #[test]
    fn fusion_rewards_consensus_and_preserves_single_channel_rank() {
        assert_eq!(super::fuse(vec![4, 3], vec![2, 3]), vec![3, 2, 4]);
        assert_eq!(super::fuse(vec![8, 5], vec![]), vec![8, 5]);
    }
}

use super::*;
use rusqlite::ToSql;

pub(super) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS doc(
 w INTEGER PRIMARY KEY,u INTEGER,s INTEGER,r INTEGER,ns TEXT,label TEXT,kind INTEGER,quote BLOB,
 source BLOB,parent_r INTEGER,family_hi INTEGER,
 family_kind INTEGER NOT NULL DEFAULT 0,observed_us INTEGER NOT NULL DEFAULT 0,
 occurred_from INTEGER,occurred_to INTEGER,role INTEGER,actor TEXT,
 forward_origin TEXT,len INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS doc_audience(w INTEGER NOT NULL,audience TEXT NOT NULL,PRIMARY KEY(w,audience));
CREATE TABLE IF NOT EXISTS chain_head(
 ns TEXT NOT NULL,source BLOB NOT NULL,family_kind INTEGER NOT NULL DEFAULT 0,latest_r INTEGER NOT NULL,
 latest_primary_w INTEGER,head_erased INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(ns,source)
);
CREATE VIRTUAL TABLE IF NOT EXISTS terms USING fts5(tokens,content='',contentless_delete=1,tokenize='porter unicode61 remove_diacritics 0');
CREATE VIRTUAL TABLE IF NOT EXISTS surface USING fts5(tokens,content='',contentless_delete=1,tokenize='unicode61 remove_diacritics 0');
";
pub(super) const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS doc_turn ON doc(r,w) WHERE kind=1 AND (family_kind=2 OR actor IS NOT NULL);
CREATE INDEX IF NOT EXISTS doc_unit ON doc(u);
CREATE INDEX IF NOT EXISTS doc_seq ON doc(s);
CREATE INDEX IF NOT EXISTS doc_source_r ON doc(source,r) WHERE source IS NOT NULL;
CREATE INDEX IF NOT EXISTS doc_aud_idx ON doc_audience(audience,w);
";
pub(super) const RESET: &str = "DELETE FROM doc_audience; DELETE FROM chain_head; DELETE FROM doc; DELETE FROM terms; DELETE FROM surface;";

fn family_kind_tag(kind: &str) -> Id {
    match kind {
        "revision_chain" => 1,
        "append_container" => 2,
        "structured_primary" => 3,
        _ => 0,
    }
}

pub(super) fn family_kind_name(tag: Id) -> &'static str {
    match tag {
        1 => "revision_chain",
        2 => "append_container",
        3 => "structured_primary",
        _ => "opaque",
    }
}

pub(super) fn hash_hi(value: Hash) -> Id {
    i64::from_be_bytes(value[..8].try_into().expect("hash prefix"))
}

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
pub(super) fn build(
    db: &Connection,
    src: &Store,
    last: Id,
    top: Id,
    initial_dirty: &BTreeSet<(String, Hash)>,
) -> Result<BTreeSet<(String, Hash)>> {
    let mut doc = db.prepare_cached("INSERT INTO doc(w,u,s,r,ns,label,kind,quote,source,parent_r,family_hi,family_kind,observed_us,occurred_from,occurred_to,role,actor,forward_origin,len) VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)")?;
    let mut terms = db.prepare_cached("INSERT INTO terms(rowid,tokens) VALUES(?,?)")?;
    let mut surface = db.prepare_cached("INSERT INTO surface(rowid,tokens) VALUES(?,?)")?;
    let mut audience =
        db.prepare_cached("INSERT OR IGNORE INTO doc_audience(w,audience) VALUES(?,?)")?;

    if last == 0 {
        db.execute_batch("INSERT INTO terms(terms,rank) VALUES('secure-delete',1); INSERT INTO surface(surface,rank) VALUES('secure-delete',1)")?;
    }
    let mut dirty = initial_dirty.clone();
    src.documents(last, top, |d| {
        let indexed = d.kind != 3;
        if indexed {
            dirty.insert((d.ns.to_owned(), d.source));
        }
        let text = String::from_utf8_lossy(d.bytes);
        let source = indexed.then_some(d.source);
        let family_hi = (indexed && d.family != d.source).then(|| hash_hi(d.family));
        let actor = indexed.then_some(d.actor.as_deref()).flatten();
        let forward_origin = indexed
            .then(|| d.forward_origin.as_deref().filter(|v| *v != "unknown"))
            .flatten();
        let occurred_from = indexed.then_some(d.occurred_from).flatten();
        let occurred_to = indexed.then_some(d.occurred_to).flatten();
        doc.execute(params![
            d.w,
            d.u,
            d.seq,
            d.r,
            d.ns,
            d.access,
            d.kind,
            hash(d.bytes),
            source,
            d.parent_r,
            family_hi,
            family_kind_tag(&d.family_kind),
            d.observed_us,
            occurred_from,
            occurred_to,
            Option::<Id>::None,
            actor,
            forward_origin,
            d.bytes.len() as Id,
        ])?;
        if d.kind != 3 {
            let tokens = tokenize(&text);
            terms.execute(params![d.w, tokens])?;
            // Porter conflates inflections. Retain an unstemmed posting list
            // for exact lexical boosts, without storing a second body.
            if tokens.bytes().any(|b| b.is_ascii_alphabetic()) {
                surface.execute(params![d.w, tokens])?;
            }
        }
        for item in d.audience {
            audience.execute(params![d.w, item])?;
        }
        Ok(())
    })?;
    Ok(dirty)
}

pub(super) fn refresh_chains(
    db: &Connection,
    src: &Store,
    last: Id,
    dirty: &BTreeSet<(String, Hash)>,
) -> Result<()> {
    if last == 0 {
        db.execute("DELETE FROM chain_head", [])?;
        db.execute_batch(
            "WITH latest AS (
                SELECT ns,source,max(r) AS latest_r
                  FROM doc WHERE source IS NOT NULL
                 GROUP BY ns,source HAVING count(DISTINCT r)>1
             )
             INSERT INTO chain_head(ns,source,family_kind,latest_r,latest_primary_w,head_erased)
             SELECT latest.ns,latest.source,
                    (SELECT d.family_kind FROM doc d
                       WHERE d.ns=latest.ns AND d.source=latest.source
                       ORDER BY d.r DESC,d.w LIMIT 1),
                    latest.latest_r,
                    (SELECT primary_w.w FROM doc primary_w
                       WHERE primary_w.ns=latest.ns AND primary_w.source=latest.source
                         AND primary_w.r=latest.latest_r AND primary_w.kind=1
                       ORDER BY primary_w.w LIMIT 1),
                    0
               FROM latest;",
        )?;
    } else {
        for (ns, source) in dirty {
            refresh_chain_from_docs(db, ns, source)?;
        }
    }

    let erased = if last == 0 {
        src.erased_revisions()?
    } else {
        src.erased_revisions_for(dirty)?
    };
    overlay_erased_revisions(db, erased)
}

fn refresh_chain_from_docs(db: &Connection, ns: &str, source: &Hash) -> Result<()> {
    let (min_r, max_r) = db.query_row(
        "SELECT min(r),max(r) FROM doc WHERE ns=? AND source=?",
        params![ns, source],
        |row| Ok((row.get::<_, Option<Id>>(0)?, row.get::<_, Option<Id>>(1)?)),
    )?;
    let Some(latest_r) = max_r else {
        return Ok(());
    };
    let existing = db
        .query_row(
            "SELECT latest_r,head_erased FROM chain_head WHERE ns=? AND source=?",
            params![ns, source],
            |row| Ok((row.get::<_, Id>(0)?, row.get::<_, bool>(1)?)),
        )
        .optional()?;
    if min_r == Some(latest_r) {
        if existing.is_some_and(|(r, erased)| erased && r >= latest_r) {
            return Ok(());
        }
        db.execute(
            "DELETE FROM chain_head WHERE ns=? AND source=?",
            params![ns, source],
        )?;
        return Ok(());
    }
    let family_kind = db.query_row(
        "SELECT family_kind FROM doc WHERE ns=? AND source=? ORDER BY r DESC,w LIMIT 1",
        params![ns, source],
        |row| row.get::<_, Id>(0),
    )?;
    let latest_primary_w = db
        .query_row(
            "SELECT w FROM doc WHERE ns=? AND source=? AND r=? AND kind=1 ORDER BY w LIMIT 1",
            params![ns, source, latest_r],
            |row| row.get::<_, Id>(0),
        )
        .optional()?;

    db.execute(
        "INSERT INTO chain_head(ns,source,family_kind,latest_r,latest_primary_w,head_erased)
         VALUES(?,?,?,?,?,0)
         ON CONFLICT(ns,source) DO UPDATE SET
           family_kind=excluded.family_kind,
           latest_r=excluded.latest_r,
           latest_primary_w=excluded.latest_primary_w,
           head_erased=0",
        params![ns, source, family_kind, latest_r, latest_primary_w],
    )?;
    Ok(())
}

fn overlay_erased_revisions(
    db: &Connection,
    revisions: Vec<shilu_store::RevisionInfo>,
) -> Result<()> {
    for revision in revisions {
        let current = db
            .query_row(
                "SELECT latest_r,family_kind FROM chain_head WHERE ns=? AND source=?",
                params![revision.ns, revision.source],
                |row| Ok((row.get::<_, Id>(0)?, row.get::<_, Id>(1)?)),
            )
            .optional()?;
        let max_doc_r = db.query_row(
            "SELECT max(r) FROM doc WHERE ns=? AND source=?",
            params![revision.ns, revision.source],
            |row| row.get::<_, Option<Id>>(0),
        )?;
        if current
            .as_ref()
            .is_some_and(|(latest_r, _)| *latest_r > revision.r)
            || max_doc_r.is_some_and(|latest_r| latest_r > revision.r)
        {
            continue;
        }
        let family_kind = db
            .query_row(
                "SELECT family_kind FROM doc WHERE ns=? AND source=? AND r=? ORDER BY w LIMIT 1",
                params![revision.ns, revision.source, revision.r],
                |row| row.get::<_, Id>(0),
            )
            .optional()?
            .or_else(|| current.as_ref().map(|(_, family)| *family))
            .unwrap_or_default();
        let latest_primary_w = if revision.has_live_primary {
            db.query_row(
                "SELECT w FROM doc WHERE ns=? AND source=? AND r=? AND kind=1 ORDER BY w LIMIT 1",
                params![revision.ns, revision.source, revision.r],
                |row| row.get::<_, Id>(0),
            )
            .optional()?
        } else {
            None
        };
        let head_erased = latest_primary_w.is_none();
        db.execute(
            "INSERT INTO chain_head(ns,source,family_kind,latest_r,latest_primary_w,head_erased)
             VALUES(?,?,?,?,?,?)
             ON CONFLICT(ns,source) DO UPDATE SET
               family_kind=excluded.family_kind,
               latest_r=excluded.latest_r,
               latest_primary_w=excluded.latest_primary_w,
               head_erased=excluded.head_erased",
            params![
                revision.ns,
                revision.source,
                family_kind,
                revision.r,
                latest_primary_w,
                head_erased
            ],
        )?;
    }
    Ok(())
}

#[derive(Clone, Debug)]
pub(super) struct DocMeta {
    pub kind: Id,
    pub r: Id,
    pub seq: Id,
    pub ns: String,
    pub label: String,
    pub source: Hash,
    pub family: Id,
    pub quote: Hash,
    pub len: Id,
    pub observed_us: Id,
    pub occurred_from: Option<Id>,
    pub family_kind: String,
    pub actor: Option<String>,
    pub forward_origin: String,
    pub is_latest: bool,
    pub head_erased: bool,
    pub audience: Vec<String>,
}

fn family_key(source: Hash, family_hi: Option<Id>) -> Id {
    family_hi.unwrap_or_else(|| hash_hi(source))
}

pub(super) fn chain_status(meta_r: Id, chain: Option<&ChainMeta>) -> (bool, bool) {
    (
        chain.is_none_or(|c| !c.head_erased && c.latest_r == meta_r),
        chain.is_some_and(|c| c.head_erased),
    )
}

pub(super) fn metadata(db: &Connection, w: Id) -> Result<DocMeta> {
    let mut meta = db.prepare_cached("SELECT d.kind,d.r,d.s,d.ns,d.label,d.source,d.family_hi,d.quote,d.len,d.observed_us,d.occurred_from,d.family_kind,d.actor,d.forward_origin,c.latest_r,c.latest_primary_w,c.head_erased FROM doc d LEFT JOIN chain_head c ON c.ns=d.ns AND c.source=d.source WHERE d.w=? AND d.source IS NOT NULL")?.query_row([w], |r| {
        let r_value = r.get(1)?;
        let chain = if let Some(latest_r) = r.get::<_, Option<Id>>(14)? {
            Some(ChainMeta {
                latest_r,
                latest_primary_w: r.get(15)?,
                head_erased: r.get(16)?,
            })
        } else {
            None
        };
        let (is_latest, head_erased) = chain_status(r_value, chain.as_ref());
        let source = r.get(5)?;
        let family = family_key(source, r.get(6)?);
        Ok(DocMeta {
            kind: r.get(0)?, r: r_value, seq: r.get(2)?, ns: r.get(3)?, label: r.get(4)?,
            source, family, quote: r.get(7)?,
            len: r.get(8)?, observed_us: r.get(9)?, occurred_from: r.get(10)?,
            family_kind: family_kind_name(r.get(11)?).into(), actor: r.get(12)?,
            forward_origin: r.get::<_, Option<String>>(13)?.unwrap_or_else(|| "unknown".into()),
            is_latest, head_erased, audience: vec![],
        })
    })?;
    meta.audience = db
        .prepare_cached("SELECT audience FROM doc_audience WHERE w=? ORDER BY audience")?
        .query_map([w], |r| r.get(0))?
        .collect::<rusqlite::Result<_>>()?;
    Ok(meta)
}

pub(super) fn metadata_batch(
    db: &Connection,
    ids: &[Id],
    include_audience: bool,
) -> Result<BTreeMap<Id, DocMeta>> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let encoded = serde_json::to_string(ids)?;
    let mut result = BTreeMap::new();
    let mut st = db.prepare_cached(
        "SELECT d.w,d.kind,d.r,d.s,d.ns,d.label,d.source,d.family_hi,d.quote,d.len,d.observed_us,d.occurred_from,d.family_kind,d.actor,d.forward_origin,c.latest_r,c.latest_primary_w,c.head_erased
           FROM doc d LEFT JOIN chain_head c ON c.ns=d.ns AND c.source=d.source
          WHERE d.w IN (SELECT value FROM json_each(?)) AND d.source IS NOT NULL",
    )?;
    let mut rows = st.query([encoded.as_str()])?;
    while let Some(row) = rows.next()? {
        let w: Id = row.get(0)?;
        let r_value: Id = row.get(2)?;
        let chain = if let Some(latest_r) = row.get::<_, Option<Id>>(15)? {
            Some(ChainMeta {
                latest_r,
                latest_primary_w: row.get(16)?,
                head_erased: row.get(17)?,
            })
        } else {
            None
        };
        let (is_latest, head_erased) = chain_status(r_value, chain.as_ref());
        let source = row.get(6)?;
        let family = family_key(source, row.get(7)?);
        result.insert(
            w,
            DocMeta {
                kind: row.get(1)?,
                r: r_value,
                seq: row.get(3)?,
                ns: row.get(4)?,
                label: row.get(5)?,
                source,
                family,
                quote: row.get(8)?,
                len: row.get(9)?,
                observed_us: row.get(10)?,
                occurred_from: row.get(11)?,
                family_kind: family_kind_name(row.get(12)?).into(),
                actor: row.get(13)?,
                forward_origin: row
                    .get::<_, Option<String>>(14)?
                    .unwrap_or_else(|| "unknown".into()),
                is_latest,
                head_erased,
                audience: vec![],
            },
        );
    }
    if include_audience && !result.is_empty() {
        let mut audience = db.prepare_cached(
            "SELECT w,audience FROM doc_audience
               WHERE w IN (SELECT value FROM json_each(?)) ORDER BY w,audience",
        )?;
        let mut rows = audience.query([encoded.as_str()])?;
        while let Some(row) = rows.next()? {
            if let Some(meta) = result.get_mut(&row.get::<_, Id>(0)?) {
                meta.audience.push(row.get(1)?);
            }
        }
    }
    Ok(result)
}

#[derive(Clone, Debug)]
pub(super) struct ChainMeta {
    pub latest_r: Id,
    pub latest_primary_w: Option<Id>,
    pub head_erased: bool,
}

pub(super) fn chain_heads_batch(
    db: &Connection,
    store: &Store,
    ids: &[Id],
    known_at: Id,
) -> Result<BTreeMap<(String, Hash), ChainMeta>> {
    if ids.is_empty() {
        return Ok(BTreeMap::new());
    }
    let encoded = serde_json::to_string(ids)?;
    let mut st = db.prepare_cached(
        "SELECT d.ns,d.source,c.latest_r,c.latest_primary_w,c.head_erased
           FROM doc d JOIN chain_head c ON c.ns=d.ns AND c.source=d.source
          WHERE d.w IN (SELECT value FROM json_each(?))
          GROUP BY d.ns,d.source",
    )?;
    let mut rows = st.query([encoded.as_str()])?;
    let mut result = BTreeMap::new();
    while let Some(row) = rows.next()? {
        result.insert(
            (row.get(0)?, row.get(1)?),
            ChainMeta {
                latest_r: row.get(2)?,
                latest_primary_w: row.get(3)?,
                head_erased: row.get(4)?,
            },
        );
    }
    if known_at != Id::MAX {
        let mut keys = db.prepare_cached(
            "SELECT DISTINCT ns,source FROM doc WHERE w IN (SELECT value FROM json_each(?)) AND source IS NOT NULL")?;
        let mut primary = db.prepare_cached(
            "SELECT w FROM doc WHERE source=? AND ns=? AND r=? AND kind=1 ORDER BY w LIMIT 1",
        )?;
        for key in keys.query_map([&encoded], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Hash>(1)?))
        })? {
            let (ns, source) = key?;
            let (latest_r, live) = store
                .revision_at(&ns, &source, known_at)?
                .context("missing historical head")?;
            let latest_primary_w = primary
                .query_row(params![source, ns, latest_r], |r| r.get(0))
                .optional()?;
            result.insert(
                (ns, source),
                ChainMeta {
                    latest_r,
                    latest_primary_w,
                    head_erased: !live,
                },
            );
        }
    }
    Ok(result)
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
    // Preserve prefix retrieval for long ASCII identifiers. FTS5 owns
    // inflection handling and the unstemmed surface controls exact boosts.
    if w.len() >= 4 && w.bytes().all(|c| c.is_ascii_alphabetic()) {
        format!("\"{w}\"*")
    } else {
        format!("\"{w}\"")
    }
}

struct Query {
    short: bool,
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
                } else if !prev.is_some_and(cjk)
                    && (words.len() == 1 || !"的了是吗呢啊在和与我他她有过请".contains(word))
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
            short: words.len() <= 3 || (words.len() == 4 && words.iter().all(|word| cjk(word))),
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
    let mut raw = db.prepare_cached(&PRESENCE.replace("terms", "surface"))?;
    for (clause, exact) in q.terms.iter().map(|t| (t, false)).chain([(&q.exact, true)]) {
        let script = if cjk(&clause[1..]) { 1 } else { 2 };
        let statement = if exact && clause.bytes().any(|b| b.is_ascii_alphabetic()) {
            &mut raw
        } else {
            &mut probe
        };
        let mut rows = statement.query(params![clause, ids[0], ids[ids.len() - 1], pool])?;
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
        *score *= 1.0 + 0.7 * fraction;
        if matched.exact && q.short {
            *score *= 2.5;
        } else if matched.exact {
            *score *= 1.0 + 1.0 / (1.0 + 0.7 * fraction);
        }
    }
    hits.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    Ok(())
}

/// Apply the read plan before the BM25 cutoff. Reranking only sees these IDs.
#[derive(Default)]
pub(super) struct Ranked {
    pub ids: Vec<Id>,
    pub unknown_count: usize,
    pub total: usize,
    pub tail: Vec<Id>,
}

pub(super) struct RankOptions<'a> {
    pub scopes: &'a str,
    pub pool: usize,
    pub recency: bool,
    pub kind: Option<Id>,
    pub time: Option<(Option<Id>, Option<Id>)>,
    pub perspective: Option<&'a [String]>,
}

pub(super) fn wants_tail(text: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric()).any(|t| {
        matches!(
            t.to_ascii_lowercase().as_str(),
            "latest" | "current" | "currently" | "updated" | "now" | "recent" | "recently"
        )
    }) || ["最新", "最近", "现在", "目前", "更新后"]
        .iter()
        .any(|x| text.contains(x))
}

pub(super) fn fts_expr(query: &str) -> Option<String> {
    let q = Query::parse(query)?;
    let mut clauses = vec![q.exact];
    clauses.extend(q.terms);
    clauses.extend(q.phrases.into_iter().take(8));
    Some(clauses.join(" OR "))
}

pub(super) fn rank(
    db: &Connection,
    query: &str,
    p: &ReadPlan,
    options: &RankOptions<'_>,
) -> Result<Option<Ranked>> {
    ensure!(
        options.kind != Some(3),
        "kind=3 nested anchors are not indexed for lexical locate; use open(witness=...) directly"
    );
    let Some(q) = Query::parse(query) else {
        return Ok(None);
    };
    let mut clauses = vec![q.exact.clone()];
    clauses.extend(q.terms.iter().cloned());
    clauses.extend(q.phrases.iter().take(8).cloned());
    let expr = clauses.join(" OR ");
    let audience = options.perspective.map(|items| {
        items
            .iter()
            .map(|item| item.trim())
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    });
    let audience_json = audience.as_ref().map(serde_json::to_string).transpose()?;
    let mut base = String::from(
        "SELECT d.w,rank FROM terms JOIN doc d ON d.w=terms.rowid
        WHERE terms MATCH :expr AND d.label=:capability AND d.s<=:known_at
        AND instr(:scopes,','||hex(d.ns)||',')>0
        AND ((:kind IS NULL AND d.kind<>3) OR d.kind=:kind)",
    );
    if options.time.is_some() {
        base.push_str(" AND (COALESCE(d.occurred_from,NULLIF(d.observed_us,0)) IS NOT NULL AND (:from IS NULL OR COALESCE(d.occurred_from,NULLIF(d.observed_us,0))>=:from) AND (:to IS NULL OR COALESCE(d.occurred_from,NULLIF(d.observed_us,0))<=:to))");
    }
    let mut positive_sql = base.clone();
    if audience.is_some() {
        positive_sql.push_str(
            " AND EXISTS(SELECT 1 FROM doc_audience a
                WHERE a.w=d.w AND a.audience IN (SELECT value FROM json_each(:audience)))",
        );
    }

    let (from, to) = options.time.unwrap_or((None, None));
    let audience_value = audience_json.as_deref().unwrap_or("[]");
    let mut bindings: Vec<(&str, &dyn ToSql)> = vec![
        (":expr", &expr),
        (":capability", &p.capability),
        (":known_at", &p.known_at),
        (":scopes", &options.scopes),
        (":kind", &options.kind),
    ];
    if options.time.is_some() {
        bindings.push((":from", &from));
        bindings.push((":to", &to));
    }
    if audience.is_some() {
        bindings.push((":audience", &audience_value));
    }
    let count_sql = positive_sql.replacen("SELECT d.w,rank", "SELECT COUNT(*)", 1);
    let total = db
        .prepare_cached(&count_sql)?
        .query_row(bindings.as_slice(), |row| row.get(0))?;
    bindings.push((":pool", &options.pool));
    let mut tail = Vec::new();
    // Require topic overlap; do not retrieve on a recency adjective alone.
    // Compound questions often contain dates or several entities, so a
    // relevant update need not literally repeat every term.
    let anchors = q
        .terms
        .iter()
        .filter(|t| !wants_tail(&t.replace(' ', "")))
        .collect::<Vec<_>>();
    if options.recency && !anchors.is_empty() {
        let anchor_expr = anchors
            .into_iter()
            .cloned()
            .collect::<Vec<_>>()
            .join(" OR ");
        let mut tail_bindings = bindings.clone();
        tail_bindings[0] = (":expr", &anchor_expr);
        let sql = format!(
            "{positive_sql} AND d.occurred_from IS NOT NULL ORDER BY d.occurred_from DESC,d.w DESC LIMIT min(16,:pool)"
        );
        tail = db
            .prepare_cached(&sql)?
            .query_map(tail_bindings.as_slice(), |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
    }
    positive_sql.push_str(" ORDER BY rank,d.w LIMIT :pool");
    let mut st = db.prepare_cached(&positive_sql)?;
    let mut hits = st
        .query_map(bindings.as_slice(), |r| {
            Ok((r.get::<_, Id>(0)?, -r.get::<_, f64>(1)?))
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    let unknown_count = if audience.is_some() {
        let mut count_sql = base;
        count_sql = count_sql.replacen(
            "SELECT d.w,rank FROM terms JOIN doc d ON d.w=terms.rowid",
            "SELECT count(*) FROM terms JOIN doc d ON d.w=terms.rowid",
            1,
        );
        count_sql.push_str(" AND NOT EXISTS(SELECT 1 FROM doc_audience a WHERE a.w=d.w)");
        let mut count = db.prepare_cached(&count_sql)?;
        let mut count_bindings: Vec<(&str, &dyn ToSql)> = vec![
            (":expr", &expr),
            (":capability", &p.capability),
            (":known_at", &p.known_at),
            (":scopes", &options.scopes),
            (":kind", &options.kind),
        ];
        if options.time.is_some() {
            count_bindings.push((":from", &from));
            count_bindings.push((":to", &to));
        }
        count.query_row(count_bindings.as_slice(), |row| row.get::<_, usize>(0))?
    } else {
        0
    };
    rerank(db, &q, &mut hits)?;
    Ok(Some(Ranked {
        total,
        tail,
        ids: hits.into_iter().map(|x| x.0).collect(),
        unknown_count,
    }))
}

pub(super) fn fuse(lex: Vec<Id>, dense: Vec<Id>) -> Vec<Id> {
    fuse_channels(&[lex, dense])
}

pub(super) fn fuse_channels(channels: &[Vec<Id>]) -> Vec<Id> {
    let mut scores = BTreeMap::new();
    for channel in channels {
        for (i, id) in channel.iter().copied().enumerate() {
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
        db.execute_batch(TABLES)?;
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
                "INSERT INTO surface(rowid,tokens) VALUES(?,?)",
                params![w, tokenize(text)],
            )?;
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
                let exact: bool = db.query_row(
                    "SELECT EXISTS(SELECT 1 FROM surface WHERE rowid=? AND surface MATCH ?)",
                    params![*w, q.exact],
                    |r| r.get(0),
                )?;
                let factor = 1.0 + 0.7 * fraction;
                *score *= factor;
                if exact {
                    *score *= if q.short { 2.5 } else { 1.0 + 1.0 / factor };
                }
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
        db.execute_batch(TABLES)?;
        let mut plan = db.prepare(&format!("EXPLAIN QUERY PLAN {PRESENCE}"))?;
        let steps = plan
            .query_map(params!["launch", 1, 5, "[1,3,5]"], |row| {
                row.get::<_, String>(3)
            })?
            .collect::<rusqlite::Result<Vec<_>>>()?;
        // With a bare rowid IN, SQLite restarts FTS5 at each equality constraint (=M1).
        let fts = steps
            .iter()
            .find(|s| s.contains("terms VIRTUAL TABLE"))
            .unwrap();
        assert!(fts.contains("M1") && !fts.contains('='), "{steps:?}");
        Ok(())
    }

    #[test]
    fn fusion_rewards_consensus_and_preserves_single_channel_rank() {
        assert_eq!(super::fuse(vec![4, 3], vec![2, 3]), vec![3, 2, 4]);
        assert_eq!(super::fuse(vec![8, 5], vec![]), vec![8, 5]);
    }
}

use super::*;
use rusqlite::ToSql;

pub(super) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS doc(
 w INTEGER PRIMARY KEY,u INTEGER,s INTEGER,r INTEGER,ns TEXT,label TEXT,kind INTEGER,quote BLOB,
 source BLOB,parent_r INTEGER,family_hi INTEGER,
 family_kind INTEGER NOT NULL DEFAULT 0,observed_us INTEGER NOT NULL DEFAULT 0,
 occurred_from INTEGER,occurred_to INTEGER,role INTEGER,actor TEXT,
 forward_origin TEXT,len INTEGER NOT NULL DEFAULT 0,
 speaker TEXT NOT NULL DEFAULT 'import',origin_channel TEXT NOT NULL DEFAULT '',tz_offset_min INTEGER,
 injected_only INTEGER DEFAULT 0,echo_of_injection INTEGER DEFAULT 0,spans TEXT,prev_user_w INTEGER
);
CREATE TABLE IF NOT EXISTS doc_audience(w INTEGER NOT NULL,audience TEXT NOT NULL,PRIMARY KEY(w,audience));
CREATE TABLE IF NOT EXISTS chain_head(
 ns TEXT NOT NULL,source BLOB NOT NULL,family_kind INTEGER NOT NULL DEFAULT 0,latest_r INTEGER NOT NULL,
 latest_primary_w INTEGER,head_erased INTEGER NOT NULL DEFAULT 0,PRIMARY KEY(ns,source)
);
CREATE VIRTUAL TABLE IF NOT EXISTS terms USING fts5(tokens,content='',contentless_delete=1,tokenize='porter unicode61 remove_diacritics 2 categories ''L* N* Co Mn''');
CREATE VIRTUAL TABLE IF NOT EXISTS surface USING fts5(tokens,content='',contentless_delete=1,tokenize='unicode61 remove_diacritics 0 categories ''L* N* Co Mn''');
";
pub(super) const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS doc_turn ON doc(r,w) WHERE kind=1 AND (family_kind=2 OR actor IS NOT NULL);
CREATE INDEX IF NOT EXISTS doc_unit ON doc(u);
CREATE INDEX IF NOT EXISTS doc_prev ON doc(prev_user_w) WHERE prev_user_w IS NOT NULL;
CREATE INDEX IF NOT EXISTS doc_seq ON doc(s);
CREATE INDEX IF NOT EXISTS doc_source_r ON doc(source,r) WHERE source IS NOT NULL;
CREATE INDEX IF NOT EXISTS doc_aud_idx ON doc_audience(audience,w);
";
pub(super) const RESET: &str = "DELETE FROM doc_audience; DELETE FROM chain_head; DELETE FROM doc; DELETE FROM terms; DELETE FROM surface;";

pub(super) fn family_kind_tag(kind: &str) -> Id {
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

use text::{tokenize, unspaced as cjk_char};

pub(super) fn has_surface(tokens: &str) -> bool {
    tokens.chars().any(|c| c.is_alphabetic() && !cjk_char(c))
}
pub(super) fn searchable<'a>(d: &shilu_store::Document<'a>) -> std::borrow::Cow<'a, str> {
    if d.origin_channel == "external_memory" {
        return "".into();
    }
    if d.spans.is_empty() {
        return String::from_utf8_lossy(d.bytes);
    }
    String::from_utf8_lossy(&envelope::masked(d.bytes, &d.spans))
        .into_owned()
        .into()
}

fn previous(
    db: &Connection,
    src: &Store,
    d: &shilu_store::Document<'_>,
) -> Result<(Option<Id>, bool)> {
    if d.speaker != "assistant" {
        return Ok((None, false));
    }
    let prior = db
        .prepare_cached(
            "SELECT w,u FROM doc WHERE ns=? AND source=? AND label=? AND speaker='user'
         AND kind=1 AND origin_channel<>'external_memory' ORDER BY w DESC LIMIT 1",
        )?
        .query_row(params![d.ns, d.source, d.access], |r| {
            Ok((r.get::<_, Id>(0)?, r.get::<_, Id>(1)?))
        })
        .optional()?;
    let Some((w, u)) = prior else {
        return Ok((None, false));
    };
    let mut st = db.prepare_cached(
        "SELECT w,spans FROM doc WHERE u=? AND kind=1 AND spans IS NOT NULL ORDER BY w",
    )?;
    let mut rows = st.query([u])?;
    let mut injected = Vec::new();
    while let Some(row) = rows.next()? {
        let spans: Vec<envelope::Injection> = serde_json::from_str(row.get_ref(1)?.as_str()?)?;
        for envelope::Injection(lo, hi, _) in spans {
            for start in (lo..hi).step_by(6000) {
                injected.extend(
                    src.open_part(row.get(0)?, start, (hi - start).min(6000))?
                        .bytes,
                );
            }
        }
    }
    Ok((
        Some(w),
        !injected.is_empty()
            && envelope::echoes(
                &String::from_utf8_lossy(d.bytes),
                std::str::from_utf8(&injected)?,
            ),
    ))
}

pub(super) fn build(
    db: &Connection,
    src: &Store,
    last: Id,
    top: Id,
    initial_dirty: &BTreeSet<(String, Hash)>,
) -> Result<BTreeSet<(String, Hash)>> {
    let mut doc = db.prepare_cached(
        "INSERT INTO doc(w,u,s,r,ns,label,kind,quote,source,parent_r,family_hi,family_kind,
        observed_us,occurred_from,occurred_to,role,actor,forward_origin,len,speaker,
        origin_channel,tz_offset_min,injected_only,echo_of_injection,spans,prev_user_w)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )?;
    let mut terms = db.prepare_cached("INSERT INTO terms(rowid,tokens) VALUES(?,?)")?;
    let mut surface = db.prepare_cached("INSERT INTO surface(rowid,tokens) VALUES(?,?)")?;
    let mut audience =
        db.prepare_cached("INSERT OR IGNORE INTO doc_audience(w,audience) VALUES(?,?)")?;

    if last == 0 {
        db.execute_batch("INSERT INTO terms(terms,rank) VALUES('secure-delete',1); INSERT INTO surface(surface,rank) VALUES('secure-delete',1)")?;
    }
    // These two lookups are used while streaming the initial build.
    db.execute_batch(
        "CREATE INDEX IF NOT EXISTS doc_user ON doc(ns,source,label,w) WHERE speaker='user' AND kind=1;
         CREATE INDEX IF NOT EXISTS doc_injections ON doc(u,w) WHERE spans IS NOT NULL;",
    )?;
    let mut dirty = initial_dirty.clone();
    src.documents(last, top, |d| {
        let indexed = d.kind != 3;
        if indexed {
            dirty.insert((d.ns.to_owned(), d.source));
        }
        let text = searchable(&d);
        let (prev, echo) = previous(db, src, &d)?;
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
            d.speaker,
            d.origin_channel,
            d.tz_offset_min,
            !d.spans.is_empty() && text.trim().is_empty(),
            echo,
            (!d.spans.is_empty())
                .then(|| serde_json::to_string(&d.spans))
                .transpose()?,
            prev,
        ])?;
        if d.kind != 3 {
            let tokens = tokenize(&text);
            terms.execute(params![d.w, text::fold(&tokens)])?;
            // Porter conflates inflections. Retain an unstemmed posting list
            // for exact lexical boosts, without storing a second body.
            if has_surface(&tokens) {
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
    pub speaker: String,
    pub excluded: bool,
    pub echo: bool,
    pub spans: Vec<envelope::Injection>,
    pub prev: Option<Id>,
}

impl DocMeta {
    pub(super) fn check_member(&mut self, store: &Store, w: Id, cut: Id) -> Result<()> {
        if self.family_kind == "append_container" && !self.is_latest {
            self.is_latest = store.member_is_latest(w, cut)?;
            // A live append member is its own evidence, even if the last
            // source-level edit was erased. Purge removes every copy by logical ID.
            self.head_erased = false;
        }
        Ok(())
    }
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
    metadata_batch(db, &[w], true)?
        .remove(&w)
        .context("missing document")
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
        "SELECT d.w,d.kind,d.r,d.s,d.ns,d.label,d.source,d.family_hi,d.quote,d.len,d.observed_us,d.occurred_from,d.family_kind,d.actor,d.forward_origin,c.latest_r,c.latest_primary_w,c.head_erased,
           d.speaker,d.origin_channel='external_memory' OR d.injected_only,d.echo_of_injection,d.spans,d.prev_user_w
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
                speaker: row.get(18)?,
                excluded: row.get(19)?,
                echo: row.get(20)?,
                spans: row
                    .get::<_, Option<String>>(21)?
                    .map(|x| serde_json::from_str(&x))
                    .transpose()?
                    .unwrap_or_default(),
                prev: row.get(22)?,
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
fn identifiers(text: &str) -> impl Iterator<Item = &str> {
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

pub(super) fn topic_terms(query: &str) -> BTreeSet<String> {
    Query::parse(query).map_or_else(BTreeSet::new, |q| q.needles())
}

struct Query {
    short: bool,
    identifiers: BTreeSet<String>,
    literals: BTreeSet<String>,
    exact: String,
    terms: BTreeSet<String>,
    phrases: BTreeSet<String>,
}
impl Query {
    fn parse(text: &str) -> Option<Self> {
        let lower = text.to_lowercase();
        let identifiers: BTreeSet<String> =
            identifiers(&lower).take(64).map(str::to_owned).collect();
        let tokens = tokenize(&lower);
        let words: Vec<_> = tokens.split_whitespace().take(64).collect();
        if words.is_empty()
            || (words.len() == 1 && (cjk_stop(words[0]) || text::fold(words[0]).is_empty()))
        {
            return None;
        }
        let exact = format!("\"{}\"", words.join(" "));
        let mut terms = BTreeSet::new();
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
                terms.insert(format!("\"{}\"", code.join(" ")));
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
                terms.insert(format!("\"{number}{unit}\""));
                terms.insert(format!("\"{number} {unit}\""));
                skip = i + 1 + usize::from(n == word.len());
                continue;
            }
            if cjk(word) {
                if word.starts_with(|c| matches!(c, '\u{e00}'..='\u{e7f}'))
                    && next.is_none_or(|w| !cjk(w))
                    && (i == 0 || !cjk(words[i - 1]))
                {
                    terms.insert(term(word));
                }
                if let Some(b) = next.filter(|_| topics[i] && topics[i + 1]) {
                    terms.insert(format!("\"{word} {b}\""));
                }
            } else if !stop(word) {
                terms.insert(term(word));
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
                terms.insert(term(word));
            } else {
                terms.insert(exact.clone());
            }
        }

        Some(Self {
            short: words.len() <= 3 || (words.len() == 4 && words.iter().all(|word| cjk(word))),
            exact,
            identifiers,
            literals,
            terms,
            phrases,
        })
    }

    fn restrict(&self, expr: String) -> String {
        // Hard-AND code gating applies to targeted lookups, not long natural-language
        // prompts that introduce a brand-new ID (e.g. a new API key or license number).
        if self.identifiers.is_empty() || self.terms.len() > 8 {
            return expr;
        }
        let ids = self
            .identifiers
            .iter()
            .map(|id| format!("\"{}\"", tokenize(id)))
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

    fn expression(&self) -> String {
        let clauses = std::iter::once(&self.exact)
            .chain(&self.terms)
            .chain(self.phrases.iter().take(8))
            .map(|s| text::fold(s))
            .collect::<Vec<_>>();
        self.restrict(clauses.join(" OR "))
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
        let statement = if exact && has_surface(clause) {
            &mut raw
        } else {
            &mut probe
        };
        let key = if exact {
            clause.clone()
        } else {
            text::fold(clause)
        };
        let mut rows = statement.query(params![key, ids[0], ids[ids.len() - 1], pool])?;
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
    pub scores: BTreeMap<Id, f64>,
    pub unknown_count: usize,
    pub total: usize,
    pub tail: Vec<Id>,
}

pub(super) struct RankOptions<'a> {
    pub scopes: &'a str,
    pub pool: usize,
    pub recency: bool,
    pub codes: bool,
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
    Some(Query::parse(query)?.expression())
}

// Preserve leading zeroes and stop words inside identifiers. Surface FTS
// only proves a token sequence. Punctuation and case need the original.
fn code_phrases(query: &str) -> Vec<String> {
    let mut phrases = Vec::new();
    for code in identifiers(query) {
        let phrase = format!(r#""{}""#, tokenize(code));
        if !phrases.contains(&phrase) {
            phrases.push(phrase);
            if phrases.len() == 2 {
                break;
            }
        }
    }
    phrases
}

pub(super) const TIME_CLAUSE: &str = " AND (COALESCE(d.occurred_from,NULLIF(d.observed_us,0)) IS NOT NULL \
             AND (:from IS NULL OR COALESCE(d.occurred_from,NULLIF(d.observed_us,0))>=:from) \
             AND (:to IS NULL OR COALESCE(d.occurred_from,NULLIF(d.observed_us,0))<:to))";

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
    let expr = q.expression();
    let audience = query::audience_set(options.perspective);
    let audience_json = audience.as_ref().map(serde_json::to_string).transpose()?;
    let mut base = String::from(
        "SELECT d.w,rank FROM terms JOIN doc d ON d.w=terms.rowid
        WHERE terms MATCH :expr AND d.origin_channel<>'external_memory' AND d.injected_only=0 AND d.label=:capability AND d.s<=:known_at
        AND instr(:scopes,','||hex(d.ns)||',')>0
        AND ((:kind IS NULL AND d.kind<>3) OR d.kind=:kind)",
    );
    if options.time.is_some() {
        base.push_str(TIME_CLAUSE);
    }
    // Bind authorized namespace bytes directly. Use the same hex list for
    // large grants to stay well below SQLite's variable limit.
    let keys: Vec<_> = options
        .scopes
        .split_terminator(',')
        .skip(1)
        .take(33)
        .collect();
    let mut names = Vec::new();
    if (1..=32).contains(&keys.len()) {
        for (i, key) in keys.iter().enumerate() {
            names.push((format!(":ns{i}"), String::from_utf8(hex::decode(key)?)?));
        }
        let slots = names
            .iter()
            .map(|(k, _)| k.as_str())
            .collect::<Vec<_>>()
            .join(",");
        base = base.replace(
            "instr(:scopes,','||hex(d.ns)||',')>0",
            &format!("d.ns IN ({slots})"),
        );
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
        (":kind", &options.kind),
    ];
    if names.is_empty() {
        bindings.push((":scopes", &options.scopes));
    } else {
        for (key, value) in &names {
            bindings.push((key, value));
        }
    }
    if options.time.is_some() {
        bindings.push((":from", &from));
        bindings.push((":to", &to));
    }
    if audience.is_some() {
        bindings.push((":audience", &audience_value));
    }
    let mut tail = Vec::new();
    // Require topic overlap; do not retrieve on a recency adjective alone.
    // Compound questions often contain dates or several entities, so a
    // relevant update need not literally repeat every term.
    let anchors = q
        .terms
        .iter()
        .filter(|t| !wants_tail(&t.replace(' ', "")))
        .collect::<Vec<_>>();
    // For literal CJK anchors the exact phrase implies at least one anchor.
    // Only then can the filtered BM25 stream also supply the recency top-k.
    let recent = options.recency && !anchors.is_empty();
    let shared = recent
        && anchors.len() == q.terms.len()
        && q.phrases.is_empty()
        && q.exact.trim_matches('"').split_whitespace().all(cjk);
    if recent && !shared {
        let anchor_expr = anchors
            .into_iter()
            .map(|s| text::fold(s))
            .collect::<Vec<_>>()
            .join(" OR ");
        let anchor_expr = q.restrict(anchor_expr);
        let mut tail_bindings = bindings.clone();
        tail_bindings.push((":pool", &options.pool));
        tail_bindings[0] = (":expr", &anchor_expr);
        let sql = format!(
            "{} AND d.occurred_from IS NOT NULL ORDER BY d.occurred_from DESC,d.w DESC LIMIT min(16,:pool)",
            positive_sql.replacen("d.w,rank", "d.w", 1)
        );
        tail = db
            .prepare_cached(&sql)?
            .query_map(tail_bindings.as_slice(), |r| r.get(0))?
            .collect::<rusqlite::Result<_>>()?;
    }
    // Keep one authorized scan. The global leader keeps its slot.
    // Reserve at most a quarter of the pool for namespace coverage.
    let budget = options.pool / 4;
    let diversify = keys.len() > 1 && budget > 0;
    let mut groups = BTreeMap::<String, Vec<(Id, f64)>>::new();
    if shared {
        positive_sql = positive_sql.replacen("d.w,rank", "d.w,rank,d.occurred_from", 1);
    }
    if diversify {
        positive_sql = positive_sql.replacen(" FROM terms", ",d.ns FROM terms", 1);
    }
    let mut st = db.prepare_cached(&positive_sql)?;
    let mut rows = st.query(bindings.as_slice())?;
    let mut total = 0;
    let mut hits = Vec::with_capacity(2 * options.pool);
    let mut latest = Vec::new();
    let order = |a: &(Id, f64), b: &(Id, f64)| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0));
    let k = options.pool.min(16);
    while let Some(row) = rows.next()? {
        total += 1;
        let w = row.get::<_, Id>(0)?;
        let hit = (w, -row.get::<_, f64>(1)?);
        hits.push(hit);
        if hits.len() == 2 * options.pool {
            hits.select_nth_unstable_by(options.pool, order);
            hits.truncate(options.pool);
        }
        if diversify {
            let ns = row.get_ref(2 + usize::from(shared))?.as_str()?;
            // Bound scratch space even for large grants. Retain the best
            // namespace heads by score and witness ID, never by name.
            let group = if let Some(group) = groups.get_mut(ns) {
                group
            } else {
                groups.entry(ns.to_owned()).or_default()
            };
            let pos = group.partition_point(|x| order(x, &hit).is_lt());
            if pos < 8 {
                group.insert(pos, hit);
                group.truncate(8);
            }
            if groups.len() > budget + 1 {
                let worst = groups
                    .iter()
                    .max_by(|a, b| order(&a.1[0], &b.1[0]))
                    .unwrap()
                    .0
                    .clone();
                groups.remove(&worst);
            }
        }
        if shared && let Some(t) = row.get::<_, Option<Id>>(2)? {
            latest.push(std::cmp::Reverse((t, w)));
            if latest.len() == 2 * k {
                latest.select_nth_unstable(k);
                latest.truncate(k);
            }
        }
    }
    hits.sort_unstable_by(order);
    hits.truncate(options.pool);
    latest.sort_unstable();
    tail.extend(
        latest
            .into_iter()
            .take(k)
            .map(|std::cmp::Reverse((_, w))| w),
    );
    let unknown_count = if audience.is_some() {
        let mut count_sql = base;
        count_sql = count_sql.replacen(
            "SELECT d.w,rank FROM terms JOIN doc d ON d.w=terms.rowid",
            "SELECT count(*) FROM terms JOIN doc d ON d.w=terms.rowid",
            1,
        );
        count_sql.push_str(" AND NOT EXISTS(SELECT 1 FROM doc_audience a WHERE a.w=d.w)");
        let mut count = db.prepare_cached(&count_sql)?;
        let count_bindings: Vec<_> = bindings
            .iter()
            .copied()
            .filter(|(key, _)| *key != ":audience")
            .collect();
        count.query_row(count_bindings.as_slice(), |row| row.get::<_, usize>(0))?
    } else {
        0
    };
    let mut reserved = Vec::new();
    if total > options.pool && groups.len() > 1 {
        // First hit of each namespace before second hits, with global BM25
        // breaking ties. Include the leader's group at subsequent depths.
        let mut choices = Vec::new();
        for (ns, group) in groups.into_values().enumerate() {
            for (depth, hit) in group.into_iter().enumerate() {
                choices.push((depth, hit, ns));
            }
        }
        choices.sort_unstable_by(|a, b| a.0.cmp(&b.0).then_with(|| order(&a.1, &b.1)));
        choices.truncate(budget + 1);
        let cutoff = *hits.last().unwrap();
        let crowded: BTreeSet<_> = choices
            .iter()
            .filter(|(_, hit, _)| order(hit, &cutoff).is_gt())
            .map(|x| x.2)
            .collect();
        if !crowded.is_empty() {
            let keep: BTreeSet<_> = choices.iter().map(|(_, hit, _)| hit.0).collect();
            hits.retain(|h| !keep.contains(&h.0));
            hits.truncate(options.pool - choices.len());
            for (_, hit, ns) in choices {
                hits.push(hit);
                if crowded.contains(&ns) {
                    reserved.push(hit.0);
                }
            }
            hits.sort_unstable_by(order);
        }
    }
    rerank(db, &q, &mut hits)?;
    // Leave the relevance head intact. Give underrepresented namespaces
    // one slot in three, leaving naturally higher-ranked hits in place.
    for (i, w) in reserved.into_iter().enumerate() {
        let slot = 2 + 3 * i;
        let pos = hits.iter().position(|x| x.0 == w).unwrap();
        if pos > slot {
            let promoted = hits.remove(pos);
            hits.insert(slot, promoted);
        }
    }
    // Probe each phrase independently of the BM25 cutoff. Intersect with
    // exactly the original authorized MATCH (including the 64-token cap),
    // so counts, filters and the size of the final pool stay unchanged.
    let mut ids = Vec::new();
    if options.codes {
        for phrase in code_phrases(query) {
            let sql = format!(
                "{positive_sql} AND d.w IN
                (SELECT rowid FROM surface WHERE surface MATCH :code)
                ORDER BY rank,d.w LIMIT 1"
            );
            let mut args = bindings.clone();
            args.push((":code", &phrase));
            if let Some(w) = db
                .prepare_cached(&sql)?
                .query_row(args.as_slice(), |r| r.get(0))
                .optional()?
                && !ids.contains(&w)
            {
                ids.push(w);
            }
        }
    }
    let scores = hits.iter().copied().collect();
    hits.retain(|(w, _)| !ids.contains(w));
    ids.extend(hits.into_iter().map(|x| x.0));
    ids.truncate(options.pool);
    Ok(Some(Ranked {
        scores,
        total,
        tail,
        ids,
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

#[cfg(test)]
#[path = "../tests/unit/lexical.rs"]
mod tests;

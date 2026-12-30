use super::*;
pub(crate) fn clocks<'a>(d: &'a shilu_store::Document<'_>) -> (Option<Id>, Option<Id>, &'a str) {
    if d.kind == 3 {
        return (None, None, "unknown");
    }
    let precision = if d.occurred_from.is_some() && !d.date_precision.is_empty() {
        d.date_precision
    } else {
        "unknown"
    };
    (d.occurred_from, d.occurred_to, precision)
}
pub(crate) const TABLES: &str = "
CREATE TABLE IF NOT EXISTS anchor_link(
 w INTEGER NOT NULL,kind TEXT NOT NULL,value BLOB NOT NULL,PRIMARY KEY(w,kind,value)
) WITHOUT ROWID;
CREATE TABLE IF NOT EXISTS doc(
 w INTEGER PRIMARY KEY,u INTEGER,s INTEGER,r INTEGER,ns TEXT,label TEXT,kind INTEGER,quote BLOB,
 source BLOB,parent_r INTEGER,family_hi INTEGER,
 family_kind INTEGER NOT NULL DEFAULT 0,observed_us INTEGER NOT NULL DEFAULT 0,
 occurred_from INTEGER,occurred_to INTEGER,role INTEGER,actor TEXT,
 forward_origin TEXT,len INTEGER NOT NULL DEFAULT 0,
 authority_tier TEXT NOT NULL DEFAULT 'unknown',date_precision TEXT NOT NULL DEFAULT 'unknown',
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
pub(crate) const INDEXES: &str = "
CREATE INDEX IF NOT EXISTS anchor_lookup ON anchor_link(kind,value,w);
CREATE INDEX IF NOT EXISTS doc_turn ON doc(r,w) WHERE kind=1 AND (family_kind=2 OR actor IS NOT NULL);
CREATE INDEX IF NOT EXISTS doc_unit ON doc(u);
CREATE INDEX IF NOT EXISTS doc_prev ON doc(prev_user_w) WHERE prev_user_w IS NOT NULL;
CREATE INDEX IF NOT EXISTS doc_seq ON doc(s);
CREATE INDEX IF NOT EXISTS doc_source_r ON doc(source,r) WHERE source IS NOT NULL;
CREATE INDEX IF NOT EXISTS doc_aud_idx ON doc_audience(audience,w);
";
pub(crate) const RESET: &str = "DELETE FROM anchor_link; DELETE FROM doc_audience; DELETE FROM chain_head; DELETE FROM doc; DELETE FROM terms; DELETE FROM surface;";

pub(crate) fn family_kind_tag(kind: &str) -> Id {
    match kind {
        "revision_chain" => 1,
        "append_container" => 2,
        "structured_primary" => 3,
        _ => 0,
    }
}

pub(crate) fn family_kind_name(tag: Id) -> &'static str {
    match tag {
        1 => "revision_chain",
        2 => "append_container",
        3 => "structured_primary",
        _ => "opaque",
    }
}

pub(crate) fn hash_hi(value: Hash) -> Id {
    i64::from_be_bytes(value[..8].try_into().expect("hash prefix"))
}

pub(crate) fn searchable<'a>(d: &shilu_store::Document<'a>) -> std::borrow::Cow<'a, str> {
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

type Boundary = (Id, usize, Id, Option<Id>, Option<Id>);

#[derive(Default)]
pub(crate) struct TokenStream {
    seam: search::Seam,
    previous_end: Option<Boundary>,
}
impl TokenStream {
    pub fn tokens(&mut self, d: &shilu_store::Document<'_>, text: &str) -> String {
        if d.kind == 1 {
            let boundary = |pos| (d.u, pos, d.observed_us, d.occurred_from, d.occurred_to);
            let contiguous = self.previous_end == Some(boundary(d.start))
                && !d.spans.iter().any(|span| span.0 == 0);
            self.previous_end = (!d.spans.iter().any(|span| span.1 == d.bytes.len()))
                .then(|| boundary(d.start + d.bytes.len()));
            self.seam.tokens(text, contiguous)
        } else {
            tokenize(text)
        }
    }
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

// Emit a deterministic set so verify can compare a single ordered stream.
pub(crate) fn links(d: &shilu_store::Document<'_>, text: &str) -> BTreeSet<(&'static str, Hash)> {
    if d.kind == 3
        || d.origin_channel == "external_memory"
        || (!d.spans.is_empty() && text.trim().is_empty())
    {
        return BTreeSet::new();
    }
    let mut keys = d.anchors.clone();
    keys.insert(("family", d.family));
    if let Some(id) = d.parent_r {
        keys.insert(("parent_r", hash(id.to_string())));
    }
    keys
}

pub(crate) fn build(
    db: &Connection,
    src: &Store,
    last: Id,
    top: Id,
    mut dirty: BTreeSet<(String, Hash)>,
) -> Result<BTreeSet<(String, Hash)>> {
    let mut doc = db.prepare_cached(
        "INSERT INTO doc(w,u,s,r,ns,label,kind,quote,source,parent_r,family_hi,family_kind,
        observed_us,occurred_from,occurred_to,role,actor,forward_origin,len,speaker,
        origin_channel,tz_offset_min,injected_only,echo_of_injection,spans,prev_user_w,authority_tier,date_precision)
        VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
    )?;
    let mut link = db.prepare_cached("INSERT INTO anchor_link(w,kind,value) VALUES(?,?,?)")?;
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
    let mut stream = TokenStream::default();
    src.documents(last, top, |d| {
        let indexed = d.kind != 3;
        if indexed && last != 0 {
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
        let (occurred_from, occurred_to, precision) = clocks(&d);
        doc.execute(params![
            d.w,
            d.u,
            d.seq,
            d.r,
            d.ns,
            d.access,
            d.kind,
            d.quote,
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
            if d.authority_tier.is_empty() {
                "unknown"
            } else {
                &d.authority_tier
            },
            precision,
        ])?;
        for (kind, value) in links(&d, &text) {
            link.execute(params![d.w, kind, value])?;
        }
        if d.kind != 3 {
            let tokens = stream.tokens(&d, &text);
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

pub(crate) fn refresh_chains(
    db: &Connection,
    src: &Store,
    last: Id,
    dirty: &BTreeSet<(String, Hash)>,
) -> Result<()> {
    let _chain = timing::span("chains_ms");
    if last == 0 {
        db.execute("DELETE FROM chain_head", [])?;
        db.execute_batch(
            "WITH latest AS (
                SELECT ns,source,max(r) AS latest_r
                  FROM doc WHERE source IS NOT NULL
                 GROUP BY ns,source HAVING min(r)<>max(r)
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
    for rev in erased {
        overlay_erased(db, &rev.ns, &rev.source, rev.r, rev.has_live_primary, None)?;
    }
    Ok(())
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
    let latest_primary_w = first_primary(db, ns, source, latest_r)?;
    db.execute(
        CHAIN_UPSERT,
        params![ns, source, family_kind, latest_r, latest_primary_w, false],
    )?;
    Ok(())
}

const CHAIN_UPSERT: &str =
    "INSERT INTO chain_head(ns,source,family_kind,latest_r,latest_primary_w,head_erased)
             VALUES(?,?,?,?,?,?)
             ON CONFLICT(ns,source) DO UPDATE SET
               family_kind=excluded.family_kind,
               latest_r=excluded.latest_r,
               latest_primary_w=excluded.latest_primary_w,
               head_erased=excluded.head_erased";
pub(crate) fn overlay_erased(
    db: &Connection,
    ns: &str,
    source: &Hash,
    r: Id,
    live: bool,
    fallback: Option<Id>,
) -> Result<()> {
    let current = db
        .query_row(
            "SELECT latest_r,family_kind FROM chain_head WHERE ns=? AND source=?",
            params![ns, source],
            |row| Ok((row.get::<_, Id>(0)?, row.get::<_, Id>(1)?)),
        )
        .optional()?;
    let latest: Option<Id> = db.query_row(
        "SELECT max(r) FROM doc WHERE ns=? AND source=?",
        params![ns, source],
        |row| row.get(0),
    )?;
    if current.is_some_and(|(head, _)| head > r) || latest.is_some_and(|head| head > r) {
        return Ok(());
    }
    let family: Id = db
        .query_row(
            "SELECT family_kind FROM doc WHERE ns=? AND source=? AND r=? ORDER BY w LIMIT 1",
            params![ns, source, r],
            |row| row.get(0),
        )
        .optional()?
        .or_else(|| current.map(|(_, family)| family))
        .or(fallback)
        .unwrap_or_default();
    let primary = if live {
        first_primary(db, ns, source, r)?
    } else {
        None
    };
    db.execute(
        CHAIN_UPSERT,
        params![ns, source, family, r, primary, primary.is_none()],
    )?;
    Ok(())
}

fn first_primary(db: &Connection, ns: &str, source: &Hash, r: Id) -> Result<Option<Id>> {
    Ok(db
        .query_row(
            "SELECT w FROM doc WHERE ns=? AND source=? AND r=? AND kind=1 ORDER BY w LIMIT 1",
            params![ns, source, r],
            |row| row.get(0),
        )
        .optional()?)
}

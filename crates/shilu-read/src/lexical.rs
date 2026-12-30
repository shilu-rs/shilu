use super::*;
use rusqlite::ToSql;

mod build;
mod ranking;
pub(crate) use build::*;
pub(crate) use ranking::*;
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
    pub origin_channel: String,
    pub authority_tier: String,
    pub date_precision: String,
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
           d.speaker,d.origin_channel='external_memory' OR d.injected_only,d.echo_of_injection,d.spans,d.prev_user_w,d.origin_channel,d.authority_tier,d.date_precision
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
                origin_channel: row.get(23)?,
                authority_tier: row.get(24)?,
                date_precision: row.get(25)?,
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

use search::{Query, cjk, identifiers};
pub(super) use search::{excerpt, topic_terms};

#[derive(Default)]
pub(super) struct Filters {
    pub sql: String,
    params: Vec<(&'static str, String)>,
    pub clauses: Vec<String>,
    pub clock: &'static str,
    tail_clock: &'static str,
    anchor: Option<(&'static str, Hash)>,
    exact: bool,
    valid: Option<Id>,
    occurred: Option<Id>,
    observed: Option<Id>,
}
impl Filters {
    pub fn new(r: &Request, store: &Store, plan: &ReadPlan) -> Result<Self> {
        let mut f = Self {
            exact: r.exact(),
            clock: match r.time_basis.as_deref() {
                Some("observed") => "NULLIF(d.observed_us,0)",
                Some("occurred") => "d.occurred_from",
                _ => "COALESCE(d.occurred_from,NULLIF(d.observed_us,0))",
            },
            ..Default::default()
        };
        f.tail_clock = if r.time_basis.is_none() {
            "d.occurred_from"
        } else {
            f.clock
        };
        for (key, column, field) in [
            (":origin", "origin_channel", &r.origin_channel),
            (":tier", "authority_tier", &r.authority_tier),
            (":precision", "date_precision", &r.date_precision),
        ] {
            if let Some(value) = field {
                let v = value.trim().to_ascii_lowercase();
                ensure!(
                    !v.is_empty()
                        && v.len() <= 128
                        && (key != ":precision"
                            || matches!(v.as_str(), "second" | "day" | "unknown")),
                    "invalid read filter"
                );
                f.sql += &format!(" AND d.{column}={key}");
                f.params.push((key, v));
            }
        }
        f.occurred = r.occurred_from;
        f.observed = r.observed_us;
        if f.occurred.is_some() {
            f.sql += " AND d.occurred_from=:occurred";
        }
        if f.observed.is_some() {
            f.sql += " AND d.observed_us=:observed";
        }
        match (&r.anchor_kind, &r.anchor_value) {
            (Some(k), Some(v)) => {
                f.anchor =
                    Some(shilu_store::EvidenceCoordinates::anchor(k, v).context("invalid anchor")?);
                if k.eq_ignore_ascii_case("family") {
                    // Native unit families are blinded per namespace. Tag the
                    // caller's literal only within the effective grant.
                    let tags = plan
                        .namespaces
                        .iter()
                        .filter(|ns| allowed(plan, ns, &plan.capability))
                        .map(|ns| {
                            store
                                .tag("family", ns, v.trim().as_bytes())
                                .map(hex::encode)
                        })
                        .collect::<Result<Vec<_>>>()?;
                    f.params.push((":families", serde_json::to_string(&tags)?));
                    f.sql += " AND d.w IN (SELECT w FROM anchor_link WHERE kind=:ak AND value IN (SELECT unhex(value) FROM json_each(:families) UNION ALL SELECT :av))";
                } else {
                    f.sql += " AND d.w IN (SELECT w FROM anchor_link WHERE kind=:ak AND value=:av)";
                }
                if let Some(t) = r.valid_at {
                    f.valid = Some(t);
                    f.sql += " AND d.occurred_from<=:valid AND (d.occurred_to IS NULL OR d.occurred_to>:valid)";
                }
            }
            (None, None) => {}
            _ => bail!("invalid anchor"),
        }
        for (name, items, column) in [
            (":actors", &r.actor_in, "actor"),
            (":speakers", &r.speaker_in, "speaker"),
        ] {
            if let Some(values) = items {
                f.sql += &format!(" AND d.{column} IN (SELECT value FROM json_each({name}))");
                f.params.push((name, serde_json::to_string(values)?));
            }
        }
        let (clauses, hard, exact) =
            search::clauses(&r.must_terms, &r.must_phrases, &r.should_terms)?;
        f.clauses = clauses;
        for (name, table, terms) in [(":hard", "terms", hard), (":exact", "surface", exact)] {
            if !terms.is_empty() {
                f.sql +=
                    &format!(" AND d.w IN (SELECT rowid FROM {table} WHERE {table} MATCH {name})");
                f.params.push((name, terms.join(" AND ")));
            }
        }
        Ok(f)
    }
    pub fn bind<'a>(&'a self, args: &mut Vec<(&'a str, &'a dyn ToSql)>) {
        if let Some((k, v)) = &self.anchor {
            args.extend([(":ak", k as &dyn ToSql), (":av", v as &dyn ToSql)]);
        }
        for (key, value) in [
            (":valid", &self.valid),
            (":occurred", &self.occurred),
            (":observed", &self.observed),
        ] {
            if value.is_some() {
                args.push((key, value));
            }
        }
        for (name, value) in &self.params {
            args.push((name, value));
        }
    }
    pub fn time_clause(&self) -> String {
        format!(
            " AND ({0} IS NOT NULL AND (:from IS NULL OR {0}>=:from) AND (:to IS NULL OR {0}<:to))",
            self.clock
        )
    }
    pub fn accepts(&self, db: &Connection, w: Id) -> Result<bool> {
        if self.sql.is_empty() {
            return Ok(true);
        }
        let mut args: Vec<(&str, &dyn ToSql)> = vec![(":w", &w)];
        self.bind(&mut args);
        Ok(db
            .prepare_cached(&format!(
                "SELECT EXISTS(SELECT 1 FROM doc d WHERE d.w=:w {})",
                self.sql
            ))?
            .query_row(args.as_slice(), |row| row.get(0))?)
    }
}

#[cfg(test)]
#[path = "../tests/unit/lexical.rs"]
mod tests;

use search::{bridge, has_surface};
use text::tokenize;

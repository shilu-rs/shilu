use super::*;
use rusqlite::ToSql;
use serde_json::{Value, json};

pub(super) const MAX_SCAN_START: usize = 100_000;

struct ScopeSql {
    sql: String,
    base_pre_collapse: String,
    from: Option<Id>,
    to: Option<Id>,
    audience_json: Option<String>,
    expr: Option<String>,
    empty_query: bool,
    has_time: bool,
}

fn build_scope(r: &Request, collapse_revisions: bool, historical: bool) -> Result<ScopeSql> {
    ensure!(
        r.kind != Some(3),
        "kind=3 nested anchors are not indexed; use open(witness=...) directly"
    );
    ensure!(r.vector.is_none(), "vector unsupported for scan/outline");
    ensure!(r.query.len() <= 4096, "query bounds");
    let trimmed = r.query.trim();
    let expr = if trimmed.is_empty() {
        None
    } else {
        match lexical::fts_expr(trimmed) {
            Some(e) => Some(e),
            None => {
                return Ok(ScopeSql {
                    sql: String::new(),
                    base_pre_collapse: String::new(),
                    from: None,
                    to: None,
                    audience_json: None,
                    expr: None,
                    empty_query: true,
                    has_time: false,
                });
            }
        }
    };
    let has_time = r.time_from.is_some() || r.time_to.is_some();
    let audience = r.perspective_in.as_ref().map(|items| {
        items
            .iter()
            .map(|item| item.trim())
            .filter(|item| !item.is_empty())
            .map(str::to_owned)
            .collect::<BTreeSet<_>>()
    });
    let audience_json = audience.as_ref().map(serde_json::to_string).transpose()?;
    let mut pre = if expr.is_some() {
        String::from("FROM terms JOIN doc d ON d.w=terms.rowid")
    } else {
        String::from("FROM doc d")
    };
    let mut base = pre.clone();
    if !historical {
        base.push_str(" LEFT JOIN chain_head ch ON ch.ns=d.ns AND ch.source=d.source");
    }
    let common_where = " WHERE d.label=:capability AND d.s<=:known_at \
         AND instr(:scopes,','||hex(d.ns)||',')>0 \
         AND ((:kind IS NULL AND d.kind<>3) OR d.kind=:kind)";
    pre.push_str(common_where);
    base.push_str(common_where);
    if expr.is_some() {
        pre.push_str(" AND terms MATCH :expr");
        base.push_str(" AND terms MATCH :expr");
    }
    if !historical {
        base.push_str(" AND COALESCE(ch.head_erased,0)=0");
        if collapse_revisions {
            base.push_str(" AND (d.family_kind=2 OR ch.latest_r IS NULL OR d.r=ch.latest_r)");
        }
    }
    if has_time {
        let time_clause = if r.strict_time == Some(true) {
            " AND (d.occurred_from IS NOT NULL AND abs(d.occurred_from)>=100000000000000 \
             AND (:from IS NULL OR d.occurred_from>=:from) \
             AND (:to IS NULL OR d.occurred_from<=:to))"
        } else {
            " AND (COALESCE(d.occurred_from,NULLIF(d.observed_us,0)) IS NOT NULL \
             AND (:from IS NULL OR COALESCE(d.occurred_from,NULLIF(d.observed_us,0))>=:from) \
             AND (:to IS NULL OR COALESCE(d.occurred_from,NULLIF(d.observed_us,0))<=:to))"
        };
        pre.push_str(time_clause);
        base.push_str(time_clause);
    }
    let mut sql = base;
    if audience_json.is_some() {
        sql.push_str(
            " AND EXISTS(SELECT 1 FROM doc_audience a \
             WHERE a.w=d.w AND a.audience IN (SELECT value FROM json_each(:audience)))",
        );
    }
    Ok(ScopeSql {
        sql,
        base_pre_collapse: pre,
        from: r.time_from,
        to: r.time_to,
        audience_json,
        expr,
        empty_query: false,
        has_time,
    })
}

fn bind_scope<'a>(
    sc: &'a ScopeSql,
    p: &'a ReadPlan,
    scopes: &'a dyn ToSql,
    kind: &'a Option<Id>,
    with_audience: bool,
) -> Vec<(&'a str, &'a dyn ToSql)> {
    let mut out: Vec<(&'a str, &'a dyn ToSql)> = vec![
        (":capability", &p.capability),
        (":known_at", &p.known_at),
        (":scopes", scopes),
        (":kind", kind),
    ];
    if let Some(ref e) = sc.expr {
        out.push((":expr", e));
    }
    if sc.has_time {
        out.push((":from", &sc.from));
        out.push((":to", &sc.to));
    }
    if with_audience && let Some(ref a) = sc.audience_json {
        out.push((":audience", a));
    }
    out
}

fn erased_match_exists(
    db: &Connection,
    sc: &ScopeSql,
    p: &ReadPlan,
    scopes: &dyn ToSql,
    kind: &Option<Id>,
) -> Result<bool> {
    if sc.empty_query {
        return Ok(false);
    }
    let check_sql = sc
        .sql
        .replacen(
            "AND COALESCE(ch.head_erased,0)=0",
            "AND COALESCE(ch.head_erased,0)=1",
            1,
        )
        .replacen(
            " AND (d.family_kind=2 OR ch.latest_r IS NULL OR d.r=ch.latest_r)",
            "",
            1,
        );
    let q = format!("SELECT EXISTS(SELECT 1 {check_sql})");
    let bindings = bind_scope(sc, p, scopes, kind, true);
    Ok(db
        .prepare_cached(&q)?
        .query_row(bindings.as_slice(), |row| row.get(0))?)
}

fn unknown_audience_count(
    db: &Connection,
    sc: &ScopeSql,
    p: &ReadPlan,
    scopes: &dyn ToSql,
    kind: &Option<Id>,
) -> Result<usize> {
    if sc.audience_json.is_none() || sc.empty_query {
        return Ok(0);
    }
    let q = format!(
        "SELECT COUNT(*) {} AND NOT EXISTS(SELECT 1 FROM doc_audience a WHERE a.w=d.w)",
        sc.base_pre_collapse
    );
    let bindings = bind_scope(sc, p, scopes, kind, false);
    Ok(db
        .prepare_cached(&q)?
        .query_row(bindings.as_slice(), |row| row.get(0))?)
}

fn time_basis(observed_us: Id, occurred_from: Option<Id>) -> &'static str {
    if occurred_from.is_some() {
        "occurred"
    } else if observed_us != 0 {
        "observed"
    } else {
        "missing"
    }
}

fn emit_checked(
    stamp: ProjectionManifest,
    deps: Vec<Id>,
    body: &Value,
    host: Host,
    max: usize,
) -> Result<Pending> {
    let frame = host.frame(body)?;
    ensure!(frame.len() <= max, "budget cannot carry required waterline");
    Ok(query::pending(stamp, deps, frame))
}

fn set_pagination(
    body: &mut Value,
    start: usize,
    consumed: usize,
    total: usize,
    evidence_empty: bool,
) {
    let next = start + consumed;
    if consumed > 0 && next < total && next <= MAX_SCAN_START {
        body["next_start"] = json!(next);
        body["exhausted"] = json!(false);
        body["reason"] = json!(query::SHORT);
    } else if next < total {
        body["next_start"] = Value::Null;
        body["exhausted"] = json!(false);
        body["reason"] = json!(query::SHORT);
    } else {
        body["next_start"] = Value::Null;
        body["exhausted"] = json!(true);
        body["reason"] = if evidence_empty {
            json!(query::NO)
        } else {
            Value::Null
        };
    }
}

#[allow(clippy::too_many_arguments)]
fn shrink_to_fit(
    body: &mut Value,
    deps: &mut Vec<Id>,
    dep_counts: &mut Vec<usize>,
    host: &Host,
    max: usize,
    start: usize,
    consumed: &mut usize,
    total: usize,
) -> Result<Vec<u8>> {
    set_pagination(
        body,
        start,
        *consumed,
        total,
        body["evidence"].as_array().unwrap().is_empty(),
    );
    let mut frame = host.frame(body)?;
    while frame.len() > max && !body["evidence"].as_array().unwrap().is_empty() {
        body["evidence"].as_array_mut().unwrap().pop();
        if let Some(n) = dep_counts.pop() {
            deps.truncate(deps.len().saturating_sub(n));
        }
        *consumed = consumed.saturating_sub(1);
        set_pagination(
            body,
            start,
            *consumed,
            total,
            body["evidence"].as_array().unwrap().is_empty(),
        );
        frame = host.frame(body)?;
    }
    ensure!(frame.len() <= max, "budget cannot carry required waterline");
    Ok(frame)
}

fn worst_trailer(body: &mut Value) {
    body["reason"] = json!(query::SHORT);
    body["exhausted"] = json!(false);
    body["next_start"] = json!(MAX_SCAN_START);
}

#[derive(Clone)]
struct HistDoc {
    w: Id,
    ns: String,
    source: Option<Hash>,
    family_kind: Id,
    occurred_from: Option<Id>,
    observed_us: Id,
    len: Id,
    is_latest: bool,
    latest_r: Id,
}

type RawHistRow = (Id, String, Option<Hash>, Id, Id, Option<Id>, Id, Id);

#[allow(clippy::too_many_arguments)]
fn historical_candidates(
    db: &Connection,
    s: &Store,
    sc: &ScopeSql,
    p: &ReadPlan,
    scopes: &dyn ToSql,
    kind: &Option<Id>,
    collapse_revisions: bool,
    require_source: bool,
) -> Result<(Vec<HistDoc>, bool, usize)> {
    let extra = if require_source {
        " AND d.source IS NOT NULL"
    } else {
        ""
    };
    let q = format!(
        "SELECT d.w, d.ns, d.source, d.r, d.family_kind, d.occurred_from, d.observed_us, d.len \
         {} {extra} \
         ORDER BY COALESCE(d.occurred_from,NULLIF(d.observed_us,0),0) ASC, d.w ASC",
        sc.sql
    );
    let bindings = bind_scope(sc, p, scopes, kind, true);
    let raw: Vec<RawHistRow> = db
        .prepare_cached(&q)?
        .query_map(bindings.as_slice(), |row| {
            Ok((
                row.get(0)?,
                row.get(1)?,
                row.get(2)?,
                row.get(3)?,
                row.get(4)?,
                row.get(5)?,
                row.get(6)?,
                row.get(7)?,
            ))
        })?
        .collect::<rusqlite::Result<_>>()?;
    let namespaces = raw.iter().map(|row| row.1.as_str()).collect();
    let heads = s.revisions_at_batch(&namespaces, p.known_at)?;
    let mut erased = false;
    let mut eligible = Vec::with_capacity(raw.len());
    for (w, ns, source, r, fkind, occ, obs, len) in raw {
        let (latest_r, live) = if let Some(src) = source {
            *heads
                .get(&(ns.clone(), src))
                .context("missing historical head")?
        } else {
            (r, true)
        };
        if !live {
            erased = true;
            continue;
        }
        if collapse_revisions && fkind != 2 && r != latest_r {
            continue;
        }
        eligible.push(HistDoc {
            w,
            ns,
            source,
            family_kind: fkind,
            occurred_from: occ,
            observed_us: obs,
            len,
            is_latest: fkind == 2 || r == latest_r,
            latest_r,
        });
    }
    let unknown_count = unknown_audience_count(db, sc, p, scopes, kind)?;
    Ok((eligible, erased, unknown_count))
}

const BLOCK: usize = 512;
pub(super) struct Block<T> {
    start: usize,
    total: usize,
    rows: Vec<T>,
    latest: BTreeMap<Id, bool>,
    erased: bool,
    unknown: usize,
}
impl<T: Clone> Block<T> {
    fn page(
        slot: &Slot<Self>,
        key: PageKey,
        start: usize,
        limit: usize,
        body: &mut Value,
        load: impl FnOnce(&mut Value) -> Result<(usize, Vec<T>, BTreeMap<Id, bool>)>,
    ) -> Result<(usize, Vec<T>, BTreeMap<Id, bool>)> {
        let mut cache = slot.borrow_mut();
        if !cache.as_ref().is_some_and(|(k, b)| {
            *k == key && start >= b.start && (start + limit).min(b.total) <= b.start + b.rows.len()
        }) {
            let (total, rows, latest) = load(body)?;
            *cache = Some((
                key,
                Self {
                    start,
                    total,
                    rows,
                    latest,
                    erased: body["unknown_after_erasure"] == true,
                    unknown: body["unknown_count"].as_u64().unwrap() as usize,
                },
            ));
        }
        let (_, b) = cache.as_ref().unwrap();
        body["unknown_after_erasure"] = json!(b.erased);
        body["unknown_count"] = json!(b.unknown);
        Ok((
            b.total,
            b.rows
                .iter()
                .skip(start - b.start)
                .take(limit)
                .cloned()
                .collect(),
            b.latest.clone(),
        ))
    }
}

pub(super) fn prepare_scan(
    slot: &Slot<Block<Id>>,
    db: &Connection,
    s: &Store,
    stamp: ProjectionManifest,
    r: &Request,
    p: &ReadPlan,
    host: Host,
) -> Result<Pending> {
    ensure!(
        r.max_per_family.is_none(),
        "max_per_family is not supported with order=scan"
    );
    let limit = r.limit.unwrap_or(64);
    ensure!((1..=64).contains(&limit), "page size");
    let cursor = hex::encode(stamp.input_root);
    let max = p.byte_budget.min(6000);
    let mut body = json!({
        "cursor": cursor,
        "searchable_s": stamp.input_seq,
        "revocation_epoch": stamp.revocation_epoch,
        "external_coverage": p.external_coverage,
        "unknown_count": 0,
        "conflict": false,
        "unknown_after_erasure": false,
        "reason": Value::Null,
        "evidence": [],
        "total": 0,
        "exhausted": true,
        "next_start": Value::Null,
        "body_bytes_decrypted": 0,
        "metadata_bytes_decrypted": 0,
        "pieces": 0
    });
    if p.physical_domain != s.domain()?
        || p.namespaces.is_empty()
        || p.capability != "local"
        || r.cursor.as_ref().is_some_and(|c| c != &cursor)
    {
        body["reason"] = json!(query::BLOCKED);
        body["exhausted"] = json!(false);
        return emit_checked(stamp, vec![], &body, host, max);
    }
    let collapse = r.collapse.as_deref().unwrap_or("none");
    ensure!(
        collapse != "source",
        "use fields=outline for per-source scan"
    );
    let historical = p.known_at < stamp.input_seq;
    let sc = build_scope(r, collapse != "none", historical)?;
    if sc.empty_query {
        body["reason"] = json!(query::WEAK);
        return emit_checked(stamp, vec![], &body, host, max);
    }
    let scopes = query::scopes(p)?;
    let (total, page_ids, hist_latest) = Block::page(
        slot,
        PageKey::new(stamp, r, p)?,
        r.start,
        limit,
        &mut body,
        |body| {
            Ok(if historical {
                let (eligible, erased, unknown_count) = historical_candidates(
                    db,
                    s,
                    &sc,
                    p,
                    &scopes,
                    &r.kind,
                    collapse != "none",
                    false,
                )?;
                body["unknown_after_erasure"] = json!(erased);
                body["unknown_count"] = json!(unknown_count);
                let tot = eligible.len();
                let slice = eligible
                    .into_iter()
                    .skip(r.start)
                    .take(BLOCK)
                    .collect::<Vec<_>>();
                let latest_map = slice.iter().map(|h| (h.w, h.is_latest)).collect();
                let ids = slice.into_iter().map(|h| h.w).collect();
                (tot, ids, latest_map)
            } else {
                if erased_match_exists(db, &sc, p, &scopes, &r.kind)? {
                    body["unknown_after_erasure"] = json!(true);
                }
                body["unknown_count"] =
                    json!(unknown_audience_count(db, &sc, p, &scopes, &r.kind)?);
                let bindings = bind_scope(&sc, p, &scopes, &r.kind, true);
                let tot: usize = db
                    .prepare_cached(&format!("SELECT COUNT(*) {}", sc.sql))?
                    .query_row(bindings.as_slice(), |row| row.get(0))?;
                let fetch_limit = BLOCK as Id;
                let start_i64 = r.start as Id;
                let mut page_bindings = bindings;
                page_bindings.push((":limit", &fetch_limit));
                page_bindings.push((":start", &start_i64));
                let page_sql = format!(
                    "SELECT d.w {} ORDER BY COALESCE(d.occurred_from,NULLIF(d.observed_us,0),0) ASC, d.w ASC LIMIT :limit OFFSET :start",
                    sc.sql
                );
                let ids: Vec<Id> = if tot == 0 || r.start >= tot {
                    vec![]
                } else {
                    db.prepare_cached(&page_sql)?
                        .query_map(page_bindings.as_slice(), |row| row.get(0))?
                        .collect::<rusqlite::Result<_>>()?
                };
                (tot, ids, BTreeMap::new())
            })
        },
    )?;
    body["total"] = json!(total);
    if total == 0 || r.start >= total {
        body["reason"] = json!(query::NO);
        body["exhausted"] = json!(true);
        return emit_checked(stamp, vec![], &body, host, max);
    }
    let mut metadata = lexical::metadata_batch(db, &page_ids, false)?;
    let mut deps = Vec::new();
    let mut dep_counts = Vec::new();
    let mut consumed = 0usize;
    worst_trailer(&mut body);
    for w in page_ids {
        let Some(mut meta) = metadata.remove(&w) else {
            consumed += 1;
            continue;
        };
        ensure!(allowed(p, &meta.ns, &meta.label) && meta.seq <= p.known_at);
        if let Some(&is_lat) = hist_latest.get(&w) {
            meta.is_latest = is_lat;
            meta.head_erased = false;
        }
        let mut item = json!({
            "w": w,
            "revision": meta.r,
            "namespace": meta.ns,
            "source": hex::encode(meta.source),
            "kind": meta.kind,
            "observed_us": meta.observed_us,
            "time_basis": time_basis(meta.observed_us, meta.occurred_from),
            "quote_sha256": hex::encode(meta.quote),
            "total_bytes": meta.len
        });
        if let Some(occurred_from) = meta.occurred_from {
            item["occurred_from"] = json!(occurred_from);
        }
        if meta.family_kind != "opaque" {
            item["family_kind"] = json!(meta.family_kind);
        }
        if !meta.is_latest || meta.family_kind == "revision_chain" {
            item["is_latest"] = json!(meta.is_latest);
        }
        if deps.len() >= 64 {
            break;
        }
        body["evidence"].as_array_mut().unwrap().push(item);
        if host.planned_size(&body)? > max {
            body["evidence"].as_array_mut().unwrap().pop();
            break;
        }
        deps.push(w);
        dep_counts.push(1);
        consumed += 1;
    }
    let frame = shrink_to_fit(
        &mut body,
        &mut deps,
        &mut dep_counts,
        &host,
        max,
        r.start,
        &mut consumed,
        total,
    )?;
    Ok(query::pending(stamp, deps, frame))
}

#[derive(Clone)]
pub(super) struct OutlineEntry {
    source: Hash,
    latest_r: Id,
    family_kind: Id,
    first_w: Id,
    last_w: Id,
    first_occ: Option<Id>,
    last_occ: Option<Id>,
    first_eff: Id,
    last_eff: Id,
    obs_us: Id,
    count: usize,
    src_bytes: Id,
}

pub(super) fn prepare_outline(
    slot: &Slot<Block<OutlineEntry>>,
    db: &Connection,
    s: &Store,
    stamp: ProjectionManifest,
    r: &Request,
    p: &ReadPlan,
    host: Host,
) -> Result<Pending> {
    let limit = r.limit.unwrap_or(32);
    ensure!((1..=64).contains(&limit), "page size");
    let cursor = hex::encode(stamp.input_root);
    let max = p.byte_budget.min(6000);
    let mut body = json!({
        "cursor": cursor,
        "searchable_s": stamp.input_seq,
        "revocation_epoch": stamp.revocation_epoch,
        "external_coverage": p.external_coverage,
        "unknown_count": 0,
        "conflict": false,
        "unknown_after_erasure": false,
        "reason": Value::Null,
        "evidence": [],
        "total": 0,
        "exhausted": true,
        "next_start": Value::Null,
        "body_bytes_decrypted": 0,
        "metadata_bytes_decrypted": 0,
        "pieces": 0
    });
    if p.physical_domain != s.domain()?
        || p.namespaces.is_empty()
        || p.capability != "local"
        || r.cursor.as_ref().is_some_and(|c| c != &cursor)
    {
        body["reason"] = json!(query::BLOCKED);
        body["exhausted"] = json!(false);
        return emit_checked(stamp, vec![], &body, host, max);
    }
    let historical = p.known_at < stamp.input_seq;
    let sc = build_scope(r, true, historical)?;
    if sc.empty_query {
        body["reason"] = json!(query::WEAK);
        return emit_checked(stamp, vec![], &body, host, max);
    }
    let scopes = query::scopes(p)?;
    let recent = r.order.as_deref() == Some("recent");
    let (total, entries, _) = Block::page(
        slot,
        PageKey::new(stamp, r, p)?,
        r.start,
        limit,
        &mut body,
        |body| {
            Ok(if historical {
                let (eligible, erased, unknown_count) =
                    historical_candidates(db, s, &sc, p, &scopes, &r.kind, true, true)?;
                body["unknown_after_erasure"] = json!(erased);
                body["unknown_count"] = json!(unknown_count);
                let mut grouped: BTreeMap<(String, Hash), OutlineEntry> = BTreeMap::new();
                for doc in eligible {
                    let Some(src) = doc.source else { continue };
                    let eff = doc
                        .occurred_from
                        .or((doc.observed_us != 0).then_some(doc.observed_us))
                        .unwrap_or(0);
                    grouped
                        .entry((doc.ns.clone(), src))
                        .and_modify(|e| {
                            e.latest_r = e.latest_r.max(doc.latest_r);
                            e.family_kind = e.family_kind.max(doc.family_kind);
                            e.first_w = e.first_w.min(doc.w);
                            e.last_w = e.last_w.max(doc.w);
                            e.first_occ = match (e.first_occ, doc.occurred_from) {
                                (Some(a), Some(b)) => Some(a.min(b)),
                                (a, b) => a.or(b),
                            };
                            e.last_occ = match (e.last_occ, doc.occurred_from) {
                                (Some(a), Some(b)) => Some(a.max(b)),
                                (a, b) => a.or(b),
                            };
                            e.first_eff = e.first_eff.min(eff);
                            e.last_eff = e.last_eff.max(eff);
                            e.obs_us = e.obs_us.max(doc.observed_us);
                            e.count += 1;
                            e.src_bytes += doc.len;
                        })
                        .or_insert(OutlineEntry {
                            source: src,
                            latest_r: doc.latest_r,
                            family_kind: doc.family_kind,
                            first_w: doc.w,
                            last_w: doc.w,
                            first_occ: doc.occurred_from,
                            last_occ: doc.occurred_from,
                            first_eff: eff,
                            last_eff: eff,
                            obs_us: doc.observed_us,
                            count: 1,
                            src_bytes: doc.len,
                        });
                }
                let mut list: Vec<OutlineEntry> = grouped.into_values().collect();
                if recent {
                    list.sort_by(|a, b| {
                        b.last_eff
                            .cmp(&a.last_eff)
                            .then_with(|| b.last_w.cmp(&a.last_w))
                    });
                } else {
                    list.sort_by(|a, b| {
                        a.first_eff
                            .cmp(&b.first_eff)
                            .then_with(|| a.first_w.cmp(&b.first_w))
                    });
                }
                let tot = list.len();
                let page = list.into_iter().skip(r.start).take(BLOCK).collect();
                (tot, page, BTreeMap::new())
            } else {
                if erased_match_exists(db, &sc, p, &scopes, &r.kind)? {
                    body["unknown_after_erasure"] = json!(true);
                }
                body["unknown_count"] =
                    json!(unknown_audience_count(db, &sc, p, &scopes, &r.kind)?);
                let bindings = bind_scope(&sc, p, &scopes, &r.kind, true);
                let count_sql = format!(
                    "SELECT COUNT(*) FROM (SELECT 1 {} AND d.source IS NOT NULL GROUP BY d.ns, d.source)",
                    sc.sql
                );
                let tot: usize = db
                    .prepare_cached(&count_sql)?
                    .query_row(bindings.as_slice(), |row| row.get(0))?;
                let rows = if tot == 0 || r.start >= tot {
                    vec![]
                } else {
                    let order_clause = if recent {
                        "COALESCE(last_eff, 0) DESC, last_w DESC"
                    } else {
                        "COALESCE(first_eff, 0) ASC, first_w ASC"
                    };
                    let fetch_limit = BLOCK as Id;
                    let start_i64 = r.start as Id;
                    let mut page_bindings = bindings;
                    page_bindings.push((":limit", &fetch_limit));
                    page_bindings.push((":start", &start_i64));
                    let page_sql = format!(
                        "SELECT d.ns, d.source, max(d.r), max(d.family_kind), \
                        min(d.w) AS first_w, max(d.w) AS last_w, \
                        min(d.occurred_from), max(d.occurred_from), \
                        min(COALESCE(d.occurred_from, NULLIF(d.observed_us, 0))) AS first_eff, \
                        max(COALESCE(d.occurred_from, NULLIF(d.observed_us, 0))) AS last_eff, \
                        max(d.observed_us), count(*), sum(d.len) \
                 {} AND d.source IS NOT NULL \
                 GROUP BY d.ns, d.source \
                 ORDER BY {} \
                 LIMIT :limit OFFSET :start",
                        sc.sql, order_clause
                    );
                    db.prepare_cached(&page_sql)?
                        .query_map(page_bindings.as_slice(), |row| {
                            Ok(OutlineEntry {
                                source: row.get(1)?,
                                latest_r: row.get(2)?,
                                family_kind: row.get(3)?,
                                first_w: row.get(4)?,
                                last_w: row.get(5)?,
                                first_occ: row.get(6)?,
                                last_occ: row.get(7)?,
                                first_eff: row.get::<_, Option<Id>>(8)?.unwrap_or(0),
                                last_eff: row.get::<_, Option<Id>>(9)?.unwrap_or(0),
                                obs_us: row.get(10)?,
                                count: row.get(11)?,
                                src_bytes: row.get(12)?,
                            })
                        })?
                        .collect::<rusqlite::Result<_>>()?
                };
                (tot, rows, BTreeMap::new())
            })
        },
    )?;
    body["total"] = json!(total);
    if total == 0 || r.start >= total {
        body["reason"] = json!(query::NO);
        body["exhausted"] = json!(true);
        return emit_checked(stamp, vec![], &body, host, max);
    }
    let first_ids: Vec<Id> = entries.iter().map(|e| e.first_w).collect();
    let mut first_meta = lexical::metadata_batch(db, &first_ids, false)?;
    let mut deps = Vec::new();
    let mut dep_counts = Vec::new();
    let mut consumed = 0usize;
    worst_trailer(&mut body);
    for e in entries {
        let Some(meta) = first_meta.remove(&e.first_w) else {
            consumed += 1;
            continue;
        };
        ensure!(allowed(p, &meta.ns, &meta.label) && meta.seq <= p.known_at);
        let needed_deps = if e.last_w != e.first_w { 2 } else { 1 };
        if deps.len() + needed_deps > 64 {
            break;
        }
        let fk_name = lexical::family_kind_name(e.family_kind);
        let is_latest = fk_name == "append_container" || meta.r == e.latest_r;
        let mut item = json!({
            "w": e.first_w,
            "last_w": e.last_w,
            "revision": meta.r,
            "latest_revision": e.latest_r,
            "namespace": meta.ns,
            "source": hex::encode(e.source),
            "kind": meta.kind,
            "observed_us": e.obs_us,
            "time_basis": time_basis(e.obs_us, e.first_occ),
            "quote_sha256": hex::encode(meta.quote),
            "total_bytes": meta.len,
            "source_bytes": e.src_bytes,
            "witness_count": e.count
        });
        if let Some(t) = e.first_occ {
            item["first_occurred_us"] = json!(t);
        }
        if let Some(t) = e.last_occ {
            item["last_occurred_us"] = json!(t);
        }
        if fk_name != "opaque" {
            item["family_kind"] = json!(fk_name);
        }
        if !is_latest || fk_name == "revision_chain" {
            item["is_latest"] = json!(is_latest);
        }
        body["evidence"].as_array_mut().unwrap().push(item);
        if host.planned_size(&body)? > max {
            body["evidence"].as_array_mut().unwrap().pop();
            break;
        }
        deps.push(e.first_w);
        if e.last_w != e.first_w {
            deps.push(e.last_w);
        }
        dep_counts.push(needed_deps);
        consumed += 1;
    }
    let frame = shrink_to_fit(
        &mut body,
        &mut deps,
        &mut dep_counts,
        &host,
        max,
        r.start,
        &mut consumed,
        total,
    )?;
    Ok(query::pending(stamp, deps, frame))
}

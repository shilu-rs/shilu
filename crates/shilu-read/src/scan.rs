use super::*;
use query::time_basis;
use rusqlite::ToSql;
use serde_json::{Value, json};

// The caller retains the original request, grants, cut and frame budget.
// Discard every candidate and counter from the failed attempt. Never retry
// validation errors, policy denials, cursor mismatches or output I/O errors.
pub(super) fn retry<T>(
    index: &Index,
    store: &Store,
    mut attempt: impl FnMut(&Index) -> Result<T>,
) -> Result<T> {
    let error = match attempt(index) {
        Ok(result) => return Ok(result),
        Err(e) => e,
    };
    if !error.is::<shilu_store::SnapshotMoved>()
        && !matches!(
            error
                .downcast_ref::<rusqlite::Error>()
                .and_then(|e| e.sqlite_error_code()),
            Some(rusqlite::ErrorCode::DatabaseBusy | rusqlite::ErrorCode::DatabaseLocked)
        )
    {
        return Err(error);
    }
    let top = store.manifest(LEXICAL_VERSION)?;
    ensure!(
        index.stamp.revocation_epoch == top.revocation_epoch
            && index.stamp.store_id == top.store_id,
        "revoked snapshot"
    );
    store.check_prefix(&index.stamp, &top)?;
    let fresh = Index::open_reader(index.path())?;
    ensure!(fresh.stamp == top, "stale retry");
    attempt(&fresh)
}

pub(super) const MAX_SCAN_START: usize = 100_000;

#[derive(Default)]
struct ScopeSql {
    filters: lexical::Filters,
    sql: String,
    base_pre_collapse: String,
    from: Option<Id>,
    to: Option<Id>,
    audience_json: Option<String>,
    expr: Option<String>,
    names: Vec<(String, String)>,
    empty_query: bool,
    has_time: bool,
}

pub(super) const VISIBLE: &str = " AND (d.family_kind=2 OR COALESCE(ch.head_erased,0)=0)";

fn build_scope(
    r: &Request,
    filters: lexical::Filters,
    scopes: &str,
    collapse_revisions: bool,
    historical: bool,
) -> Result<ScopeSql> {
    ensure!(
        r.kind != Some(3),
        "kind=3 nested anchors are not indexed; use open(witness=...) directly"
    );
    ensure!(r.query.len() <= 4096, "query bounds");
    let trimmed = r.query.trim();
    let expr = if trimmed.is_empty() && filters.clauses.is_empty() {
        None
    } else {
        match search::Query::structured(trimmed, &filters.clauses).map(|q| q.expression()) {
            Some(e) => Some(e),
            None => {
                return Ok(ScopeSql {
                    empty_query: true,
                    ..Default::default()
                });
            }
        }
    };
    let has_time = (r.strict_time == Some(true) || r.time_mode.as_deref() != Some("boost"))
        && (r.time_from.is_some() || r.time_to.is_some());
    let audience = query::audience_set(r.perspective_in.as_deref());
    let audience_json = audience.as_ref().map(serde_json::to_string).transpose()?;
    let names = lexical::scope_names(scopes)?;
    let mut pre = String::from(if expr.is_some() {
        "FROM terms JOIN doc d ON d.w=terms.rowid"
    } else {
        "FROM doc d"
    });
    let mut base = pre.clone();
    if !historical {
        base.push_str(" LEFT JOIN chain_head ch ON ch.ns=d.ns AND ch.source=d.source");
    }
    let common_where = format!(
        " WHERE d.origin_channel<>'external_memory' AND d.injected_only=0 AND d.label=:capability AND d.s<=:known_at \
         AND {} AND ((:kind IS NULL AND d.kind<>3) OR d.kind=:kind)",
        lexical::scope_clause(&names)
    );
    for clause in [&mut pre, &mut base] {
        clause.push_str(&common_where);
        clause.push_str(&filters.sql);
    }
    if r.event_only == Some(true) {
        for clause in [&mut pre, &mut base] {
            clause.push_str(" AND d.occurred_from IS NOT NULL");
        }
    }
    if expr.is_some() {
        pre.push_str(" AND terms MATCH :expr");
        base.push_str(" AND terms MATCH :expr");
    }
    if !historical {
        base.push_str(VISIBLE);
        if collapse_revisions {
            base.push_str(" AND (d.family_kind=2 OR ch.latest_r IS NULL OR d.r=ch.latest_r)");
        }
    }
    if has_time {
        pre.push_str(&filters.time_clause());
        base.push_str(&filters.time_clause());
    }
    let mut sql = base;
    if audience_json.is_some() {
        sql.push_str(
            " AND EXISTS(SELECT 1 FROM doc_audience a \
             WHERE a.w=d.w AND a.audience IN (SELECT value FROM json_each(:audience)))",
        );
    }
    if matches!(
        r.collapse.as_deref(),
        Some("latest_matching" | "matched_with_head")
    ) {
        let matching = sql.replace(VISIBLE, "");
        sql += &format!(
            " AND (d.family_kind=2 OR (d.ns,d.source,d.r) IN (SELECT d.ns,d.source,max(d.r) {matching} GROUP BY d.ns,d.source))"
        );
    }
    Ok(ScopeSql {
        sql,
        base_pre_collapse: pre,
        filters,
        from: r.time_from,
        to: r.time_to,
        audience_json,
        expr,
        names,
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
        (":kind", kind),
    ];
    sc.filters.bind(&mut out);
    if sc.names.is_empty() {
        out.push((":scopes", scopes));
    } else {
        for (k, v) in &sc.names {
            out.push((k.as_str(), v));
        }
    }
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
        .replacen(VISIBLE, " AND d.family_kind<>2 AND ch.head_erased=1", 1)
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

fn emit_checked(
    stamp: ProjectionManifest,
    s: &Store,
    p: &ReadPlan,
    mut body: Value,
    host: Host,
    max: usize,
) -> Result<Pending> {
    body["visible_empty"] = json!(query::visible_empty(s, p, &body)?);
    let frame = host.frame(&body)?;
    ensure!(frame.len() <= max, "budget cannot carry required waterline");
    Ok(query::pending(stamp, vec![], frame))
}

fn set_pagination(body: &mut Value, start: usize, consumed: usize, total: usize) {
    let next = start + consumed;
    let empty = body["evidence"].as_array().unwrap().is_empty();
    body["next_start"] = if consumed > 0 && next < total && next <= MAX_SCAN_START {
        json!(next)
    } else {
        Value::Null
    };
    body["exhausted"] = json!(next >= total);
    body["reason"] = if next < total {
        json!(query::SHORT)
    } else if empty {
        json!(query::NO)
    } else {
        Value::Null
    };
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
    set_pagination(body, start, *consumed, total);
    let mut frame = host.frame(body)?;
    while frame.len() > max && !body["evidence"].as_array().unwrap().is_empty() {
        body["evidence"].as_array_mut().unwrap().pop();
        if let Some(n) = dep_counts.pop() {
            deps.truncate(deps.len().saturating_sub(n));
        }
        *consumed = consumed.saturating_sub(1);
        set_pagination(body, start, *consumed, total);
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

mod history;
use history::*;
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

fn scan_frame(
    s: &Store,
    stamp: ProjectionManifest,
    r: &Request,
    p: &ReadPlan,
) -> Result<(Value, usize)> {
    let cursor = hex::encode(stamp.input_root);
    let max = p.byte_budget.min(6000);
    let mut body = json!({
        "has_visible_authority":s.has_visible_authority(p)?, "visible_empty":false,
        "cursor":cursor, "searchable_s":stamp.input_seq, "revocation_epoch":stamp.revocation_epoch,
        "external_coverage":p.external_coverage, "unknown_count":0, "conflict":false,
        "unknown_after_erasure":false, "reason":Value::Null, "evidence":[],
        "total":0, "exhausted":true, "next_start":Value::Null,
        "body_bytes_decrypted":0, "metadata_bytes_decrypted":0, "pieces":0
    });
    let stale = r.cursor.as_ref().is_some_and(|c| c != &cursor);
    if p.physical_domain != s.domain()?
        || p.namespaces.is_empty()
        || p.capability != "local"
        || stale
    {
        if stale {
            body["error_code"] = json!("stale_cursor");
        }
        body["reason"] = json!(query::BLOCKED);
        body["exhausted"] = json!(false);
    }
    Ok((body, max))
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
    let (mut body, max) = scan_frame(s, stamp, r, p)?;
    if body["reason"] == query::BLOCKED {
        return emit_checked(stamp, s, p, body, host, max);
    }
    let collapse = r.collapse.as_deref().unwrap_or("none");
    ensure!(
        collapse != "source",
        "use fields=outline for per-source scan"
    );
    let historical = p.known_at < stamp.input_seq;
    let scopes = query::scopes(p)?;
    let sc = build_scope(
        r,
        lexical::Filters::new(r, s, p)?,
        &scopes,
        collapse == "revision_chain",
        historical,
    )?;
    if sc.empty_query {
        body["reason"] = json!(query::WEAK);
        return emit_checked(stamp, s, p, body, host, max);
    }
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
                    collapse == "revision_chain",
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
                    "SELECT d.w {} ORDER BY COALESCE({},0) ASC, d.w ASC LIMIT :limit OFFSET :start",
                    sc.sql, sc.filters.clock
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
        return emit_checked(stamp, s, p, body, host, max);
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
        meta.check_member(s, w, p.known_at)?;
        let mut item = meta.index_row(w);
        if collapse == "matched_with_head" {
            item["head_matched"] = json!(meta.is_latest);
            item["latest_revision"] = json!(
                s.revision_at(&meta.ns, &meta.source, p.known_at)?
                    .map(|v| v.0)
            );
        }
        let mut links = vec![];
        meta.link(&mut item, &mut links, r);
        if deps.len() + links.len() >= 64 {
            break;
        }
        query::delivery::stage(&mut body, &item);
        body["evidence"].as_array_mut().unwrap().push(item);
        if host.planned_size(&body)? > max {
            body["evidence"].as_array_mut().unwrap().pop();
            break;
        }
        deps.push(w);
        dep_counts.push(1 + links.len());
        deps.extend(links);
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

mod outline;
pub(crate) use outline::*;

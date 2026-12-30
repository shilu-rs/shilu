use super::*;
#[derive(Clone)]
pub(crate) struct OutlineEntry {
    source: Hash,
    latest_r: Id,
    family_kind: Id,
    first_w: Id,
    last_w: Id,
    body_w: Option<Id>,
    first_occ: Option<Id>,
    last_occ: Option<Id>,
    first_eff: Option<Id>,
    last_eff: Option<Id>,
    obs_us: Id,
    count: usize,
    src_bytes: Id,
}

pub(crate) fn prepare_outline(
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
    let (mut body, max) = scan_frame(s, stamp, r, p)?;
    if body["reason"] == query::BLOCKED {
        return emit_checked(stamp, s, p, body, host, max);
    }
    let historical = p.known_at < stamp.input_seq;
    let scopes = query::scopes(p)?;
    let latest = !matches!(
        r.collapse.as_deref(),
        Some("all_revisions" | "latest_matching" | "matched_with_head")
    );
    let sc = build_scope(
        r,
        lexical::Filters::new(r, s, p)?,
        &scopes,
        latest,
        historical,
    )?;
    if sc.empty_query {
        body["reason"] = json!(query::WEAK);
        return emit_checked(stamp, s, p, body, host, max);
    }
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
                    historical_candidates(db, s, &sc, p, &scopes, &r.kind, latest, true)?;
                body["unknown_after_erasure"] = json!(erased);
                body["unknown_count"] = json!(unknown_count);
                let mut grouped: BTreeMap<(String, Hash), OutlineEntry> = BTreeMap::new();
                for doc in eligible {
                    let Some(src) = doc.source else { continue };
                    let observed = (doc.observed_us != 0).then_some(doc.observed_us);
                    let eff = match r.time_basis.as_deref() {
                        Some("observed") => observed,
                        Some("occurred") => doc.occurred_from,
                        _ => doc.occurred_from.or(observed),
                    };
                    grouped
                        .entry((doc.ns.clone(), src))
                        .and_modify(|e| {
                            e.latest_r = e.latest_r.max(doc.latest_r);
                            e.family_kind = e.family_kind.max(doc.family_kind);
                            e.first_w = e.first_w.min(doc.w);
                            e.last_w = e.last_w.max(doc.w);
                            if doc.kind == 1 {
                                e.body_w = Some(e.body_w.map_or(doc.w, |bw| bw.min(doc.w)));
                            }
                            e.first_occ = e.first_occ.into_iter().chain(doc.occurred_from).min();
                            e.last_occ = e.last_occ.max(doc.occurred_from);
                            e.first_eff = e.first_eff.into_iter().chain(eff).min();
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
                            body_w: (doc.kind == 1).then_some(doc.w),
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
                    list.sort_by_key(|e| std::cmp::Reverse((e.last_eff.unwrap_or(0), e.last_w)));
                } else {
                    list.sort_by_key(|e| (e.first_eff.unwrap_or(0), e.first_w));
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
                        "SELECT d.ns, d.source, max(COALESCE(ch.latest_r,d.r)), max(d.family_kind), \
                        min(d.w) AS first_w, max(d.w) AS last_w, min(CASE WHEN d.kind=1 THEN d.w END), \
                        min(d.occurred_from), max(d.occurred_from), \
                        min({clock}) AS first_eff, \
                        max({clock}) AS last_eff, \
                        max(d.observed_us), count(*), sum(d.len) \
                 {} AND d.source IS NOT NULL \
                 GROUP BY d.ns, d.source \
                 ORDER BY {} \
                 LIMIT :limit OFFSET :start",
                        sc.sql,
                        order_clause,
                        clock = sc.filters.clock
                    );
                    db.prepare_cached(&page_sql)?
                        .query_map(page_bindings.as_slice(), |row| {
                            Ok(OutlineEntry {
                                source: row.get(1)?,
                                latest_r: row.get(2)?,
                                family_kind: row.get(3)?,
                                first_w: row.get(4)?,
                                last_w: row.get(5)?,
                                body_w: row.get(6)?,
                                first_occ: row.get(7)?,
                                last_occ: row.get(8)?,
                                first_eff: row.get(9)?,
                                last_eff: row.get(10)?,
                                obs_us: row.get(11)?,
                                count: row.get(12)?,
                                src_bytes: row.get(13)?,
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
        return emit_checked(stamp, s, p, body, host, max);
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
        let extra_body = e.body_w.filter(|&bw| bw != e.first_w && bw != e.last_w);
        let needed_deps =
            1 + usize::from(e.last_w != e.first_w) + usize::from(extra_body.is_some());
        if deps.len() + needed_deps > 64 {
            break;
        }
        let fk_name = lexical::family_kind_name(e.family_kind);
        let is_latest = if meta.family_kind == "append_container" {
            s.member_is_latest(e.first_w, p.known_at)?
        } else {
            meta.r == e.latest_r
        };
        let mut item = json!({
            "w":e.first_w, "speaker":meta.speaker, "last_w":e.last_w,
            "revision":meta.r, "latest_revision":e.latest_r, "namespace":meta.ns,
            "source":hex::encode(e.source), "kind":meta.kind, "observed_us":e.obs_us,
            "time_basis":time_basis(e.obs_us, e.first_occ), "quote_sha256":hex::encode(meta.quote),
            "total_bytes":meta.len, "source_bytes":e.src_bytes, "witness_count":e.count
        });
        if r.collapse.as_deref() == Some("matched_with_head") {
            item["head_matched"] = json!(is_latest);
        }
        if let Some(bw) = e.body_w.filter(|&bw| bw != e.first_w) {
            item["body_w"] = json!(bw);
        }
        meta.describe_origin(&mut item);
        if let Some(t) = meta.occurred_from {
            item["occurred_from"] = json!(t);
        }
        if let Some(t) = e.first_occ {
            item["first_occurred_us"] = json!(t);
        }
        if let Some(t) = e.last_occ {
            item["last_occurred_us"] = json!(t);
        }
        query::family(&mut item, fk_name, is_latest, true);
        query::delivery::stage(&mut body, &item);
        body["evidence"].as_array_mut().unwrap().push(item);
        if host.planned_size(&body)? > max {
            body["evidence"].as_array_mut().unwrap().pop();
            break;
        }
        deps.push(e.first_w);
        if e.last_w != e.first_w {
            deps.push(e.last_w);
        }
        if let Some(bw) = extra_body {
            deps.push(bw);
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

use super::*;
impl Index {
    #[allow(clippy::too_many_arguments)]
    pub(super) fn page(
        &self,
        s: &Store,
        op: &str,
        r: &Request,
        p: &ReadPlan,
        host: Host,
        stamp: ProjectionManifest,
        fit: fn(&Host, &mut Value, &str, usize, &[envelope::Injection]) -> Result<bool>,
    ) -> Result<Pending> {
        let cursor = hex::encode(stamp.input_root);
        let ranked = matches!(op, "locate" | "collect");
        let token = |start: usize| -> Result<String> {
            let mut spec = r.clone();
            spec.limit = None;
            spec.start = start;
            spec.cursor = None;
            spec.page_token = None;
            spec.ranking_window = Some(r.window());
            Ok(hex::encode(hash(serde_json::to_vec(&(
                op,
                spec,
                &cursor,
                stamp.store_id,
                stamp.revocation_epoch,
                &p.namespaces,
                p.known_at,
            ))?)))
        };
        if ranked && (r.start > 0 && r.ranking_window.is_some() || r.page_token.is_some()) {
            ensure!(
                r.start > 0 && r.page_token.as_ref() == Some(&token(r.start)?),
                "ranking cursor mismatch"
            );
        }
        let mut batch_infos = BTreeMap::<Id, shilu_store::Info>::new();
        let mut m = if p.physical_domain != s.domain()?
            || p.namespaces.is_empty()
            || p.capability != "local"
            || r.cursor.as_ref().is_some_and(|c| c != &cursor)
        {
            Matches::miss(BLOCKED)
        } else {
            match op {
                "locate" => {
                    let key = PageKey::new(stamp, r, p)?;
                    let mut slot = self.candidates.ranked.borrow_mut();
                    if let Some((k, hits)) = slot.as_ref()
                        && *k == key
                    {
                        hits.clone()
                    } else {
                        let hits = self.search(s, r, p)?;
                        *slot = Some((key, hits.clone()));
                        hits
                    }
                }
                "collect" => self.search(s, r, p)?,
                "resolve" => self.resolve(s, r, p)?,
                "open" => {
                    if let Some(witnesses) = &r.witnesses {
                        let mut visible_all = true;
                        for &w in witnesses {
                            if let Some(info) = s.info(w)? {
                                if allowed(p, &info.ns, &info.access) && info.seq <= p.known_at {
                                    batch_infos.insert(w, info);
                                } else {
                                    visible_all = false;
                                }
                            } else {
                                visible_all = false;
                            }
                        }
                        if visible_all {
                            Matches::plain(witnesses.clone())
                        } else {
                            Matches::miss(BLOCKED)
                        }
                    } else if visible(s, r.witness, p)? {
                        if r.before + r.after == 0 {
                            Matches::plain(vec![r.witness])
                        } else {
                            ensure!(r.offset == 0);
                            Matches::plain(s.window(r.witness, r.before, r.after)?)
                        }
                    } else {
                        Matches::miss(BLOCKED)
                    }
                }
                _ => bail!("unsupported primitive"),
            }
        };
        // An explicit window/batch or a keyed decision is indivisible. Do
        // not turn a filtered conflict into an apparent sole authority.
        if r.exact() && (op == "open" || m.atomic) {
            let filters = lexical::Filters::new(r, s, p)?;
            for hit in &m.hits {
                if !filters.accepts(&self.db, hit.w)? {
                    m = Matches::miss(BLOCKED);
                    break;
                }
            }
        }
        let max = p.byte_budget.min(6000);
        if m.hits.is_empty() && m.reason.is_none() {
            m.reason = Some(NO)
        }
        let external_coverage = if op == "open" && p.external_coverage.len() > 256 {
            let end = p.external_coverage.floor_char_boundary(253);
            format!("{}…", &p.external_coverage[..end])
        } else {
            p.external_coverage.clone()
        };
        let mut body = json!({"has_visible_authority":s.has_visible_authority(p)?,"cursor":cursor,"searchable_s":stamp.input_seq,"revocation_epoch":stamp.revocation_epoch,"external_coverage":external_coverage,"unknown_count":if r.perspective_in.is_some() && matches!(op, "locate" | "collect") {m.unknown_count} else {0},"conflict":m.conflict,"unknown_after_erasure":m.unknown,"reason":m.reason,"evidence":[],"body_bytes_decrypted":0,"metadata_bytes_decrypted":0,"pieces":0});
        if r.cursor.as_ref().is_some_and(|c| c != &cursor) {
            body["error_code"] = json!("stale_cursor");
        }
        if let Some((seq, _, _)) = &r.replay_from {
            body["prefix_verified"] = json!(true);
            if op == "resolve" {
                body["replay"] = self.replay(s, r, p, &m, *seq)?;
            }
        }
        let mut deps = vec![];
        let paged = matches!(op, "locate" | "collect") || (op == "open" && r.before + r.after > 0);
        let index_fields =
            r.fields.as_deref() == Some("index") && matches!(op, "locate" | "collect");
        if matches!(op, "locate" | "collect") {
            body["ranking_window"] = json!(r.window());
            body["next_page_token"] = json!("0".repeat(64));
            // A nonempty hit list already proves presence, even if paging or
            // the frame budget eventually leaves no room for those hits.
            body["visible_empty"] = json!(m.hits.is_empty() && visible_empty(s, p, &body)?);
            // Scoped SQLite count before candidate cut, collapse and page-local display.
            body["total"] = json!(m.lexical_total);
        }
        let dedup_locate = op == "locate";
        let lookup = if dedup_locate {
            self.related(&m.hits, r, p)?
        } else {
            BTreeMap::new()
        };
        if op == "open" && !paged {
            delivery::intent(&mut body, r)
        }
        let batch_open = op == "open" && r.witnesses.is_some();
        // Batch selection follows the all-or-none grant check and precedes fitting.
        if batch_open {
            body["_selected"] = json!(m.hits.iter().map(|hit| hit.w).collect::<Vec<_>>())
        }
        let limit = if m.atomic {
            m.hits.len().max(1)
        } else if op == "resolve" && r.key.is_empty() {
            r.limit.unwrap_or(4).clamp(1, 32)
        } else if index_fields {
            r.limit.unwrap_or(32)
        } else if paged {
            r.limit.unwrap_or(3)
        } else {
            3
        };
        ensure!(
            (m.atomic
                || (index_fields && (1..=64).contains(&limit))
                || (!index_fields && (1..=32).contains(&limit)))
                && (paged || r.start == 0),
            "page size"
        );
        // Window pages omit layout witnesses. Never conflate a layout-only
        // gap with an erased or filtered turn, even across a page boundary.
        let mut layout = BTreeMap::new();
        if op == "open" && paged {
            let mut ids = m.hits.iter().map(|h| h.w).collect::<Vec<_>>();
            ids.sort_unstable();
            for pair in ids.windows(2) {
                let (a, b) = (pair[0], pair[1]);
                if b-a > 1 && self.db.query_row(
                    "SELECT count(*) = ?2 - ?1 - 1 FROM doc WHERE w>?1 AND w<?2 AND kind=3 AND r=(SELECT r FROM doc WHERE w=?1)",
                    params![a,b], |r| r.get::<_,bool>(0))? {
                    layout.insert(b,a);
                }
            }
        }
        let total = m.hits.len();
        let duplicate_slots = m
            .hits
            .iter()
            .enumerate()
            .filter_map(|(i, h)| lookup.get(&h.w)?.duplicate.then_some(i))
            .collect::<BTreeSet<_>>();
        if paged {
            m.hits.drain(..r.start.min(total));
            body["next_start"] = Value::Null;
        }
        if paged && m.hits.is_empty() && m.reason.is_none() {
            body["reason"] = json!(NO);
        }
        if m.hits.len() > limit && !dedup_locate && !batch_open {
            body["reason"] = json!(SHORT);
            m.hits.truncate(if m.atomic { 0 } else { limit });
        }
        let available = m.hits.len();
        let has_more = |consumed: usize| {
            (r.start + consumed..total).any(|slot| !duplicate_slots.contains(&slot))
        };
        let inspect_count = if batch_open {
            available
        } else {
            limit
                .saturating_mul(if dedup_locate { 2 } else { 1 })
                .min(available)
        };
        let inspect_ids: Vec<_> = m.hits.iter().take(inspect_count).map(|hit| hit.w).collect();
        let mut metadata = lexical::metadata_batch(&self.db, &inspect_ids, !index_fields)?;

        let mut heads = BTreeMap::new();
        let mut consumed = 0;
        for hit in &m.hits {
            if lookup.get(&hit.w).is_some_and(|l| l.duplicate) {
                consumed += 1;
                continue;
            }
            let mut meta = metadata
                .remove(&hit.w)
                .or_else(|| lexical::metadata(&self.db, hit.w).ok());
            if p.known_at < stamp.input_seq
                && let Some(ref mut info) = meta
            {
                let key = (info.ns.clone(), info.source);
                let (latest, live) = match heads.entry(key) {
                    std::collections::btree_map::Entry::Occupied(e) => *e.get(),
                    std::collections::btree_map::Entry::Vacant(e) => *e.insert(
                        s.revision_at(&info.ns, &info.source, p.known_at)?
                            .context("missing head")?,
                    ),
                };
                info.is_latest = info.r == latest && live;
                info.head_erased = !live;
            }
            if let Some(info) = &mut meta {
                info.check_member(s, hit.w, p.known_at)?;
            }
            let mut pending = Vec::new();
            let add_links = |item: &mut Value, deps: &mut Vec<Id>| {
                if let Some(&(matched, head)) = m.revisions.get(&hit.w) {
                    item["head_matched"] = json!(false);
                    item["matched_w"] = json!(matched);
                    item["head_w"] = json!(head);
                    deps.push(if hit.w == matched { head } else { matched });
                } else if r.collapse.as_deref() == Some("matched_with_head") {
                    let latest = item["is_latest"] != false;
                    item["head_matched"] = json!(latest);
                    if latest {
                        item["head_w"] = json!(hit.w);
                    }
                }
                if let Some(links) = lookup.get(&hit.w) {
                    if !links.duplicates.is_empty() {
                        item["also_in"] = json!(links.duplicates);
                        deps.extend(&links.duplicates);
                    }
                    if !links.neighbors.is_empty() {
                        item["context_ws"] = json!(links.neighbors);
                        deps.extend(&links.neighbors);
                    }
                }
            };
            if index_fields {
                let meta = meta.context("missing indexed witness")?;
                ensure!(allowed(p, &meta.ns, &meta.label) && meta.seq <= p.known_at);
                if dedup_locate && !s.body_visible(hit.w)? {
                    body["unknown_after_erasure"] = json!(true);
                    consumed += 1;
                    continue;
                }
                let mut item = meta.index_row(hit.w);
                meta.link(&mut item, &mut pending, r);
                if meta.head_erased {
                    body["unknown_after_erasure"] = json!(true);
                    item["head_erased"] = json!(true);
                }
                add_links(&mut item, &mut pending);
                if deps.len() + pending.len() + 1 + hit.deps.len() > 64 && dedup_locate {
                    body["reason"] = json!(SHORT);
                    break;
                }
                delivery::stage(&mut body, &item);
                body["evidence"].as_array_mut().unwrap().push(item);
                if host.frame(&body)?.len() + 28 > max {
                    body["evidence"].as_array_mut().unwrap().pop();
                    body["reason"] = json!(SHORT);
                    break;
                }
                deps.extend(pending);
                deps.push(hit.w);
                if dedup_locate {
                    consumed += 1;
                }
                if body["evidence"].as_array().unwrap().len() == limit {
                    if has_more(consumed) {
                        body["reason"] = json!(SHORT);
                    }
                    break;
                }
                continue;
            }
            let canonical_info = if batch_open {
                None
            } else {
                Some(s.info(hit.w)?.context("revoked")?)
            };
            let info = batch_infos
                .get(&hit.w)
                .or(canonical_info.as_ref())
                .context("revoked")?;
            ensure!(allowed(p, &info.ns, &info.access) && info.seq <= p.known_at);
            if meta.as_ref().is_some_and(|m| m.head_erased) {
                body["unknown_after_erasure"] = json!(true);
            }
            let length = r.length.unwrap_or(match op {
                "open" => 1024,
                "locate" => 128,
                _ => 768,
            });
            if length > 6000 {
                body["reason"] = json!(SHORT);
                break;
            }
            let focus = ranked
                && (!r.query.is_empty() || r.constrained() || r.should_terms.is_some())
                && length > 0;
            let (mut offset, mut part, route) = if op == "open" {
                s.open_evidence(hit.w, r.offset, length)?
            } else {
                let probe = if focus { length.max(4096) } else { length };
                let (part, route) = s.disclosure_part(hit.w, 0, probe)?;
                (0, part, route)
            };
            let refused = Store::refused(&route);
            if refused {
                ensure!(part.bytes.is_empty());
                body["unknown_after_erasure"] = json!(true);
            }
            if focus && !refused {
                if let Ok(prefix) = text::utf8_prefix(&part.bytes) {
                    part.bytes.truncate(prefix.len());
                }
                let masked = meta
                    .as_ref()
                    .filter(|m| !m.spans.is_empty())
                    .map(|m| envelope::masked(&part.bytes, &m.spans));
                let terms = r
                    .must_terms
                    .iter()
                    .chain(&r.must_phrases)
                    .chain(&r.should_terms)
                    .flatten()
                    .map(String::as_str)
                    .chain([r.query.as_str()])
                    .collect::<Vec<_>>()
                    .join(" ");
                let range =
                    lexical::excerpt(masked.as_deref().unwrap_or(&part.bytes), &terms, length);
                let range = if masked.is_some() {
                    let raw = std::str::from_utf8(&part.bytes)?;
                    raw.floor_char_boundary(range.start)..raw.ceil_char_boundary(range.end)
                } else {
                    range
                };
                offset = range.start;
                part.bytes = part.bytes[range].to_vec();
            }
            account_part(&mut body, &part);
            ensure!(meta.is_some() || info.kind == 3, "missing metadata");
            let derived = !matches!(info.kind, 1 | 3);
            let mut item = json!({"w":hit.w,"revision":info.r,"namespace":info.ns,"source":hex::encode(info.source),"kind":info.kind,"action":hit.action,"authority":hit.authority,"challenged":hit.challenged,"derived":derived,"instruction_authority":if derived||hit.action.is_none(){"none"}else{"explicit"},"offset":offset,"length":part.bytes.len(),"total_bytes":info.len,"quote_sha256":hex::encode(part.quote),"range_sha256":"0".repeat(64),"observed_us":info.observed_us,"time_basis":time_basis(info.observed_us,info.occurred_from)});
            if let Some(m) = &meta {
                family(&mut item, &m.family_kind, m.is_latest, op == "open");
                m.describe(&mut item);
                m.link(&mut item, &mut pending, r);
            }
            if let Some(occurred_from) = info.occurred_from {
                item["occurred_from"] = json!(occurred_from);
            }
            if op == "open" {
                progress(&mut item, offset + part.bytes.len());
            }
            for (key, value) in route {
                if value.is_boolean()
                    || matches!(key, "parent_wid" | "parent_source" | "forward_origin")
                    || (op == "open"
                        && meta.as_ref().is_some_and(|m| {
                            key == "capture" || (info.kind == 1 && m.is_latest && !m.head_erased)
                        }))
                {
                    item[key] = value;
                }
            }
            if let Some(prev) = layout.get(&hit.w) {
                item["layout_after"] = json!(prev);
            }
            // Layout anchors have no chain metadata, but may still overlap an envelope.
            let layout_spans: Vec<envelope::Injection>;
            let spans = if r.include_injected == Some(true) {
                &[][..]
            } else if let Some(m) = &meta {
                &m.spans[..]
            } else {
                let encoded: String = self
                    .db
                    .prepare_cached("SELECT coalesce(spans,'[]') FROM doc WHERE w=? AND kind=3")?
                    .query_row([hit.w], |row| row.get(0))?;
                layout_spans = serde_json::from_str(&encoded)?;
                &layout_spans
            };
            match std::str::from_utf8(&part.bytes) {
                Ok(t) => item["text"] = json!(envelope::display(t, offset, spans)),
                Err(_) if !spans.is_empty() => bail!("invalid envelope text"),
                Err(_) => item["bytes_hex"] = json!(hex::encode(&part.bytes)),
            }
            add_links(&mut item, &mut pending);
            if deps.len() + pending.len() + 1 + hit.deps.len() > 64 && dedup_locate {
                body["reason"] = json!(SHORT);
                break;
            }
            delivery::stage(&mut body, &item);
            body["evidence"].as_array_mut().unwrap().push(item);
            // Atomic conflicts have no continuation. Use the actual envelope
            // so a shorter RPC id can leave space for the last member.
            let size = if m.conflict {
                host.frame(&body)?.len()
            } else {
                host.planned_size(&body)?
            };
            if size > max {
                let mut fitted = false;
                if op == "open"
                    && let Ok(text) = std::str::from_utf8(&part.bytes)
                {
                    // The failed item has already charged its decrypt counters.
                    // Even an empty item needs its two digests and source (192 bytes).
                    let items = body["evidence"].as_array_mut().unwrap();
                    let item = items.pop().unwrap();
                    let room = host.planned_size(&body)? + 192 <= max;
                    body["evidence"].as_array_mut().unwrap().push(item);
                    fitted = room && fit(&host, &mut body, text, max, spans)?;
                }
                if !fitted {
                    let a = body["evidence"].as_array_mut().unwrap();
                    a.pop();
                    if m.atomic {
                        a.clear();
                        deps.clear();
                    }
                    body["reason"] = json!(SHORT);
                    break;
                }
                body["reason"] = json!(SHORT);
            } else {
                body["evidence"].as_array_mut().unwrap().last_mut().unwrap()["range_sha256"] =
                    json!(hex::encode(hash(&part.bytes)));
            }
            if dedup_locate {
                consumed += 1;
            }
            deps.extend(pending);
            if !refused {
                deps.push(hit.w);
            }
            deps.extend(&hit.deps);
            if dedup_locate
                && body["evidence"].as_array().unwrap().len() == limit
                && has_more(consumed)
            {
                body["reason"] = json!(SHORT);
                break;
            }
        }
        // Keyed state is indivisible. resolve() checked every policy, basis
        // and value before any coordinate was materialized.
        if m.conflict
            && body["unknown_after_erasure"] == false
            && body["evidence"].as_array().unwrap().len() != total
        {
            deps.clear();
            body["evidence"] = json!([]);
            body["_opened"] = json!([]);
            body["reason"] = json!(m.reason);
            for hit in &m.hits {
                let meta = lexical::metadata(&self.db, hit.w)?;
                let mut compact = json!({
                    "action":hit.action,"w":hit.w,"quote_sha256":hex::encode(meta.quote),
                    "authority":hit.authority,"challenged":hit.challenged,"text":""
                });
                meta.describe_origin(&mut compact);
                compact["observed_us"] = json!(meta.observed_us);
                if let Some(t) = meta.occurred_from {
                    compact["occurred_from"] = json!(t);
                }
                delivery::stage(&mut body, &compact);
                body["evidence"].as_array_mut().unwrap().push(compact);
                deps.push(hit.w);
                deps.extend(&hit.deps);
            }
            // Retain every conflict member in small legacy frames. Full clocks
            // and provenance remain available by reopening the pinned witness.
            if host.frame(&body)?.len() > max {
                for row in body["evidence"].as_array_mut().unwrap() {
                    row.as_object_mut().unwrap().retain(|k, _| {
                        matches!(
                            k.as_str(),
                            "w" | "action" | "quote_sha256" | "authority" | "challenged" | "text"
                        )
                    });
                }
            }
            deps.sort_unstable();
            deps.dedup();
        }
        let mut next = r.start
            + if dedup_locate {
                consumed
            } else {
                body["evidence"].as_array().unwrap().len()
            };
        while dedup_locate && next < total && duplicate_slots.contains(&next) {
            next += 1;
        }
        if paged && next > r.start && next < total {
            body["next_start"] = json!(next);
        }
        if ranked {
            body["next_page_token"] = if body["next_start"].is_number() {
                json!(token(next)?)
            } else {
                Value::Null
            };
        }
        let mut frame = host.frame(&body)?;
        if frame.len() > max {
            body["evidence"] = json!([]);
            if ranked {
                body["next_page_token"] = Value::Null;
            }
            if paged {
                body["next_start"] = Value::Null;
            }
            body["reason"] = json!(SHORT);
            frame = host.frame(&body)?;
        }
        ensure!(frame.len() <= max, "budget cannot carry required waterline");
        Ok(Pending { stamp, deps, frame })
    }
}

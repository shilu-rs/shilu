use super::*;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Changes {
    pub after_seq: Option<Id>,
    pub after_ts: Option<Id>,
    pub revocation_epoch: Id,
}
impl Request {
    pub fn hot(&self, s: &Store, p: &ReadPlan, op: &str, host: Host) -> Result<Pending> {
        let q = self.changes_since.as_ref().context("changes_since")?;
        let stamp = s.manifest(0)?;
        let root = hex::encode(stamp.input_root);
        let open = op == "open";
        let after = q.after_seq.unwrap_or(0);
        ensure!(
            q.revocation_epoch == stamp.revocation_epoch
                && (0..=stamp.input_seq).contains(&after)
                && self.cursor.as_ref().is_none_or(|v| *v == root)
                && (self.start == 0 || self.cursor.is_some()),
            "stale changes cursor"
        );
        // Refuse any non-default filter that this path cannot enforce.
        let defaults = json!(Request::default());
        let args = json!(self);
        let common = "changes_since namespaces scope cursor known_at budget external_coverage";
        let mode = if open {
            "witness offset length"
        } else {
            "limit start"
        };
        let keys = common.split_whitespace().chain(mode.split_whitespace());
        let supported = args
            .as_object()
            .unwrap()
            .iter()
            .all(|(k, v)| v == &defaults[k] || keys.clone().any(|name| name == k));
        ensure!(
            matches!(op, "locate" | "open") && open == (self.witness > 0) && supported,
            "unsupported changes filter"
        );
        let mut narrowed = p.clone();
        if !self.scope.is_empty() {
            narrowed.namespaces.retain(|n| n == &self.scope)
        }
        let p = &narrowed;
        let mut body = json!({"cursor":root,"committed_s":stamp.input_seq,"revocation_epoch":stamp.revocation_epoch,"evidence":[],"next_start":null,"reason":SHORT,"derived_bytes_to_reader":0});
        if open {
            delivery::intent(&mut body, self)
        }
        let mut deps = vec![];
        let mut pos = 0usize;
        let mut more = false;
        let limit = self.limit.unwrap_or(16).clamp(1, 32);
        let visit = |seq: Id,
                     w: Id,
                     revoked: bool,
                     document: &mut shilu_store::DocumentReader<'_>|
         -> Result<bool> {
            if pos < self.start {
                pos += 1;
                return Ok(true);
            }
            if pos - self.start == limit {
                more = true;
                return Ok(false);
            }
            let mut item = json!({"seq":seq,"w":w,"event":"revoked"});
            if !revoked {
                document(w, &mut |d| {
                    let anchors = lexical::links(&d, &lexical::searchable(&d));
                    let total = anchors.len();
                    let links = anchors
                        .into_iter()
                        .take(16)
                        .map(|(k, h)| (k, hex::encode(h)))
                        .collect::<Vec<_>>();
                    item = json!({"seq":seq,"w":w,"event":if seq!=d.seq{"authority"}else if d.parent_r.is_some(){"revised"}else{"added"},
                        "namespace":d.ns,"source":hex::encode(d.source),"revision":d.r,"kind":d.kind,"actor":d.actor,
                        "occurred_from":d.occurred_from,"observed_us":d.observed_us,"byte_len":d.bytes.len(),"anchor_links":links,
                        "origin_channel":d.origin_channel,"authority_tier":d.authority_tier,"instruction_authority":"none"});
                    if total > links.len() {
                        item["anchor_links_truncated"] = json!(true);
                        item["anchor_links_total"] = json!(total);
                    }
                    if open {
                        ensure!(
                            d.kind == 1 && d.origin_channel != "external_memory",
                            "original unavailable"
                        );
                        let (offset, part, route) =
                            s.open_evidence(w, self.offset, self.length.unwrap_or(1024))?;
                        ensure!(!Store::refused(&route));
                        let text = std::str::from_utf8(&part.bytes)?;
                        item["text"] = json!(envelope::display(text, offset, &d.spans));
                        item["derived"] = json!(false);
                        item["offset"] = json!(offset);
                        item["length"] = json!(text.len());
                        item["total_bytes"] = json!(d.bytes.len());
                        item["quote_sha256"] = json!(hex::encode(part.quote));
                        item["range_sha256"] = json!(hex::encode(hash(text)));
                        progress(&mut item, offset + text.len());
                    }
                    Ok(())
                })?;
                ensure!(item["event"] != "revoked");
            }
            delivery::stage(&mut body, &item);
            body["evidence"].as_array_mut().unwrap().push(item);
            body["next_start"] = json!(pos + 1);
            // Keep attempted opens in the receipt even when their rows move to the next page.
            while host.frame(&body)?.len() > p.byte_budget {
                let rows = body["evidence"].as_array_mut().unwrap();
                if rows.len() == 1 {
                    let row = &mut rows[0];
                    let n = row["anchor_links"].as_array().map_or(0, Vec::len);
                    ensure!(n > 0, "change exceeds frame budget");
                    if row["anchor_links_total"].is_null() {
                        row["anchor_links_total"] = json!(n);
                    }
                    row["anchor_links_truncated"] = json!(true);
                    row["anchor_links"].as_array_mut().unwrap().truncate(n / 2);
                } else {
                    rows.pop();
                    body["next_start"] = json!(self.start + rows.len());
                    more = true;
                }
            }
            if more {
                return Ok(false);
            }
            if !revoked {
                deps.push(w)
            }
            pos += 1;
            Ok(!open)
        };
        // Bind open to the event clock, including a later action on an older basis.
        let scan = timing::span("scan_ms");
        s.change_page(p, after, q.after_ts, open.then_some(self.witness), visit)?;
        drop(scan);
        timing::count("emitted", body["evidence"].as_array().unwrap().len());
        ensure!(!open || !deps.is_empty(), "unavailable");
        if !more {
            body["next_start"] = Value::Null;
            body["reason"] = Value::Null;
        }
        let frame = host.frame(&body)?;
        ensure!(frame.len() <= p.byte_budget);
        Ok(pending(stamp, deps, frame))
    }
}

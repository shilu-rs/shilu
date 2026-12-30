//! Snapshot-bound, unranked reads. No candidate pool or relevance pagination.
use super::*;
use shilu_store::Info;

pub(super) struct Anchor {
    pub w: Id,
    pub info: Info,
    pub meta: lexical::DocMeta,
    origin: usize,
    include_injected: bool,
}

impl Anchor {
    pub fn unit_start(&self) -> usize {
        self.info.start - self.origin
    }

    pub fn row(&self) -> Value {
        let i = &self.info;
        let m = &self.meta;
        let derived = !matches!(i.kind, 1 | 3);
        let mut item = json!({
            "w":self.w,"u":i.u,"revision":i.r,"namespace":i.ns,"source":hex::encode(i.source),
            "kind":i.kind,"speaker":m.speaker,"family_kind":m.family_kind,"is_latest":m.is_latest,
            "derived":derived,"instruction_authority":"none",
            "total_bytes":i.len,"quote_sha256":hex::encode(m.quote),
            "unit_offset":self.unit_start(),"observed_us":i.observed_us,
            "time_basis":time_basis(i.observed_us,i.occurred_from)
        });
        if let Some(t) = i.occurred_from {
            item["occurred_from"] = json!(t);
        }
        if let Some(t) = i.occurred_to {
            item["occurred_to"] = json!(t);
        }
        m.describe(&mut item);
        if let Some(w) = m.prev {
            item["prev_user_w"] = json!(w);
        }
        item
    }

    pub fn slice(&self, offset: usize, bytes: &[u8]) -> Result<Value> {
        let mut item = self.row();
        item["offset"] = json!(offset);
        item["unit_offset"] = json!(self.unit_start() + offset);
        item["length"] = json!(bytes.len());
        progress(&mut item, offset + bytes.len());
        let raw = std::str::from_utf8(bytes)?;
        item["text"] = if self.include_injected {
            json!(raw)
        } else {
            json!(envelope::display(raw, offset, &self.meta.spans))
        };
        item["range_sha256"] = json!(hex::encode(hash(bytes)));
        Ok(item)
    }
}

pub(super) struct Page<'a> {
    pub index: &'a Index,
    pub store: &'a Store,
    pub request: &'a Request,
    pub plan: &'a ReadPlan,
    host: Host,
    stamp: ProjectionManifest,
    binding: Hash,
    pub body: Value,
    deps: Vec<Id>,
    limit: usize,
    max: usize,
    more: bool,
}

impl Index {
    pub(super) fn prepare_spans(
        &self,
        s: &Store,
        r: &Request,
        p: &ReadPlan,
        host: Host,
        stamp: ProjectionManifest,
    ) -> Result<Pending> {
        let limit = r.limit.unwrap_or(32);
        ensure!(
            (1..=64).contains(&limit)
                && r.query.len() <= 4096
                && r.length.is_none_or(|len| (1..=6000).contains(&len))
                && r.start < i64::MAX as usize
                && r.before == 0
                && r.after == 0
                && r.candidate_pool.is_none()
                && r.max_per_family.is_none()
                && r.kind != Some(3)
                && r.collapse.as_deref() != Some("source"),
            "span bounds"
        );
        ensure!(
            r.fields.as_deref() != Some("index") && r.order.is_none(),
            "invalid span options"
        );
        let cursor = hex::encode(stamp.input_root);
        // Keep cursor compatible with open/locate. The continuation token
        // detects drift across operations, filters, grants and resume position.
        let mut spec = r.clone();
        spec.cursor = None;
        spec.page_token = None;
        spec.start = 0;
        spec.limit = None;
        spec.budget = None;
        let binding = hash(serde_json::to_vec(&(
            "open",
            spec,
            &cursor,
            stamp.store_id,
            stamp.revocation_epoch,
            &p.namespaces,
            &p.allowed_ownership_set,
            p.known_at,
        ))?);
        let mut page = Page {
            index: self,
            store: s,
            request: r,
            plan: p,
            host,
            stamp,
            binding,
            body: json!({"has_visible_authority":s.has_visible_authority(p)?,"cursor":cursor,"searchable_s":stamp.input_seq,
                "revocation_epoch":stamp.revocation_epoch,"external_coverage":p.external_coverage,
                "unknown_after_erasure":false,"conflict":false,"evidence":[],"reason":null,
                "next_start":null,"next_page_token":null,"exhausted":false,"budget_exhausted":false,
                "body_bytes_decrypted":0,"metadata_bytes_decrypted":0,"pieces":0}),
            deps: vec![],
            limit,
            max: p.byte_budget.min(6000),
            more: false,
        };
        if r.ranges.is_some() {
            delivery::intent(&mut page.body, r)
        }
        if p.physical_domain != s.domain()?
            || scopes(p)? == ","
            || p.capability != "local"
            || r.cursor.as_ref().is_some_and(|c| c != &cursor)
            || (r.start != 0 && r.page_token.is_none())
            || r.page_token
                .as_ref()
                .is_some_and(|t| r.start == 0 || *t != page.token(r.start))
        {
            if r.cursor.as_ref().is_some_and(|c| c != &cursor) {
                page.body["error_code"] = json!("stale_cursor");
            }
            page.block();
        } else {
            page.spans()?;
        }
        page.finish()
    }
}

impl Page<'_> {
    fn token(&self, start: usize) -> String {
        hex::encode(Wire::default().bytes(&self.binding).i(start as Id).digest())
    }

    pub fn block(&mut self) {
        self.body["reason"] = json!(BLOCKED);
        self.body["evidence"] = json!([]);
        self.deps.clear();
    }

    fn finish(mut self) -> Result<Pending> {
        if !self.more && self.body["reason"] != BLOCKED {
            self.body["exhausted"] = json!(true);
            self.body["next_start"] = Value::Null;
            self.body["next_page_token"] = Value::Null;
            self.body["reason"] = if self.deps.is_empty() {
                json!(NO)
            } else {
                Value::Null
            };
        }
        let frame = self.host.frame(&self.body)?;
        ensure!(
            frame.len() <= self.max,
            "budget cannot carry required waterline"
        );
        Ok(Pending {
            stamp: self.stamp,
            deps: self.deps,
            frame,
        })
    }

    // Commit a whole span or none of it. Limit counts logical spans,
    // while the final disclosure gate counts every parent witness.
    pub fn push(&mut self, group: Vec<Value>, pos: usize) -> Result<bool> {
        ensure!(!group.is_empty());
        if pos - self.request.start == self.limit {
            self.more = true;
            return Ok(false);
        }
        let old = self.deps.len();
        let count = self.body["evidence"].as_array().unwrap().len();
        for item in group {
            self.deps.extend(item["prev_user_w"].as_i64());
            self.deps.push(item["w"].as_i64().context("witness")?);
            delivery::stage(&mut self.body, &item);
            self.body["evidence"].as_array_mut().unwrap().push(item);
        }
        self.body["next_start"] = json!(pos + 1);
        self.body["next_page_token"] = json!(self.token(pos + 1));
        self.body["reason"] = json!(SHORT);
        // Work counters can grow while probing the next group. Reserve
        // their upper bound before accepting this group.
        let mut planned = self.body.clone();
        for k in ["body_bytes_decrypted", "metadata_bytes_decrypted", "pieces"] {
            planned[k] = json!(u64::MAX);
        }
        // Continuation offsets must not depend on the client projection:
        // a bounded number of pages must expose the same parents to each host.
        let structured = Host::Raw.planned_size(&planned)?;
        let textual = Host::McpTextOnly(Value::Null).planned_size(&planned)?;
        if self.deps.len() > 64 || structured.max(textual) > self.max {
            self.deps.truncate(old);
            self.body["evidence"]
                .as_array_mut()
                .unwrap()
                .truncate(count);
            self.body["budget_exhausted"] = json!(true);
            self.more = true;
            if old == 0 {
                self.body["next_start"] = Value::Null;
                self.body["next_page_token"] = Value::Null;
            } else {
                self.body["next_start"] = json!(pos);
                self.body["next_page_token"] = json!(self.token(pos));
            }
            return Ok(false);
        }
        Ok(true)
    }

    pub fn read(&mut self, a: &Anchor, offset: usize, len: usize) -> Result<Vec<u8>> {
        let (part, _) = self.store.disclosure_part(a.w, offset, len)?;
        ensure!(!part.bytes.is_empty(), "quarantined span");
        ensure!(part.quote == a.meta.quote, "quote mismatch");
        account_part(&mut self.body, &part);
        Ok(part.bytes)
    }

    pub fn anchor(&mut self, w: Id) -> Result<Option<Anchor>> {
        let Some(i) = self.store.info(w)? else {
            return Ok(None);
        };
        let p = self.plan;
        let r = self.request;
        if !allowed(p, &i.ns, &i.access)
            || i.seq > p.known_at
            || i.kind == 3
            || r.kind.is_some_and(|k| k != i.kind)
        {
            return Ok(None);
        }
        let db = &self.index.db;
        if r.exact() && !lexical::Filters::new(r, self.store, p)?.accepts(db, w)? {
            return Ok(None);
        }
        let mut m = lexical::metadata(db, w)?;
        if r.exact() {
            m.prev = None;
        }
        ensure!(
            m.ns == i.ns
                && m.source == i.source
                && m.r == i.r
                && m.seq == i.seq
                && m.label == i.access
                && m.kind == i.kind
                && m.len == i.len as Id,
            "stale metadata"
        );
        if r.perspective_in.as_ref().is_some_and(|wanted| {
            !wanted
                .iter()
                .any(|v| m.audience.iter().any(|a| a == v.trim()))
        }) || (r.time_from.is_some() || r.time_to.is_some()) && !r.in_time(&m)
        {
            return Ok(None);
        }
        if p.known_at < self.stamp.input_seq || self.stamp.revocation_epoch > 0 {
            let (latest, live) = self
                .store
                .revision_at(&i.ns, &i.source, p.known_at)?
                .context("missing head")?;
            m.head_erased = !live;
            m.is_latest = live && i.r == latest;
        }
        m.check_member(self.store, w, p.known_at)?;
        if m.head_erased {
            self.body["unknown_after_erasure"] = json!(true);
            return Ok(None);
        }
        if r.collapse.as_deref() == Some("revision_chain")
            && m.family_kind == "revision_chain"
            && !m.is_latest
        {
            return Ok(None);
        }
        // Unit::text emits witnesses in byte order. A packed revision can
        // contain many units with different nonzero revision offsets.
        let first: Id = db
            .prepare_cached("SELECT min(w) FROM doc WHERE u=? AND kind=?")?
            .query_row(params![i.u, i.kind], |row| row.get(0))?;
        let origin = if first == w {
            i.start
        } else {
            let start = self.store.info(first)?.context("missing origin")?;
            ensure!(
                start.u == i.u
                    && start.r == i.r
                    && start.seq <= p.known_at
                    && allowed(p, &start.ns, &start.access)
            );
            start.start.min(i.start)
        };
        if r.perspective_in.is_some() || r.time_from.is_some() || r.time_to.is_some() {
            m.prev = None;
        }
        Ok(Some(Anchor {
            w,
            info: i,
            meta: m,
            origin,
            include_injected: r.include_injected == Some(true),
        }))
    }
}

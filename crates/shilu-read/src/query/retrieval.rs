use super::*;
impl Index {
    /// Link coordinates only. Never copy a neighbor body into a posting or a quote.
    pub(super) fn related(
        &self,
        hits: &[Candidate],
        request: &Request,
        plan: &ReadPlan,
    ) -> Result<BTreeMap<Id, Related>> {
        let mut out = BTreeMap::<Id, Related>::new();
        let ids = hits.iter().map(|h| h.w).collect::<Vec<_>>();
        if ids.is_empty() {
            return Ok(out);
        }
        let encoded = serde_json::to_string(&ids)?;
        // The full reader needs each coordinate, including repeated utterances.
        let preserve = request.anchor_kind.is_some()
            || matches!(
                request.collapse.as_deref(),
                Some("all_revisions" | "latest_matching" | "matched_with_head")
            )
            || request.fields.as_deref() == Some("index")
                && request.collapse.as_deref() == Some("revision_chain");
        let mut by_quote = BTreeMap::<(Hash, String, Id), Vec<Id>>::new();
        let mut q = self.db.prepare_cached(
            "SELECT d.w,d.quote,d.speaker FROM json_each(?) j JOIN doc d ON d.w=j.value ORDER BY j.key",
        )?;
        let mut rows = q.query([&encoded])?;
        while let Some(row) = rows.next()? {
            let w = row.get(0)?;
            let group = by_quote
                .entry((row.get(1)?, row.get(2)?, if preserve { w } else { 0 }))
                .or_default();
            if !group.is_empty() {
                out.entry(w).or_default().duplicate = true;
            }
            if group.len() < 4 {
                group.push(w);
            }
        }
        for same in by_quote.values().filter(|g| g.len() > 1) {
            out.entry(same[0])
                .or_default()
                .duplicates
                .extend_from_slice(&same[1..]);
        }
        if request.exact() || request.constrained() || request.time_basis.is_some() {
            return Ok(out);
        }
        // Only a native, visible, adjacent turn in the same revision can be
        // context. Gaps left by erasure are never bridged.
        let mut q = self.db.prepare_cached(
            "SELECT a.w,b.w FROM json_each(?1) j JOIN doc a ON a.w=j.value
             JOIN doc b ON b.r=a.r AND b.u<>a.u AND b.w IN (
               (SELECT max(w) FROM doc INDEXED BY doc_turn WHERE r=a.r AND w<a.w AND kind=1 AND (family_kind=2 OR actor IS NOT NULL)),
               (SELECT min(w) FROM doc INDEXED BY doc_turn WHERE r=a.r AND w>a.w AND kind=1 AND (family_kind=2 OR actor IS NOT NULL)))
             WHERE a.kind=1 AND (a.family_kind=2 OR a.actor IS NOT NULL)
             AND b.kind=1 AND (b.family_kind=2 OR b.actor IS NOT NULL)
             AND (abs(a.w-b.w)=1 OR
                 (SELECT count(*) FROM doc n WHERE n.w>min(a.w,b.w) AND n.w<max(a.w,b.w)
                  AND n.r=a.r AND n.kind=3)=abs(a.w-b.w)-1)
             AND b.origin_channel<>'external_memory' AND b.injected_only=0 AND b.ns=a.ns AND b.source=a.source AND b.label=?2 AND b.s<=?3
             AND (?4 IS NULL OR coalesce(b.occurred_from,nullif(b.observed_us,0))>=?4)
             AND (?5 IS NULL OR coalesce(b.occurred_from,nullif(b.observed_us,0))<?5)
             AND (?6 IS NULL OR EXISTS(SELECT 1 FROM doc_audience u WHERE u.w=b.w
                  AND u.audience IN (SELECT value FROM json_each(?6)))) ORDER BY a.w,b.w",
        )?;
        let strict = request.strict();
        let audience = audience_set(request.perspective_in.as_deref())
            .map(|v| serde_json::to_string(&v))
            .transpose()?;
        let mut rows = q.query(params![
            encoded,
            plan.capability,
            plan.known_at,
            request.time_from.filter(|_| strict),
            request.time_to.filter(|_| strict),
            audience
        ])?;
        while let Some(row) = rows.next()? {
            out.entry(row.get(0)?)
                .or_default()
                .neighbors
                .push(row.get(1)?);
        }
        Ok(out)
    }

    pub(super) fn search(&self, s: &Store, r: &Request, p: &ReadPlan) -> Result<Matches> {
        let collapse = match r.collapse.as_deref() {
            None | Some("all_revisions") => "none",
            Some(c) => c,
        };
        let filters = lexical::Filters::new(r, s, p)?;
        let requested_pool = r
            .candidate_pool
            .unwrap_or(96.max(r.ranking_window.unwrap_or_default()));
        let pool = if collapse != "none" && r.candidate_pool.is_none() {
            requested_pool.clamp(256, 512)
        } else {
            requested_pool
        };
        ensure!(
            (1..=512).contains(&pool) && r.query.len() <= 4096,
            "candidate/query bounds"
        );
        let time =
            (r.time_from.is_some() || r.time_to.is_some()).then_some((r.time_from, r.time_to));
        if r.time_from.is_some()
            && r.time_from == r.time_to
            && r.time_mode.as_deref() != Some("boost")
        {
            return Ok(Matches::miss(NO));
        }
        let strict = r.strict() && time.is_some();
        let perspective = audience_set(r.perspective_in.as_deref());
        let rank_time = strict.then_some(time).flatten();
        let scopes = scopes(p)?;
        let mut global = lexical::rank(
            &self.db,
            &r.query,
            p,
            &lexical::RankOptions {
                filters: &filters,
                scopes: &scopes,
                pool,
                kind: r.kind,
                time: rank_time,
                codes: r.order.as_deref() != Some("recent"),
                recency: strict || (time.is_none() && lexical::wants_tail(&r.query)),
                perspective: r.perspective_in.as_deref(),
            },
        )?;
        let empty = global.is_none();
        let unknown_count = global.as_ref().map_or(0, |ranked| ranked.unknown_count);
        let lexical_total = global.as_ref().map_or(0, |r| r.total);
        let mut channels = vec![
            global
                .as_ref()
                .map_or_else(Vec::new, |ranked| ranked.ids.clone()),
        ];
        let scores = global
            .as_mut()
            .map(|r| std::mem::take(&mut r.scores))
            .unwrap_or_default();
        let mut tail = global.map(|ranked| ranked.tail).unwrap_or_default();
        if time.is_some()
            && !strict
            && let Some(ranked) = lexical::rank(
                &self.db,
                &r.query,
                p,
                &lexical::RankOptions {
                    filters: &filters,
                    scopes: &scopes,
                    pool,
                    kind: r.kind,
                    time,
                    codes: false,
                    recency: true,
                    perspective: r.perspective_in.as_deref(),
                },
            )?
        {
            channels.push(ranked.ids);
            tail = ranked.tail;
        }
        let mut ids = lexical::fuse_channels(&channels);
        // Fuse the global and occurrence-window ranks once. Reserve at most
        // one in three later positions for recent evidence; a weak recent
        // match cannot outvote the lexical head or bypass recent-order limits.
        if r.order.as_deref() != Some("recent") {
            for (i, w) in tail.into_iter().enumerate() {
                let slot = 2 + 3 * i;
                if let Some(pos) = ids.iter().position(|id| *id == w) {
                    if pos <= slot {
                        continue;
                    }
                    ids.remove(pos);
                }
                ids.insert(slot.min(ids.len()), w);
            }
        }
        let include_audience = perspective.is_some();
        let mut metadata = lexical::metadata_batch(&self.db, &ids, include_audience)?;
        let mut chain_erased = false;
        let mut revisions = BTreeMap::new();
        if collapse != "none" {
            let chains = lexical::chain_heads_batch(&self.db, s, &ids, p.known_at)?;
            let key = |m: &lexical::DocMeta| (m.ns.clone(), m.source);
            // Keep each match at its own rank. A weaker new revision cannot
            // inherit the position of a stronger old one.
            let mut newest = BTreeMap::new();
            for m in ids.iter().filter_map(|w| metadata.get(w)) {
                let rev = newest.entry(key(m)).or_insert(m.r);
                *rev = (*rev).max(m.r);
            }
            let mut seen = BTreeSet::new();
            let heads = chains
                .values()
                .filter_map(|c| c.latest_primary_w)
                .filter(|w| !metadata.contains_key(w))
                .collect::<Vec<_>>();
            if collapse != "latest_matching" {
                metadata.extend(lexical::metadata_batch(&self.db, &heads, include_audience)?);
            }
            let mut kept = Vec::new();
            for w in ids {
                let Some(m) = metadata.get(&w) else { continue };
                let k = key(m);
                if m.family_kind == "append_container" {
                    if collapse != "source" || seen.insert(k) {
                        kept.push(w);
                    }
                    continue;
                }
                if m.r != newest[&k] {
                    continue;
                }
                let legacy = matches!(collapse, "revision_chain" | "source");
                if legacy && !seen.insert(k.clone()) {
                    continue;
                }
                let mut chosen = w;
                if let Some(chain) = chains.get(&k) {
                    if chain.head_erased {
                        chain_erased = true;
                        continue;
                    }
                    if chain.latest_r != m.r && (legacy || collapse == "matched_with_head") {
                        if let Some(head) = chain.latest_primary_w
                            && let Some(h) = metadata.get(&head)
                            && !h.excluded
                            && h.seq <= p.known_at
                            && allowed(p, &h.ns, &h.label)
                            && r.kind.is_none_or(|kind| h.kind == kind)
                            && in_perspective(h, perspective.as_ref())
                            && (!strict || r.in_time(h))
                            && r.actor_in
                                .as_ref()
                                .is_none_or(|v| h.actor.as_ref().is_some_and(|a| v.contains(a)))
                            && r.speaker_in.as_ref().is_none_or(|v| v.contains(&h.speaker))
                            && ((!legacy && !r.exact()) || filters.accepts(&self.db, head)?)
                        {
                            if legacy {
                                chosen = head;
                            }
                            revisions.insert(chosen, (w, head));
                        } else if legacy && !r.constrained() && !r.exact() {
                            continue;
                        }
                    }
                }
                kept.push(chosen);
            }
            ids = kept;
        }
        if r.order.as_deref() == Some("recent") {
            // Recent ordering is a presentation of relevant candidates.  It
            // must not sort the entire default BM25 pool and promote rank-96
            // noise over a strong hit.
            ids.truncate(r.window());
            ids.sort_by(|a, b| {
                let ta = metadata.get(a).and_then(|m| r.clock(m));
                let tb = metadata.get(b).and_then(|m| r.clock(m));
                tb.cmp(&ta).then_with(|| b.cmp(a))
            });
        }
        if let Some(cap) = r.max_per_family {
            let mut counts = BTreeMap::<(String, Id), usize>::new();
            ids.retain(|w| {
                let Some(meta) = metadata.get(w) else {
                    return false;
                };
                let key = (
                    meta.ns.clone(),
                    if collapse == "revision_chain" {
                        meta.family
                    } else {
                        lexical::hash_hi(meta.source)
                    },
                );
                let count = counts.entry(key).or_default();
                if *count >= cap {
                    false
                } else {
                    *count += 1;
                    true
                }
            });
        }
        // Keep the best two genuine replies. A tail seat moves only if
        // there is another competitive witness to occupy it.
        ids.retain(|w| metadata.contains_key(w));
        ids.sort_by_key(|w| metadata[w].echo);
        if r.order.as_deref() != Some("recent") {
            let k = r.window();
            let top = ids
                .first()
                .and_then(|w| scores.get(w))
                .copied()
                .unwrap_or(f64::INFINITY);
            let mut left = (k / 3).max(1);
            for i in 2..ids.len().min(k) {
                if metadata[&ids[i]].speaker != "assistant" {
                    continue;
                }
                if left > 0 {
                    left -= 1;
                    continue;
                }
                if let Some(j) = (i + 1..ids.len()).find(|j| {
                    let w = &ids[*j];
                    metadata[w].speaker != "assistant"
                        && scores.get(w).is_some_and(|score| *score >= top * 0.5)
                }) {
                    ids[i..=j].rotate_right(1);
                }
            }
        }
        if ids.is_empty() && empty {
            let mut miss = Matches::miss(WEAK);
            miss.unknown = chain_erased;
            miss.unknown_count = unknown_count;
            miss.lexical_total = lexical_total;
            return Ok(miss);
        }
        let mut result = Matches::plain(ids);
        result.revisions = revisions;
        result.unknown = chain_erased;
        result.unknown_count = unknown_count;
        result.lexical_total = lexical_total;
        Ok(result)
    }
    fn subject(&self, s: &Store, r: &Request, p: &ReadPlan) -> Result<Option<Hash>> {
        if let Some(alias) = &r.alias {
            let mut st=self.db.prepare_cached("SELECT DISTINCT b.subject FROM alias_lookup a JOIN subject_witness b ON a.b=b.b JOIN doc d ON b.w=d.w WHERE a.alias=? AND b.s<=? AND (b.valid_from IS NULL OR b.valid_from<=?) AND (b.valid_to IS NULL OR b.valid_to>?) AND d.label=? AND instr(?,','||hex(d.ns)||',')>0 LIMIT 2")?;
            let ids = st
                .query_map(
                    params![
                        hash(alias),
                        p.known_at,
                        p.valid_at,
                        p.valid_at,
                        p.capability,
                        scopes(p)?
                    ],
                    |r| r.get::<_, Hash>(0),
                )?
                .collect::<rusqlite::Result<Vec<_>>>()?;
            return Ok(if ids.len() == 1 { Some(ids[0]) } else { None });
        }
        if let Some(h) = &r.subject_tag {
            return Ok(Some(
                hex::decode(h)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("subject tag"))?,
            ));
        }
        ensure!(!r.subject.is_empty(), "subject required");
        Ok(Some(s.subject(&r.subject)?))
    }
    // Replay only for an authorized, currently unambiguous assertion. Do not
    // expose a list of intervening writes or any historical witness contents.
    pub(super) fn replay(
        &self,
        s: &Store,
        r: &Request,
        p: &ReadPlan,
        m: &Matches,
        issued: Id,
    ) -> Result<Value> {
        if m.reason.is_some() || m.hits.len() != 1 {
            return Ok(Value::Null);
        }
        let subject = s.subject(&r.subject)?;
        let current = m.hits[0].action.context("missing active assertion")?;
        let head = self.stamp.input_seq;
        let h = s.authority_history(p, (&r.scope, subject, &r.key), issued, head)?;
        if !h
            .actions
            .iter()
            .any(|a| a.id == current && a.known <= issued && a.value == Some(m.hits[0].w))
        {
            return Ok(Value::Null);
        }
        h.replay(current, issued, head, p.valid_at)
    }
    pub(super) fn resolve(&self, s: &Store, r: &Request, p: &ReadPlan) -> Result<Matches> {
        let Some(subject) = self.subject(s, r, p)? else {
            return Ok(Matches::miss(BLOCKED));
        };
        if r.key.is_empty() {
            let filters = lexical::Filters::new(r, s, p)?;
            let sql = SUPPORT.replace(" ORDER BY", &format!("{} ORDER BY", filters.sql));
            let mut st = self.db.prepare_cached(&sql)?;
            let scope = scopes(p)?;
            let limit = r.limit.unwrap_or(4).clamp(1, 32);
            let mut args: Vec<(&str, &dyn rusqlite::ToSql)> = vec![
                (":subject", &subject),
                (":known", &p.known_at),
                (":cut", &p.valid_at),
                (":cap", &p.capability),
                (":scope", &scope),
                (":limit", &limit),
            ];
            filters.bind(&mut args);
            let hits = st
                .query_map(args.as_slice(), |r| r.get(0))?
                .collect::<rusqlite::Result<_>>()?;
            return Ok(Matches::plain(hits));
        }
        let mut m = Matches {
            atomic: true,
            ..Default::default()
        };
        if p.known_at >= self.stamp.input_seq {
            let slice: Option<(Id, bool, Option<Id>)> = self
                .db
                .prepare_cached(SLICE)?
                .query_row(params![r.scope, subject, r.key, p.valid_at], |r| {
                    r.try_into()
                })
                .optional()?;
            if let Some((bundle, unknown, hi)) = slice
                && hi.is_none_or(|h| p.valid_at < h)
            {
                m.unknown = unknown;
                let mut st = self.db.prepare_cached(MEMBERS)?;
                let mut rows = st.query([bundle])?;
                while let Some(row) = rows.next()? {
                    m.hits.push(Candidate {
                        w: row.get(3)?,
                        action: Some(row.get(0)?),
                        authority: row.get(4)?,
                        challenged: row.get(5)?,
                        deps: vec![row.get(1)?, row.get(2)?],
                    });
                }
            }
        } else {
            let k = (r.scope.clone(), subject, r.key.clone());
            let (a, d) = state::history(&self.db, &k, p.known_at)?;
            let result = resolve_state(
                &a,
                &StateQuery {
                    scope: &r.scope,
                    subject,
                    key: &r.key,
                    valid_at: p.valid_at,
                    known_at: p.known_at,
                    min_authority: 1,
                    denied_witnesses: &d,
                },
            );
            m.unknown = result.unknown_after_erasure;
            for row in a {
                let challenged = result.challenged.contains(&row.id);
                if challenged || result.active.contains(&row.id) {
                    m.hits.push(Candidate {
                        w: row.value.context("assertion")?,
                        action: Some(row.id),
                        authority: row.authority,
                        challenged,
                        deps: vec![row.policy, row.basis],
                    })
                }
            }
        }
        let dependencies = m
            .hits
            .iter()
            .flat_map(|h| h.deps.iter().copied().chain([h.w]))
            .collect::<BTreeSet<_>>();
        // Check the whole scope before revealing conflict or ancestor status.
        for &w in &dependencies {
            if !visible(s, w, p)? {
                return Ok(Matches::miss(BLOCKED));
            }
        }
        m.conflict = m.hits.len() > 1 || m.hits.iter().any(|h| h.challenged);
        for w in dependencies {
            if !s.body_visible(w)? {
                return Ok(Matches {
                    unknown: true,
                    conflict: m.conflict,
                    ..Matches::miss(BLOCKED)
                });
            }
        }
        if m.conflict || m.unknown {
            m.reason = Some(BLOCKED)
        }
        Ok(m)
    }
}

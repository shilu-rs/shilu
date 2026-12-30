use super::*;
// Unary + keeps SQLite from turning IN into one FTS cursor per candidate.
// Intersect each posting list with the scoped pool inside SQLite. The bounds
// let FTS5 skip unrelated ranges without changing membership.
pub(super) const PRESENCE: &str = "SELECT rowid FROM terms WHERE terms MATCH ?1
    AND rowid BETWEEN ?2 AND ?3 AND +rowid IN (SELECT value FROM json_each(?4))";

#[derive(Default)]
struct Coverage {
    count: usize,
    scripts: u8,
    exact: bool,
}

pub(super) fn rerank(db: &Connection, q: &Query, hits: &mut [(Id, f64)]) -> Result<()> {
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
        let mut rows = statement.query(params![bridge(&key), ids[0], ids[ids.len() - 1], pool])?;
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
pub(crate) struct Ranked {
    pub ids: Vec<Id>,
    pub scores: BTreeMap<Id, f64>,
    pub unknown_count: usize,
    pub total: usize,
    pub tail: Vec<Id>,
}

pub(crate) struct RankOptions<'a> {
    pub scopes: &'a str,
    pub pool: usize,
    pub recency: bool,
    pub codes: bool,
    pub kind: Option<Id>,
    pub time: Option<(Option<Id>, Option<Id>)>,
    pub filters: &'a Filters,
    pub perspective: Option<&'a [String]>,
}

pub(crate) fn wants_tail(text: &str) -> bool {
    text.split(|c: char| !c.is_alphanumeric()).any(|t| {
        matches!(
            t.to_ascii_lowercase().as_str(),
            "latest" | "current" | "currently" | "updated" | "now" | "recent" | "recently"
        )
    }) || ["最新", "最近", "现在", "目前", "更新后"]
        .iter()
        .any(|x| text.contains(x))
}

// Preserve leading zeroes and stop words inside identifiers. Surface FTS
// only proves a token sequence. Punctuation and case need the original.
pub(super) fn code_phrases(query: &str) -> Vec<String> {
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

pub(crate) fn scope_names(scopes: &str) -> Result<Vec<(String, String)>> {
    let keys: Vec<_> = scopes.split_terminator(',').skip(1).take(33).collect();
    if !(1..=32).contains(&keys.len()) {
        return Ok(vec![]);
    }
    keys.iter()
        .enumerate()
        .map(|(i, k)| Ok((format!(":ns{i}"), String::from_utf8(hex::decode(k)?)?)))
        .collect()
}

pub(crate) fn scope_clause(names: &[(String, String)]) -> String {
    if names.is_empty() {
        return "instr(:scopes,','||hex(d.ns)||',')>0".into();
    }
    let slots = names
        .iter()
        .map(|(k, _)| k.as_str())
        .collect::<Vec<_>>()
        .join(",");
    format!("d.ns IN ({slots})")
}

pub(crate) fn rank(
    db: &Connection,
    query: &str,
    p: &ReadPlan,
    options: &RankOptions<'_>,
) -> Result<Option<Ranked>> {
    ensure!(
        options.kind != Some(3),
        "kind=3 nested anchors are not indexed for lexical locate; use open(witness=...) directly"
    );
    let q = Query::structured(query, &options.filters.clauses);
    let exact_only =
        query.trim().is_empty() && options.filters.clauses.is_empty() && options.filters.exact;
    if q.is_none() && !exact_only {
        return Ok(None);
    }
    let expr = q.as_ref().map(Query::expression);
    let audience = query::audience_set(options.perspective);
    let audience_json = audience.as_ref().map(serde_json::to_string).transpose()?;
    let names = scope_names(options.scopes)?;
    let source = if exact_only {
        "SELECT d.w FROM doc d WHERE"
    } else {
        "SELECT d.w,rank FROM terms JOIN doc d ON d.w=terms.rowid WHERE terms MATCH :expr AND"
    };
    let mut base=format!("{source} d.origin_channel<>'external_memory' AND d.injected_only=0 AND d.label=:capability AND d.s<=:known_at
        AND {} AND ((:kind IS NULL AND d.kind<>3) OR d.kind=:kind)",scope_clause(&names));
    base.push_str(&options.filters.sql);
    if options.time.is_some() {
        base.push_str(&options.filters.time_clause());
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
    options.filters.bind(&mut bindings);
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
    if exact_only {
        bindings.remove(0);
        let count = |sql: &str, args: &[(&str, &dyn ToSql)]| -> Result<usize> {
            Ok(db
                .prepare_cached(&sql.replacen("SELECT d.w", "SELECT count(*)", 1))?
                .query_row(args, |row| row.get(0))?)
        };
        let total = count(&positive_sql, &bindings)?;
        let unknown_count = if audience.is_some() {
            base.push_str(" AND NOT EXISTS(SELECT 1 FROM doc_audience a WHERE a.w=d.w)");
            count(
                &base,
                &bindings
                    .iter()
                    .copied()
                    .filter(|(k, _)| *k != ":audience")
                    .collect::<Vec<_>>(),
            )?
        } else {
            0
        };
        bindings.push((":pool", &options.pool));
        let sql = format!(
            "{positive_sql} ORDER BY {} DESC,d.w DESC LIMIT :pool",
            options.filters.clock
        );
        let ids = db
            .prepare_cached(&sql)?
            .query_map(bindings.as_slice(), |row| row.get(0))?
            .collect::<rusqlite::Result<_>>()?;
        return Ok(Some(Ranked {
            ids,
            total,
            unknown_count,
            ..Default::default()
        }));
    }
    let q = q.context("query")?;
    let tail_clock = options.filters.tail_clock;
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
            .map(|s| bridge(&text::fold(s)))
            .collect::<Vec<_>>()
            .join(" OR ");
        let anchor_expr = q.restrict(anchor_expr);
        let mut tail_bindings = bindings.clone();
        tail_bindings.push((":pool", &options.pool));
        tail_bindings[0] = (":expr", &anchor_expr);
        let sql = format!(
            "{1} AND {0} IS NOT NULL ORDER BY {0} DESC,d.w DESC LIMIT min(16,:pool)",
            tail_clock,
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
    let diversify = (names.len() > 1
        || (names.is_empty() && options.scopes.matches(',').count() > 2))
        && budget > 0;
    let mut groups = BTreeMap::<String, Vec<(Id, f64)>>::new();
    if shared {
        positive_sql = positive_sql.replacen("d.w,rank", &format!("d.w,rank,{tail_clock}"), 1);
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
            let phrase = bridge(&phrase);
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

pub(crate) fn fuse_channels(channels: &[Vec<Id>]) -> Vec<Id> {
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

use super::*;
#[derive(Clone)]
pub(super) struct HistDoc {
    pub(super) w: Id,
    pub(super) ns: String,
    pub(super) source: Option<Hash>,
    pub(super) kind: Id,
    pub(super) family_kind: Id,
    pub(super) occurred_from: Option<Id>,
    pub(super) observed_us: Id,
    pub(super) len: Id,
    pub(super) is_latest: bool,
    pub(super) latest_r: Id,
}

type RawHistRow = (Id, String, Option<Hash>, Id, Id, Id, Option<Id>, Id, Id);

#[allow(clippy::too_many_arguments)]
pub(super) fn historical_candidates(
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
        "SELECT d.w, d.ns, d.source, d.r, d.kind, d.family_kind, d.occurred_from, d.observed_us, d.len \
         {} {extra} \
         ORDER BY COALESCE({},0) ASC, d.w ASC",
        sc.sql, sc.filters.clock
    );
    let bindings = bind_scope(sc, p, scopes, kind, true);
    let raw: Vec<RawHistRow> = db
        .prepare_cached(&q)?
        .query_map(bindings.as_slice(), |row| row.try_into())?
        .collect::<rusqlite::Result<_>>()?;
    let namespaces = raw.iter().map(|row| row.1.as_str()).collect();
    let heads = s.revisions_at_batch(&namespaces, p.known_at)?;
    let mut erased = false;
    let mut eligible = Vec::with_capacity(raw.len());
    for (w, ns, source, r, dkind, fkind, occ, obs, len) in raw {
        let (latest_r, live) = if let Some(src) = source {
            *heads
                .get(&(ns.clone(), src))
                .context("missing historical head")?
        } else {
            (r, true)
        };
        if !live && fkind != 2 {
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
            kind: dkind,
            family_kind: fkind,
            occurred_from: occ,
            observed_us: obs,
            len,
            is_latest: live && r == latest_r,
            latest_r,
        });
    }
    let unknown_count = unknown_audience_count(db, sc, p, scopes, kind)?;
    Ok((eligible, erased, unknown_count))
}

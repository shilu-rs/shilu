use super::*;
use dependency::CoverageScope;
use serde_json::{Value, json};
use std::collections::BTreeSet;

pub type DocumentReader<'a> = dyn FnMut(Id, &mut read::documents::Visitor<'_>) -> Result<()> + 'a;
impl Store {
    /// Stream only committed coordinates. A tombstone never opens private metadata.
    pub fn changes(
        &self,
        p: &ReadPlan,
        after: Id,
        ts: Option<Id>,
        sources: &BTreeSet<String>,
        visit: impl FnMut(Id, Id, bool) -> Result<bool>,
    ) -> Result<()> {
        self.changes_for(p, after, ts, sources, None, visit)
    }
    pub fn changes_for(
        &self,
        p: &ReadPlan,
        after: Id,
        ts: Option<Id>,
        sources: &BTreeSet<String>,
        witness: Option<Id>,
        mut visit: impl FnMut(Id, Id, bool) -> Result<bool>,
    ) -> Result<()> {
        let mut meta = None;
        let names = self.visible_names(p)?;
        let sources = serde_json::to_string(sources)?;
        let mut batches=self.db.prepare("SELECT s,op FROM batch WHERE s>? AND s<=? AND (?3 IS NULL OR recorded_us>?3) AND (?4 IS NULL OR op<>3) ORDER BY s")?;
        let mut rows = batches.query(params![after, p.known_at, ts, witness])?;
        let mut live=self.db.prepare("SELECT w,w,w FROM witness WHERE s=?1 AND (?2 IS NULL OR w=?2) UNION SELECT basis_w,policy_w,coalesce(value_w,basis_w) FROM authority_action WHERE s=?1 AND (?2 IS NULL OR basis_w=?2) ORDER BY 1")?;
        let mut erased = self
            .db
            .prepare_cached("SELECT w,w,w FROM witness WHERE u=? ORDER BY w")?;
        let mut visible=self.db.prepare("SELECT 1 FROM witness JOIN revision USING(r) JOIN unit_key USING(u) WHERE w=? AND namespace IN (SELECT value FROM json_each(?)) AND access_label=? AND status=? AND (?5='[]' OR source IN (SELECT unhex(value) FROM json_each(?5)))")?;
        while let Some(row) = rows.next()? {
            let seq: Id = row.get(0)?;
            let revoked = row.get::<_, Id>(1)? == 3;
            let units = if revoked {
                self.erasures(seq - 1, seq)?
                    .pop()
                    .context("revocation")?
                    .targets
            } else {
                vec![seq]
            };
            for key in units {
                let mut ids = if revoked {
                    erased.query([key])?
                } else {
                    live.query(params![key, witness])?
                };
                while let Some(id) = ids.next()? {
                    let w: Id = id.get(0)?;
                    let mut admitted = |id: Id, filter: &str| -> Result<bool> {
                        let ok =
                            visible.exists(params![id, names, p.capability, revoked, filter])?;
                        Ok(ok
                            && (revoked
                                || !Self::refused(&self.checked_part(id, 0, 0, &mut meta)?.1)))
                    };
                    let (policy, value) = (id.get(1)?, id.get(2)?);
                    if admitted(w, &sources)?
                        && (policy == w || admitted(policy, "[]")?)
                        && (value == w || admitted(value, "[]")?)
                        && !visit(seq, w, revoked)?
                    {
                        return Ok(());
                    }
                }
            }
        }
        Ok(())
    }
    pub fn change_page(
        &self,
        p: &ReadPlan,
        after: Id,
        ts: Option<Id>,
        witness: Option<Id>,
        mut visit: impl FnMut(Id, Id, bool, &mut DocumentReader<'_>) -> Result<bool>,
    ) -> Result<()> {
        let mut read = self.change_reader(p.known_at)?;
        self.changes_for(p, after, ts, &BTreeSet::new(), witness, |s, w, revoked| {
            visit(s, w, revoked, &mut read)
        })
    }
    pub fn coverage_delta(
        &self,
        plan: &ReadPlan,
        scope: &CoverageScope,
        issued: Id,
    ) -> Result<Vec<Value>> {
        let mut p = plan.clone();
        p.namespaces = scope.namespaces.clone();
        ensure!(
            scope.waterline == issued
                && (0..=issued).contains(&scope.after_seq)
                && (1..=64).contains(&p.namespaces.len())
                && scope.sources.len() <= 64
                && p.namespaces.is_subset(&plan.namespaces)
        );
        // A declared source must already have an authorized revision at issuance.
        let mut exists=self.db.prepare("SELECT EXISTS(SELECT 1 FROM revision WHERE namespace=? AND source=unhex(?) AND access_label=? AND s<=?)")?;
        for source in &scope.sources {
            let mut found = false;
            for ns in &p.namespaces {
                found |= exists.query_row(params![ns, source, p.capability, issued], |r| {
                    r.get::<_, bool>(0)
                })?;
            }
            ensure!(found && source == &source.to_ascii_lowercase());
        }
        let mut out = vec![];
        self.changes(&p, issued, None, &scope.sources, |s, w, _| {
            out.push(json!({"seq":s,"w":w}));
            Ok(out.len() < 32)
        })?;
        Ok(out)
    }
}

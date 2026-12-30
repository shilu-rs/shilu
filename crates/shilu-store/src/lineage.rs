//! Read sealed dependencies under the same store and disclosure epoch as the child.
use super::*;
use payload::Route;
use serde_json::{Value, json};

impl Store {
    // Resolve source-only references only when unambiguous, counting erased
    // units too. Never retarget an erased parent to a surviving copy.
    fn parent(&self, child: Id, route: &mut Route) -> Result<Option<Id>> {
        let info = self.info(child)?.context("missing child")?;
        let id = route.remove("parent_wid");
        let source = route.remove("parent_source");
        let raw = source.as_ref().and_then(Value::as_str);
        if source.is_some() && raw.is_none_or(|s| s.is_empty() || s.len() > 256) {
            return Ok(None);
        }
        let tag = raw
            .map(|s| self.tag("source", &info.ns, s.as_bytes()))
            .transpose()?;
        let w = if let Some(id) = id {
            let Some(w) = id.as_i64().filter(|w| (1..child).contains(w)) else {
                return Ok(None);
            };
            w
        } else {
            let mut st = self.db.prepare_cached(
                "SELECT w.w FROM revision r JOIN witness w ON w.r=r.r
                 WHERE r.namespace=?1 AND r.source IN (?2,unhex(?3)) AND r.access_label=?4
                 AND w.kind=1 AND w.w<?5 LIMIT 2",
            )?;
            let mut rows = st.query(params![info.ns, tag, raw, info.access, child])?;
            let Some(row) = rows.next()? else {
                return Ok(None);
            };
            let w = row.get(0)?;
            if rows.next()?.is_some() {
                return Ok(None);
            }
            w
        };
        let parent = self.db.prepare_cached(
            "SELECT r.source,k.status FROM witness w JOIN revision r ON r.r=w.r JOIN unit_key k ON k.u=w.u
             WHERE w.w=?1 AND r.namespace=?2 AND r.access_label=?3 AND w.kind=1 AND w.s<=?4")?
            .query_row(params![w, info.ns, info.access, info.seq], |r| Ok((r.get::<_,Hash>(0)?,r.get::<_,Id>(1)?))).optional()?;
        let Some((source, status)) = parent else {
            return Ok(None);
        };
        let encoded = hex_hash(source);
        if tag.is_some_and(|t| t != source) && raw != Some(encoded.as_str()) {
            return Ok(None);
        }
        route.insert("parent_wid", json!(w));
        route.insert("parent_source", json!(encoded));
        route.insert("forward_origin", json!("unverified"));
        if status != 0
            || self
                .revision_at(&info.ns, &source, Id::MAX)?
                .is_none_or(|(_, live)| !live)
        {
            route.insert("parent_revoked", json!(true));
            return Ok(None);
        }
        Ok(Some(w))
    }

    /// Public reads authenticate private coordinates even on excerpts. Ancestors
    /// are strictly earlier witnesses. Only the immediate edge is disclosed.
    pub fn disclosure_part(&self, w: Id, offset: usize, len: usize) -> Result<(Part, Route)> {
        ensure!(len > 0, "range");
        self.checked_part(w, offset, len, &mut None)
    }

    pub fn authority_history(
        &self,
        p: &ReadPlan,
        slot: (&str, Hash, &str),
        issued: Id,
        head: Id,
    ) -> Result<dependency::History> {
        let mut h = dependency::History::default();
        self.slot_actions(slot.0, slot.1, slot.2, head, |a| {
            if a.authority > 0 {
                h.actions.push(a);
            }
            Ok(())
        })?;
        self.visit_ordered_clock(issued, head, p.valid_at, |s, t| h.clock.push((s, t)))?;
        for w in h
            .actions
            .iter()
            .flat_map(AuthorityAction::witnesses)
            .collect::<std::collections::BTreeSet<_>>()
        {
            match self.info(w)? {
                None => {
                    ensure!(self.witness_erased(w)?);
                    h.denied.insert(w);
                }
                Some(i)
                    if !p.namespaces.contains(&i.ns)
                        || !p.allowed_ownership_set.contains(&hash(&i.ns))
                        || i.access != p.capability
                        || i.seq > p.known_at =>
                {
                    h.hidden.insert(w);
                }
                _ if !self.body_visible(w)? => {
                    h.quarantined.insert(w);
                }
                _ => {}
            }
        }
        Ok(h)
    }

    /// Authenticate all ancestor routes without reading original body bytes.
    pub fn body_visible(&self, w: Id) -> Result<bool> {
        let (_, route) = self.checked_part(w, 0, 0, &mut None)?;
        Ok(!Self::refused(&route))
    }

    pub fn refused(route: &Route) -> bool {
        payload::ERASURE.iter().any(|key| route.contains_key(key))
    }

    pub(crate) fn checked_part(
        &self,
        w: Id,
        offset: usize,
        len: usize,
        cache: &mut payload::Meta,
    ) -> Result<(Part, Route)> {
        let mut route = Route::new();
        let mut part = self.read_part(w, offset, len, Some((&mut route, cache)))?;
        let mut ancestor = Route::new();
        let mut child = w;
        for depth in 0..=16 {
            let link = if depth == 0 {
                &mut route
            } else {
                &mut ancestor
            };
            if Self::refused(link) {
                link.remove("parent_wid");
                link.remove("parent_source");
                if depth > 0 {
                    route.insert("parent_revoked", json!(true));
                }
                break;
            }
            if !link.contains_key("parent_wid") && !link.contains_key("parent_source") {
                return Ok((part, route));
            }
            let parent = self.parent(child, link)?;
            let Some(w) = parent.filter(|_| depth < 16) else {
                if link.contains_key("parent_revoked") {
                    route.insert("parent_revoked", json!(true));
                } else {
                    route.insert("unknown_after_erasure", json!(true));
                }
                break;
            };
            child = w;
            part.metadata += self
                .read_part(w, 0, 0, Some((&mut ancestor, &mut None)))?
                .metadata;
        }
        part.bytes.clear();
        Ok((part, route))
    }
}

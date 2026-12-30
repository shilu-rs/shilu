use super::*;
impl Index {
    pub fn prepare(
        &self,
        s: &Store,
        op: &str,
        r: &Request,
        p: &ReadPlan,
        host: Host,
        _reserved: Option<()>,
    ) -> Result<Pending> {
        self.read_attempt(s, op, r, p, host, Ok)
    }
    /// Keep preparation and the last disclosure check in one retry budget.
    pub fn read_into(
        &self,
        s: &Store,
        op: &str,
        r: &Request,
        p: &ReadPlan,
        host: Host,
        out: &mut impl Write,
    ) -> Result<()> {
        self.read_attempt(s, op, r, p, host, |pending| pending.emit(s, out))
    }
    pub(super) fn read_attempt<T>(
        &self,
        s: &Store,
        op: &str,
        r: &Request,
        p: &ReadPlan,
        host: Host,
        mut finish: impl FnMut(Pending) -> Result<T>,
    ) -> Result<T> {
        if r.changes_since.is_some() {
            return finish(r.hot(s, p, op, host)?);
        }
        if !matches!(op, "locate" | "collect")
            || !(r.order.as_deref() == Some("scan") || r.fields.as_deref() == Some("outline"))
        {
            return finish(self.prepare_with(s, op, r, p, host, fit_prefix)?);
        }
        scan::retry(self, s, |index| {
            let page = index.prepare_with(s, op, r, p, host.clone(), fit_prefix)?;
            ensure!(index.current_reader(s)?, shilu_store::SnapshotMoved);
            finish(page)
        })
    }
    pub(super) fn prepare_with(
        &self,
        s: &Store,
        op: &str,
        r: &Request,
        p: &ReadPlan,
        host: Host,
        fit: fn(&Host, &mut Value, &str, usize, &[envelope::Injection]) -> Result<bool>,
    ) -> Result<Pending> {
        ensure!(
            matches!(op, "locate" | "collect")
                || !(r.constrained()
                    || r.should_terms.is_some()
                    || r.ranking_window.is_some()
                    || r.time_mode.is_some()
                    || r.time_basis.is_some()),
            "unsupported read options"
        );
        ensure!(
            op != "resolve" || r.anchor_kind.is_none() && r.anchor_value.is_none(),
            "unsupported read options"
        );
        let spans = op == "open" && (r.ranges.is_some() || !r.query.is_empty());
        ensure!(
            spans
                || !matches!(op, "open" | "resolve")
                || (r.time_from.is_none() && r.time_to.is_none() && r.strict_time.is_none()),
            "time filters require locate, collect, or open with query/ranges"
        );
        ensure!(
            op != "open" || spans || !(r.witness > 0 && r.witnesses.is_some()),
            "choose witness or witnesses"
        );
        ensure!(
            spans
                || !matches!(op, "open" | "resolve")
                || r.limit.is_none_or(|v| (1..=32).contains(&v)),
            "page size"
        );
        let scan_mode = r.order.as_deref() == Some("scan");
        let outline_mode = r.fields.as_deref() == Some("outline");
        ensure!(
            r.event_only != Some(true) || scan_mode || outline_mode,
            "event_only requires scan or outline"
        );
        ensure!(
            spans
                || (r.ranges.is_none()
                    && (r.page_token.is_none()
                        || matches!(op, "locate" | "collect") && !scan_mode && !outline_mode)),
            "unsupported read options"
        );
        ensure!(
            !(scan_mode || outline_mode) || matches!(op, "locate" | "collect"),
            "scan/outline supported only for locate/collect"
        );
        let max_start = if scan_mode || outline_mode {
            scan::MAX_SCAN_START
        } else {
            1024
        };
        ensure!(
            r.before <= 16
                && r.after <= 16
                && (spans || r.start <= max_start)
                && (r.start == 0 || r.cursor.is_some()),
            "page bounds or missing cursor"
        );
        if let Some(witnesses) = &r.witnesses {
            ensure!(
                op == "open" && r.before == 0 && r.after == 0,
                "batch open bounds"
            );
            ensure!((1..=32).contains(&witnesses.len()), "batch witness bounds");
        }
        let stamp = s.manifest(LEXICAL_VERSION)?;
        ensure!(
            !self.needs_rebuild
                && self.stamp.builder_version == LEXICAL_VERSION
                && self.schema_current
                && self.stamp == stamp
                && manifest(&self.db)? == stamp,
            shilu_store::SnapshotMoved
        );
        if let Some((seq, root, epoch)) = &r.replay_from {
            ensure!(
                matches!(host, Host::Raw)
                    && r.cursor.is_some()
                    && r.known_at.is_none()
                    && !scan_mode
                    && !outline_mode
                    && (op == "locate"
                        || op == "resolve"
                            && !r.key.is_empty()
                            && r.alias.is_none()
                            && r.subject_tag.is_none()),
                "invalid replay"
            );
            let prior = ProjectionManifest {
                input_seq: *seq,
                input_root: hex::decode(root)?
                    .try_into()
                    .map_err(|_| anyhow::anyhow!("invalid root"))?,
                revocation_epoch: *epoch,
                ..stamp
            };
            ensure!(
                *seq >= 0
                    && *epoch >= 0
                    && (*seq != stamp.input_seq || *epoch == stamp.revocation_epoch)
                    && s.check_prefix(&prior, &stamp).is_ok(),
                "waterline rollback"
            );
        }
        if spans {
            return self.prepare_spans(s, r, p, host, stamp);
        }
        if outline_mode {
            return scan::prepare_outline(&self.candidates.outline, &self.db, s, stamp, r, p, host);
        }
        if scan_mode {
            return scan::prepare_scan(&self.candidates.scan, &self.db, s, stamp, r, p, host);
        }
        self.page(s, op, r, p, host, stamp, fit)
    }
}

use super::*;
#[derive(PartialEq)]
pub(super) struct FileIdentity {
    len: u64,
    modified: SystemTime,
    #[cfg(unix)]
    inode: (u64, u64),
    #[cfg(windows)]
    handle: (u32, u64, u32),
}
pub(super) fn identity(path: &Path) -> Result<FileIdentity> {
    #[cfg(unix)]
    use std::os::unix::fs::MetadataExt;
    let m = fs::metadata(path)?;
    Ok(FileIdentity {
        len: m.len(),
        modified: m.modified()?,
        #[cfg(unix)]
        inode: (m.dev(), m.ino()),
        #[cfg(windows)]
        handle: shilu_store::windows_file_identity(path)?,
    })
}
#[derive(Debug)]
pub(super) struct Committed;
impl std::fmt::Display for Committed {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("write committed but index sync failed")
    }
}

#[derive(Debug)]
pub(super) struct Invalid(pub(super) &'static str);
impl std::fmt::Display for Invalid {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.0)
    }
}
impl std::error::Error for Invalid {}

#[derive(Default, serde::Deserialize, PartialEq)]
#[serde(rename_all = "UPPERCASE")]
enum Operation {
    #[default]
    Assert,
    Retire,
    Challenge,
    Reinstate,
    Supersede,
    #[serde(
        rename = "correct_effective_interval",
        alias = "CORRECT_EFFECTIVE_INTERVAL"
    )]
    Correct,
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Remember {
    scope: String,
    subject: String,
    key: String,
    #[serde(default)]
    op: Operation,
    text: Option<String>,
    namespace: Option<String>,
    source: Option<String>,
    witness: Option<Id>,
    valid_at: Option<Id>,
    valid_to: Option<Id>,
    retire_from: Option<Id>,
    new_valid_from: Option<Id>,
    target: Option<Id>,
    expected_head_w: Option<Id>,
    expected_sha256: Option<String>,
}

impl Remember {
    pub(super) fn parse(args: &Value) -> Result<Self> {
        let invalid = Invalid(
            "invalid remember arguments: check field names, types, scope, subject, key and valid_at",
        );
        ensure!(
            args.as_object()
                .is_some_and(|o| o.values().all(|v| !v.is_null())),
            invalid
        );
        let a: Self = serde_json::from_value(args.clone()).map_err(|_| invalid)?;
        // Validate in wire order so callers still see the first applicable error.
        macro_rules! check {
            ($($ok:expr => $msg:literal),+ $(,)?) => { $(ensure!($ok, Invalid($msg));)+ };
        }
        let pinned = a.expected_head_w.is_some() || a.expected_sha256.is_some();
        let named = [&a.scope, &a.subject, &a.key]
            .iter()
            .all(|s| !s.trim().is_empty());
        check! {
            named => "scope, subject and key must be nonempty",
            a.text.is_some() != a.witness.is_some() => "choose text or witness",
        }
        if let Some(text) = &a.text {
            let empty = |v: &Option<String>| v.as_ref().is_some_and(String::is_empty);
            check! {
                !text.trim().is_empty() && text.len() <= 4096 => "text must be nonempty and at most 4096 UTF-8 bytes",
                a.op != Operation::Supersede => "SUPERSEDE requires witness instead of text",
                !pinned => "preconditions require witness",
                !empty(&a.namespace) && !empty(&a.source) => "empty namespace or source",
            }
        } else {
            check! { a.namespace.is_none() && a.source.is_none() => "source and namespace require text" }
        }
        check! {
            a.op != Operation::Retire || a.valid_to.is_none() => "RETIRE cannot have valid_to",
            a.target.is_none_or(|v| v > 0) => "target must be a positive action ID",
        }
        if a.op == Operation::Correct {
            let ordered =
                matches!((a.retire_from,a.new_valid_from),(Some(old),Some(new)) if old < new);
            check! { a.witness.is_some() && a.valid_at.is_none() && ordered =>
            "correction requires witness, retire_from and later new_valid_from" }
        } else {
            check! { a.retire_from.is_none() && a.new_valid_from.is_none() => "unexpected correction dates" }
        }
        let target = a.target.is_some();
        check! {
            a.op != Operation::Assert || !target => "ASSERT cannot have a target",
            a.op != Operation::Supersede || target || pinned =>
                "SUPERSEDE requires target, expected_head_w, or expected_sha256",
            matches!(a.op, Operation::Assert | Operation::Supersede) || target =>
                "RETIRE, CHALLENGE and REINSTATE require target",
        }
        // Leave space for the complete receipt, including the JSON-in-text envelope.
        let echo = serde_json::to_string(&(&a.scope, &a.subject, &a.key))?;
        check! { serde_json::to_vec(&echo)?.len() <= 5200 => "scope, subject and key exceed receipt budget" }
        Ok(a)
    }
}

impl App {
    pub(super) fn sync(&mut self, rebuild: bool) -> Result<()> {
        if rebuild {
            self.index.rebuild(&self.store)?;
        } else {
            self.index.sync(&self.store)?;
        }
        Ok(())
    }
    pub(super) fn receipt(&mut self, (s, tag): (Id, Hash)) -> Result<()> {
        self.sync(false)?;
        emit(
            &self.store,
            &format!(
                "committed_s={s} searchable_s={} logical={}\n",
                self.index.manifest().input_seq,
                hex::encode(tag)
            ),
        )
    }
    pub(super) fn read(&mut self, op: &str, r: Request, host: Host) -> Result<()> {
        let _total = r
            .changes_since
            .as_ref()
            .and_then(|_| shilu_store::timing::start("changes_since"));
        let mut p = r.plan(&self.store, &self.grants)?;
        // Lexical locate has no wall-clock predicate. Keep its omitted validity
        // cut stable only within this reader generation. Resolve still uses now.
        if op == "locate" && r.valid_at.is_none() {
            p.valid_at = *self.locate_cut.get_or_insert(p.valid_at);
        }
        if r.changes_since.is_none()
            && self.store.manifest(shilu_read::LEXICAL_VERSION)? != *self.index.manifest()
        {
            self.sync(false)?;
        }
        self.index
            .read_into(&self.store, op, &r, &p, host, &mut io::stdout().lock())
    }
    pub(super) fn remember(&mut self, args: &Value, mcp: bool) -> Result<Value> {
        let a = Remember::parse(args)?;
        let now = now_us()?;
        let from = a.new_valid_from.or(a.valid_at).unwrap_or(now);
        let agent = mcp && a.text.is_some();
        let role = if agent { "agent" } else { "owner" };
        let authority = Id::from(!agent);
        ensure!(
            a.valid_to.is_none_or(|t| t > from),
            Invalid("valid_to must be later than effective valid_at")
        );
        let op = match a.op {
            Operation::Assert | Operation::Supersede | Operation::Correct => Op::Assert,
            Operation::Retire => Op::Retire,
            Operation::Challenge => Op::Challenge,
            Operation::Reinstate => Op::Reinstate,
        };
        let subject = self.store.subject(&a.subject)?;
        let actor = self.store.tag("actor", "", role.as_bytes())?;
        let (s, root) = self.store.current()?;
        let id = self.store.next_action()?;
        let build = |w, known| AuthorityAction {
            id,
            known,
            scope: a.scope.clone(),
            subject,
            key: a.key.clone(),
            op,
            actor,
            authority,
            policy: w,
            basis: w,
            value: (op == Op::Assert).then_some(w),
            target: a.target,
            from,
            to: a.valid_to,
        };
        let mut receipt = json!({"action":id,"effective_from":from,"scope":a.scope,"subject":a.subject,"key":a.key});
        receipt["authority_level"] = json!(if agent {
            "agent_asserted"
        } else {
            "owner_authoritative"
        });
        if agent {
            receipt["promote_hint"] = json!(
                "Saved as non-authoritative agent note (excluded from G5 authority). Confirm via CLI `shilu remember` or anchor to a verified user witness to promote."
            );
        }
        let c = if let Some(text) = &a.text {
            let ns = a.namespace.as_deref().unwrap_or("clip");
            ensure!(self.grants.contains(ns), "policy");
            let default_source = hex::encode(hash(text));
            let source = a.source.as_deref().unwrap_or(&default_source);
            let mut rev = SourceRevision::text(ns, source.as_bytes(), "", text);
            let tag = self.store.tag("logical_record", ns, source.as_bytes())?;
            let basis = if agent {
                "agent_asserted"
            } else {
                "owner_direct"
            };
            rev.units[0].private =
                serde_json::to_vec(&json!({"actor":role,"authority":authority,"basis":basis}))?;
            for w in &mut rev.units[0].witnesses {
                w.observed = now;
            }
            let idem = Wire::default()
                .bytes(b"remember/v2")
                .bytes(&tag)
                .bytes(role.as_bytes())
                .bytes(&hash(text))
                .digest();
            rev.version = hex::encode(idem);
            rev.parent = self
                .store
                .revision_parent(ns, source.as_bytes(), &rev.version)?
                .flatten();
            receipt["actor"] = json!(role);
            receipt["authority"] = json!(authority);
            receipt["basis"] = json!(basis);
            let (commit, w) = self.store.append_text_authority(&rev, idem, root, build)?;
            receipt["witness"] = json!(w);
            receipt["logical"] = json!(hex::encode(tag));
            commit
        } else {
            let w = a.witness.context("witness")?;
            let info = self.store.info(w)?.context("unavailable")?;
            ensure!(
                self.grants.contains(&info.ns) && info.access == "local" && info.kind == 1,
                "policy"
            );
            let sha256 = a
                .expected_sha256
                .as_ref()
                .map(|h| {
                    hex::decode(h)
                        .ok()
                        .and_then(|b| b.try_into().ok())
                        .ok_or(Invalid("expected_sha256 must be 64 hex characters"))
                })
                .transpose()?;
            let expectation = AuthorityExpectation {
                head_w: a.expected_head_w,
                sha256,
            };
            let action = build(w, s + 1);
            let actions = if matches!(a.op, Operation::Supersede | Operation::Correct) {
                receipt["retired_action"] = json!(id);
                receipt["action"] = json!(id + 1);
                vec![
                    AuthorityAction {
                        op: Op::Retire,
                        from: a.retire_from.unwrap_or(from),
                        value: None,
                        to: None,
                        ..action.clone()
                    },
                    AuthorityAction {
                        id: id + 1,
                        target: None,
                        ..action
                    },
                ]
            } else {
                vec![action]
            };
            self.store.append_authority_batch_at(
                &actions,
                root,
                expectation,
                Some(a.retire_from.unwrap_or(from)),
            )?
        };
        self.sync(false).context(Committed)?;
        receipt["committed_s"] = json!(c.committed_s);
        receipt["searchable_s"] = json!(self.index.manifest().input_seq);
        Ok(receipt)
    }
}
impl Read {
    pub(super) fn request(self, op: &str) -> Result<Request> {
        let mut r: Request = match self.json.as_deref() {
            Some("-") => {
                use std::io::Read as _;
                const LIMIT: u64 = 256 * 1024;
                let mut buf = Vec::new();
                io::stdin().lock().take(LIMIT + 1).read_to_end(&mut buf)?;
                ensure!(buf.len() as u64 <= LIMIT, "request exceeds 256 KiB");
                serde_json::from_slice(&buf).map_err(|_| anyhow::anyhow!("invalid JSON request"))?
            }
            inline => serde_json::from_str(inline.unwrap_or("{}"))?,
        };
        if let Some(v) = self.value {
            match op {
                "open" => r.witness = v.parse()?,
                "resolve" => r.subject = v,
                _ => r.query = v,
            }
        }
        if let Some(v) = self.subject {
            r.subject = v
        }
        if let Some(v) = self.scope {
            r.scope = v
        }
        if let Some(v) = self.key {
            r.key = v
        }
        if let Some(v) = self.offset {
            r.offset = v
        }
        if self.length.is_some() {
            r.length = self.length
        }
        Ok(r)
    }
}
pub(super) fn emit(s: &Store, b: &str) -> Result<()> {
    s.final_disclosure(&s.manifest(0)?, &[], b.as_bytes(), &mut io::stdout().lock())
}
pub(super) fn disclose(store: &Store, head: &ProjectionManifest, value: Value) -> Result<()> {
    let mut out = io::stdout().lock();
    for chunk in format!("{value}\n").as_bytes().chunks(6000) {
        store.final_disclosure(head, &[], chunk, &mut out)?;
    }
    Ok(())
}
pub(super) fn verify(store: &Store, dir: &Path, proof: Option<PathBuf>) -> Result<()> {
    let v = if dir.join("read.db").try_exists()? {
        Index::open_reader(dir)?.verify_store(store)?
    } else {
        store.verify()?
    };
    let mut msg = String::new();
    if let Some(path) = proof {
        let report: Value = serde_json::from_slice(&fs::read(path)?)?;
        let body = &report["proof"];
        let signed = hex::decode(
            report["signed_message"]
                .as_str()
                .context("missing proof signature")?,
        )?;
        store.check_proof(&serde_json::to_vec(body)?, &signed)?;
        ensure!(
            body["v7"]["live_content_root"] == hex::encode(v.content_root)
                && body["v7"]["root"] == hex::encode(v.root)
                && body["v7"]["public"] == hex::encode(store.public()),
            "proof does not describe this database"
        );
        msg.push_str("Ed25519 migration proof PASS\n");
    }
    let stamp = store.manifest(0)?;
    ensure!(stamp.input_root == v.root, "head moved during verification");
    let report = format!(
        "{msg}PASS seq={} root={} revisions={} live={} erased={} quotes={} bindings={} bytes={}\n",
        v.seq,
        hex::encode(v.root),
        v.revisions,
        v.live,
        v.erased,
        v.quotes,
        v.bindings,
        v.bytes
    );
    store.final_disclosure(&stamp, &[], report.as_bytes(), &mut io::stdout().lock())
}

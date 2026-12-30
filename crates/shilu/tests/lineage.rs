use anyhow::Result;
use serde_json::{Value, json};
use shilu_read::*;
use shilu_store::Store;
use std::{
    fs,
    io::Write,
    path::PathBuf,
    process::{Command, Stdio},
    sync::atomic::{AtomicUsize, Ordering},
};

struct Files(PathBuf);
impl Drop for Files {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap()
    }
}
fn fixture(slot: usize, hops: Id, conflict: bool) -> Result<(Files, Store, Index, Id)> {
    static NEXT: AtomicUsize = AtomicUsize::new(0);
    let files = Files(std::env::temp_dir().join(format!(
        "lineage-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    )));
    fs::create_dir(&files.0)?;
    let db = files.0.join("canonical.db");
    let mut s = Store::init(&db, &files.0.join("trust"), [0; 32])?;
    let mut i = Index::open(&location(&db))?;
    let relay = 2 + hops;
    for n in 1..=relay + 1 {
        let name = format!("claim{n}");
        let mut r = SourceRevision::text(
            "ok",
            name.as_bytes(),
            "1",
            &format!("{name} {}", "x".repeat(1600)),
        );
        if (3..=relay).contains(&n) {
            r.units[0].private = serde_json::to_vec(&json!({"parent_wid":n-1}))?;
        }
        s.commit_revision(&r, hash(name))?;
    }
    let mut ws = [1, 1, relay + 1];
    ws[slot] = relay;
    let (seq, root) = s.current()?;
    let a = AuthorityAction {
        id: 1,
        known: seq + 1,
        scope: "owner".into(),
        subject: s.subject("self")?,
        key: "rule".into(),
        op: Op::Assert,
        actor: s.tag("actor", "", b"owner")?,
        authority: 1,
        policy: ws[0],
        basis: ws[1],
        value: Some(ws[2]),
        target: None,
        from: 0,
        to: None,
    };
    s.append_authority(&a, root)?;
    if conflict {
        for id in 2..=4 {
            let (seq, root) = s.current()?;
            s.append_authority(
                &AuthorityAction {
                    id,
                    known: seq + 1,
                    value: Some(1),
                    ..a.clone()
                },
                root,
            )?;
        }
    }
    i.sync(&s)?;
    Ok((files, s, i, relay))
}
fn revoke(s: &mut Store, i: &mut Index) -> Result<()> {
    let plan = s.prepare(s.logical_record(2)?)?;
    let digest = plan.plan().digest();
    s.revoke_with(plan, digest, &mut Managed::new(i, None)?)?;
    i.sync(s)
}
fn address() -> Value {
    json!({"scope":"owner","subject":"self","key":"rule"})
}
fn read(s: &Store, i: &Index, op: &str, v: Value) -> Result<Value> {
    let req: Request = serde_json::from_value(v)?;
    let p = req.plan(s, &["ok".into()].into())?;
    let mut out = vec![];
    i.prepare(s, op, &req, &p, Host::Raw, None)?
        .emit(s, &mut out)?;
    assert!(out.len() <= 6000);
    Ok(serde_json::from_slice(&out)?)
}
#[test]
fn revoked_authority_at_head_and_historical_cut() -> Result<()> {
    for slot in 0..3 {
        for hops in [1, 3] {
            let (_files, mut s, mut i, _) = fixture(slot, hops, false)?;
            let (issued, root) = s.current()?;
            assert_eq!(
                read(&s, &i, "resolve", address())?["evidence"][0]["action"],
                1
            );
            revoke(&mut s, &mut i)?;
            let mut historical = address();
            historical["known_at"] = json!(issued);
            let mut replay = address();
            replay["cursor"] = json!(hex::encode(s.current()?.1));
            replay["replay_from"] = json!([issued, hex::encode(root), 0]);
            for req in [address(), historical, replay] {
                let v = read(&s, &i, "resolve", req)?;
                assert_eq!(v["unknown_after_erasure"], true);
                assert_eq!(v["evidence"], json!([]));
                assert_ne!(v["replay"]["kind"], "unchanged");
                assert_eq!(v["has_visible_authority"], false);
            }
        }
    }
    Ok(())
}
#[test]
fn receipt_issue_denies_revoked_basis() -> Result<()> {
    for hops in [1, 3] {
        let (files, mut s, mut i, _) = fixture(1, hops, false)?;
        let verify = |input: Value| -> Result<Value> {
            let mut child = Command::new(env!("CARGO_BIN_EXE_shilu"))
                .current_dir(&files.0)
                .args([
                    "--db",
                    "canonical.db",
                    "--trust",
                    "trust",
                    "--allow",
                    "ok",
                    "verify",
                    "--dependencies",
                ])
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .spawn()?;
            child
                .stdin
                .take()
                .unwrap()
                .write_all(input.to_string().as_bytes())?;
            Ok(serde_json::from_slice(&child.wait_with_output()?.stdout)?)
        };
        let issue = json!({"protocol":1,"op":"issue","premises":[address()],"conclusion":"bound"});
        let before = verify(issue.clone())?;
        assert_eq!(before["result"]["conclusion"], "bound", "{before}");
        revoke(&mut s, &mut i)?;
        assert!(verify(issue)?["error"].is_string());
        let after = verify(json!({"protocol":1,"op":"check","records":[before["result"]]}))?;
        assert_eq!(after["result"]["reusable"], false, "{after}");
        assert_eq!(
            after["result"]["reasons"][0]["kind"], "premise_erased",
            "{after}"
        );
    }
    Ok(())
}
#[test]
fn final_disclosure_checks_ancestors_under_current_stamp() -> Result<()> {
    for hops in [1, 3] {
        let (_files, mut s, mut i, w) = fixture(1, hops, false)?;
        revoke(&mut s, &mut i)?;
        let export = s.export(
            &serde_json::from_value(json!({"op":"authority"}))?,
            &["ok".into()].into(),
        )?;
        assert_eq!(export["heads"][0]["incomplete"], true);
        assert_eq!(export["heads"][0]["active"], json!([]));
        let mut out = vec![];
        assert!(
            s.final_disclosure(i.manifest(), &[w], b"invalid", &mut out)
                .is_err()
        );
        assert!(out.is_empty());
    }
    Ok(())
}
#[test]
fn denied_relay_survives_conflict_compaction() -> Result<()> {
    let (_files, mut s, mut i, w) = fixture(2, 1, true)?;
    let mut req = address();
    req["length"] = json!(1600);
    req["budget"] = json!(6000);
    let before = read(&s, &i, "resolve", req.clone())?;
    assert_eq!(before["evidence"].as_array().unwrap().len(), 4);
    assert_eq!(before["evidence"][0]["text"], "");
    revoke(&mut s, &mut i)?;
    for len in [16, 1600] {
        req["length"] = json!(len);
        let v = read(&s, &i, "resolve", req.clone())?;
        assert_eq!(v["unknown_after_erasure"], true);
        assert_eq!(v["evidence"], json!([]));
        assert_eq!(v["conflict"], true);
    }
    let plan = Request::default().plan(&s, &["ok".into()].into())?;
    let head = s.current()?.0;
    let history = s.authority_history(&plan, ("owner", s.subject("self")?, "rule"), head, head)?;
    assert!(
        history
            .state(&history.actions[0], head, plan.valid_at)?
            .unknown_after_erasure
    );
    assert_ne!(
        history.replay(1, head, head, plan.valid_at)?["kind"],
        "unchanged"
    );
    let v = read(&s, &i, "open", json!({"witness":w}))?;
    assert_eq!(v["evidence"][0]["parent_revoked"], true);
    assert_eq!(v["unknown_after_erasure"], true);
    Ok(())
}

#[test]
fn canonical_delta_and_open_recheck_before_disclosure() -> Result<()> {
    for slot in 0..3 {
        let (_files, mut store, mut index, relay) = fixture(slot, 1, false)?;
        let head = store.current()?.0;
        let query = |epoch| json!({"changes_since":{"after_seq":head-1,"revocation_epoch":epoch}});
        let req: Request = serde_json::from_value(query(0))?;
        let plan = req.plan(&store, &["ok".into()].into())?;
        let page = req.hot(&store, &plan, "locate", Host::Raw)?;
        let open: Request = serde_json::from_value(
            json!({"witness":relay,"changes_since":{"after_seq":0,"revocation_epoch":0}}),
        )?;
        let original = open.hot(&store, &plan, "open", Host::Raw)?;
        assert_eq!(
            read(&store, &index, "locate", query(0))?["evidence"][0]["event"],
            "authority"
        );
        revoke(&mut store, &mut index)?;
        for pending in [page, original] {
            let mut bytes = vec![];
            assert!(pending.emit(&store, &mut bytes).is_err());
            assert!(bytes.is_empty());
        }
        assert!(read(&store, &index, "locate", query(0)).is_err());
        let live = read(&store, &index, "locate", query(1))?;
        assert_eq!(
            live["evidence"],
            json!([{"w":2,"event":"revoked","seq":head+1}])
        );
    }
    Ok(())
}

#[test]
fn reopen_authority_event_uses_commit_clock_and_cut() -> Result<()> {
    let (_files, mut store, mut index, basis) = fixture(1, 1, false)?;
    let seq = store.current()?.0;
    let action_us = store.recorded_us(seq)?.unwrap();
    let original_us = store.recorded_us(store.info(basis)?.unwrap().seq)?.unwrap();
    assert!(original_us < action_us);
    let event = json!({"after_seq":seq-1,"after_ts":action_us-1,"revocation_epoch":0});
    let dir = read(&store, &index, "locate", json!({"changes_since":event}))?;
    let row = &dir["evidence"][0];
    assert_eq!(row["w"], basis);
    assert_eq!(row["event"], "authority");
    let request = json!({"changes_since":event,"cursor":dir["cursor"],"witness":basis});
    let opened = read(&store, &index, "open", request.clone())?;
    let original = &opened["evidence"][0];
    assert_eq!(original["event"], "authority");
    assert_eq!(original["seq"], seq);
    assert!(
        original["text"]
            .as_str()
            .unwrap()
            .starts_with(&format!("claim{basis} "))
    );
    for (field, value) in [("after_seq", seq), ("after_ts", action_us)] {
        let mut excluded = request.clone();
        excluded["changes_since"][field] = json!(value);
        assert!(read(&store, &index, "open", excluded).is_err());
    }
    for (field, value) in [
        ("known_at", json!(seq - 1)),
        ("witness", json!(1)),
        ("namespaces", json!(["hidden"])),
    ] {
        let mut excluded = request.clone();
        excluded[field] = value;
        assert!(read(&store, &index, "open", excluded).is_err());
    }
    let req: Request = serde_json::from_value(request)?;
    let plan = req.plan(&store, &["ok".into()].into())?;
    let pending = req.hot(&store, &plan, "open", Host::Raw)?;
    revoke(&mut store, &mut index)?;
    let mut output = Vec::new();
    assert!(pending.emit(&store, &mut output).is_err());
    assert!(output.is_empty());
    Ok(())
}

#[test]
fn missing_or_denied_batch_member_never_gets_authorized() -> Result<()> {
    let (_files, store, index, _) = fixture(1, 1, false)?;
    for request in [
        json!({"witnesses":[1,999]}),
        json!({"witnesses":[1,2],"known_at":1}),
    ] {
        let frame = read(&store, &index, "open", request.clone())?;
        let sigma = &frame["read_sigma"];
        assert_eq!(sigma["requested"], request["witnesses"]);
        assert_eq!(frame["evidence"], json!([]));
        for key in ["located", "authorized", "opened", "selected", "delivered"] {
            assert_eq!(sigma[key], json!([]), "{key}");
        }
        assert_eq!(
            sigma["missing_ranges"],
            json!([[1, 0, null], [request["witnesses"][1], 0, null]])
        );
    }
    Ok(())
}

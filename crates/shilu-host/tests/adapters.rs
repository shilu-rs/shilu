use serde_json::{Value, json};
use shilu_host::{Counts, codec, profile::tier, sessions, sync, zip};
use std::{collections::BTreeSet, process::Command};

fn python(script: &str, args: &[&str]) -> Vec<u8> {
    let o = Command::new(if cfg!(windows) { "python" } else { "python3" })
        .args(["-B", "-c", script])
        .args(args)
        .output()
        .unwrap();
    assert!(o.status.success(), "{}", String::from_utf8_lossy(&o.stderr));
    o.stdout
}
fn pyzip(name: &str, level: &str) -> Vec<u8> {
    python(
        r#"
import sys,zipfile,io
name,level=sys.argv[1:]
b=io.BytesIO()
data=(b'x'*100000 if level=='bomb' else bytes(range(255))*53 if level=='long' else b'hello, world')
with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_STORED if level=='store' else zipfile.ZIP_DEFLATED,compresslevel=0 if level=='flat' else None) as z:
 z.writestr(name,data)
sys.stdout.buffer.write(b.getvalue())
"#,
        &[name, level],
    )
}
#[test]
fn zip_stored_fixed_dynamic_and_deflate_uncompressed() {
    for l in ["store", "flat", "small", "long"] {
        let b = pyzip("conversations.json", l);
        let map = zip::entries(&b).unwrap();
        let data = &map["conversations.json"];
        if l == "long" {
            assert_eq!(*data, (0..255u8).cycle().take(53 * 255).collect::<Vec<_>>())
        } else {
            assert_eq!(data, b"hello, world")
        }
        for end in 0..b.len() {
            assert!(zip::entries(&b[..end]).is_err())
        }
    }
}
#[test]
fn malformed_archives_never_extract() {
    for name in ["../a", "C:/a", "/absolute", "a/../b", "a\\..\\b"] {
        assert!(zip::entries(&pyzip(name, "small")).is_err())
    }
    assert!(zip::entries(&pyzip("a", "bomb")).is_err());
    let b = pyzip("test", "long");
    for i in 0..b.len() {
        let mut v = b.clone();
        v[i] ^= 255;
        let _ = zip::entries(&v);
    }
    let mut b = b;
    let n = b.windows(4).position(|a| a == b"PK\x01\x02").unwrap();
    b[n + 24..n + 28].copy_from_slice(&33554433_u32.to_le_bytes());
    assert_eq!(zip::entries(&b).unwrap_err().to_string(), "oversized")
}
#[test]
fn canonical_bytes_and_python_hashes() {
    let raw = r#"["abc","中😀\n\u0001\u007f\t","\"",{"z":[true,null,1e-7,1.0],"aa":{"b":-1,"a":"\b\f"}}]"#;
    for ascii in [true, false] {
        let py = python(
            "import json,sys,hashlib; a=sys.argv[2]=='true'; b=json.dumps(json.loads(sys.argv[1]),sort_keys=not a,ensure_ascii=a,separators=(',',':')).encode(); sys.stdout.buffer.write(hashlib.sha256(b).digest()+b)",
            &[raw, &ascii.to_string()],
        );
        let rust = codec::canonical(raw, ascii).unwrap();
        assert_eq!(rust.as_bytes(), &py[32..]);
        assert_eq!(shilu_core::hash(rust), py[..32]);
    }
}
fn turns(kind: &str, r: &str, c: &mut Counts) -> Vec<Value> {
    sessions::decode(kind, "demo", r, c, &BTreeSet::new()).unwrap()
}
#[test]
fn native_ids_and_versions_match_legacy() {
    let cases = [
        ("cursor", json!({"role":"assistant","content":"中文😅\t\u{1}"})),
        ("claude-code", json!({"type":"user","uuid":"你好","message":{"content":"texte"}})),
        ("codex", json!({"type":"response_item","payload":{"type":"message","role":"user","content":"hello"}})),
        (
            "pi",
            json!({"type":"message","id":"x","parentId":null,"message":{"role":"assistant","content":"hello"}}),
        ),
        (
            "openclaw-archive",
            json!({"type":"message","id":"x","parentId":null,"message":{"role":"assistant","content":"hello"}}),
        ),
        ("hermes-export", json!({"id":"h","messages":[{"role":"assistant","content":"hello"}]})),
        ("gemini-cli", json!({"sessionId":"g","messages":[{"type":"gemini","content":"hello"}]})),
        ("copilot-cli", json!({"type":"user.message","id":123,"data":{"content":"hello"}})),
        ("deepseek-harness", json!({"type":"assistant/message","data":{"message":{"content":"hello"}}})),
    ];
    let golden: Value = serde_json::from_str(include_str!("legacy_turns.json")).unwrap();
    assert_eq!(golden.as_object().unwrap().len(), cases.len());
    for (kind, mut v) in cases {
        let s = v.to_string();
        let expected = &golden[kind];
        if std::path::Path::new("../../scripts/import_sessions.py").is_file() {
            let py = python(
                "import sys,json; sys.path.insert(0,'../../scripts'); import import_sessions as i; print(json.dumps(i.normalize(sys.argv[2],'demo',sys.argv[1])[0][0][1]))",
                &[kind, &s],
            );
            let live: Value = serde_json::from_slice(&py).unwrap();
            for k in ["source", "version", "text", "private_meta"] {
                assert_eq!(live[k], expected[k], "{kind} {k}");
            }
        }
        let rows = turns(kind, &s, &mut Counts::default());
        assert_eq!(rows.len(), 1, "{kind}");
        for k in ["source", "version", "text", "private_meta"] {
            assert_eq!(rows[0][k], expected[k], "{kind} {k}")
        }
        for flag in ["isMeta", "isCompaction", "derived", "host_injected", "synthetic", "hidden"] {
            v["metadata"] = json!({(flag):true});
            assert!(turns(kind, &v.to_string(), &mut Counts::default()).is_empty(), "{kind} {flag}")
        }
    }
}
#[test]
fn codex_mirrors_and_repeat_ordinals() {
    let a = json!({"type":"event_msg","payload":{"type":"user_message","message":"real","id":"a"}});
    let b = json!({"type":"response_item","payload":{"type":"message","role":"user","content":"real","id":"b"}});
    for (first, second) in [(&a, &b), (&b, &a)] {
        let mut c = Counts::default();
        let prev = turns("codex", &first.to_string(), &mut c);
        let rows = turns("codex", &format!("{first}\n{second}"), &mut c);
        assert_eq!(rows.len(), 1);
        assert_eq!(prev[0]["source"], rows[0]["source"]);
    }
    let v = json!({"role":"user","content":"repeat"});
    let t = turns("cursor", &format!("{v}\n{v}"), &mut Counts::default());
    assert_ne!(t[0]["source"], t[1]["source"]);
}
#[test]
fn originals_only_and_attachment_visibility() {
    let mut c = Counts::default();
    let v = json!([{"id":"A","mapping":{"one":{"message":{"author":{"role":"assistant"},"content":{"parts":["words",{"content_type":"image_asset_pointer"}]}}},"two":{"parent":"one","message":{"author":{"role":"user"},"metadata":{"hidden":true},"content":{"parts":["injection"]}}}},"current_node":"two"},{"conversations_memory":["pollution"]},{"project_memories":[]}]);
    let r = turns("chatgpt", &v.to_string(), &mut c);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["private_meta"]["actor"], "assistant");
    assert_eq!(c.external_memory, 2);
    assert_eq!(c.omitted_attachments, 1);
    let v = json!({"uuid":"B","chat_messages":[{"sender":"human","content":[{"type":"text","text":"hi"},{"type":"screenshot"},{"type":"file"},{"type":"thinking","text":"reasoning"}]}]});
    let r = turns("claude", &v.to_string(), &mut c);
    assert_eq!(r[0]["text"], "hi");
    assert_eq!(c.omitted_attachments, 3);
}
#[test]
fn rewinds_and_tree_branch() {
    let mut c = Counts::default();
    let v = json!([{"messages":[{"type":"user","id":"a","content":"A"},{"type":"model","id":"b","content":"B"}]},{"$rewindTo":"b"},{"$patch":{"updates":[{"id":"a","content":"C"}]}}]);
    let r = turns("gemini-cli", &v.to_string(), &mut c);
    assert_eq!(r.len(), 1);
    assert_eq!(r[0]["text"], "C");
    let msg = |id: &str, p: Option<&str>| json!({"type":"message","id":id,"parentId":p,"message":{"role":"user","content":id}});
    let v = json!([msg("one", None), msg("two", Some("one")), msg("three", Some("one"))]);
    let r = turns("pi", &v.to_string(), &mut c);
    assert_eq!(r.len(), 2);
    assert_eq!(r[1]["text"], "three");
}
#[test]
fn obsidian_hash_and_case() {
    let s = "---\ntags: [A, B]\n---\nDecision: 中🌍\nPreference: green\n[[A|link]]";
    let expected = "ea286342c0bfb7a626c2419b5c5bc6eef5b7dc517c7a8f52d18b22973eb9423a";
    let note = sync::note("p", s, true);
    assert_eq!(note["version"], expected);
    assert_eq!(note["text"], "Decision: 中🌍\nPreference: green\n[[A|link]]");
    if std::path::Path::new("../../scripts/shilu_watch.py").is_file() {
        let py = python(
            "import sys;sys.path.insert(0,'../../scripts');import shilu_watch as w; print(w.obsidian_record(w._Snapshot('p',sys.argv[1]))['version'])",
            &[s],
        );
        assert_eq!(String::from_utf8(py).unwrap().trim(), expected);
    }
    let row = sync::note("p", "decision: first\nDECISION：second\nPreference: third", true);
    assert_eq!(row["private_meta"]["decisions"], json!(["first", "second"]));
    assert_eq!(row["private_meta"]["preferences"], json!(["third"]));
}
#[test]
fn dates_and_profile() {
    assert_eq!(codec::micros("2024-02-29T10:00:00.123+08:00"), Some(1709172000123000));
    assert_eq!(codec::utc(1709172000), "2024-02-29T02:00:00Z");
    assert_eq!(tier(8, 100, 12, true, 30, 30), "light_text");
    assert_eq!(tier(32, 100, 12, true, 0, 0), "light_text");
    assert_eq!(tier(16, 100, 0, false, 4, 3), "standard_docs");
    assert_eq!(tier(24, 100, 0, true, 15, 10), "visual_multimodal");
    assert_eq!(tier(16, 100, 8, false, 15, 10), "visual_multimodal");
    assert_eq!(tier(64, 1, 24, true, 15, 10), "standard_docs");
}

#[test]
fn native_schedules_quote_commands_and_retain_battery_settings() {
    use shilu_host::schedule;
    let args = ["path & name/实录", "--db", "50% O'Brien.db", "--trust", "t", "sync"];
    let plist = schedule::plist("com.shilu.test", &args);
    let parsed: Value = serde_json::from_slice(&python(
        "import sys,plistlib,json;print(json.dumps(plistlib.loads(sys.argv[1].encode())))",
        &[&plist],
    ))
    .unwrap();
    assert_eq!(parsed["ProgramArguments"], json!(args));
    assert_eq!(parsed["StartInterval"], 900);
    let unit = schedule::service(&args);
    assert!(unit.contains("ExecStart=:"));
    assert!(unit.contains("50%% O'Brien.db"));
    let win = schedule::task_xml(&args);
    python("import sys,xml.etree.ElementTree as t; t.fromstring(sys.argv[1])", &[&win]);
    for flag in [
        "-NonInteractive",
        "-WindowStyle Hidden",
        "DisallowStartIfOnBatteries>false",
        "StopIfGoingOnBatteries>false",
        "O''Brien.db",
        "path &amp; name",
    ] {
        assert!(win.contains(flag))
    }
}
#[test]
fn timestamps_are_zoned_and_bounded() {
    for bad in [
        "2024-19-12T11:59:00Z",
        "2024-05-01T01:01:00",
        "2024+05+01+01:01:00Z",
        "2024-02-30T00:00:00Z",
        "123456789012",
    ] {
        assert!(codec::micros(bad).is_none())
    }
    assert_eq!(codec::micros("1700000000.01"), Some(1700000000010000));
    assert_eq!(codec::micros("1700000000010"), Some(1700000000010000));
}

#[test]
fn redaction_keeps_surrounding_evidence_and_identity() {
    for (s, expected) in [
        (
            "before <PRIVATE scope='x'>nested <private>text</private> inside</PRIVATE> after",
            "before [private content removed] after",
        ),
        ("left api_key='test' right", "left [credential masked] right"),
        (
            "one Bearer abcd; two cookie=\"first\nsecond\", end",
            "one [credential masked]; two [credential masked], end",
        ),
    ] {
        assert_eq!(sessions::clean(s), expected);
        if std::path::Path::new("../../scripts/import_sessions.py").is_file() {
            let py = python(
                "import sys;sys.path.insert(0,'../../scripts');import import_sessions as i;sys.stdout.write(i.clean_text(sys.argv[1]))",
                &[s],
            );
            assert_eq!(expected.as_bytes(), py);
        }
    }
}

#[test]
fn chatgpt_rename_changes_version_and_selective_zip_skips_assets() {
    let mut c = Counts::default();
    let v1 = json!([{"id":"r1","title":"Old Title","mapping":{"n1":{"message":{"author":{"role":"user"},"content":{"parts":["same body"]}}}},"current_node":"n1"}]);
    let v2 = json!([{"id":"r1","title":"New Title","mapping":{"n1":{"message":{"author":{"role":"user"},"content":{"parts":["same body"]}}}},"current_node":"n1"}]);
    let r1 = turns("chatgpt", &v1.to_string(), &mut c);
    let r2 = turns("chatgpt", &v2.to_string(), &mut c);
    assert_eq!(r1[0]["source"], r2[0]["source"]);
    assert_ne!(r1[0]["version"], r2[0]["version"]);
    assert_eq!(r1[0]["auto_parent"], true);
    let b = python(
        r#"
import sys,zipfile,io
b=io.BytesIO()
with zipfile.ZipFile(b,'w',compression=zipfile.ZIP_DEFLATED) as z:
 z.writestr('conversations.json', b'[{"id":"z"}]')
 z.writestr('dalle/pic.webp', b'A'*100000)
sys.stdout.buffer.write(b.getvalue())
"#,
        &[],
    );
    let (files, skipped) = zip::entries_matching(&b, |n| n == "conversations.json").unwrap();
    assert_eq!(files.len(), 1);
    assert_eq!(skipped, vec!["dalle/pic.webp".to_string()]);
    assert_eq!(codec::utc(-3661), "1969-12-31T22:58:59Z");
}

#[test]
fn antigravity_snapshot_context() {
    let raw = r#"{"type":"session_meta","payload":{"cwd":"/project","gitBranch":"dev"}}
{"id":"a","role":"user","text":"hello"}
{"id":"b","role":"assistant","text":"answer"}
{"id":"c","role":"system","text":"hidden"}"#;
    let rows = sessions::decode("antigravity", "x", raw, &mut Counts::default(), &BTreeSet::new()).unwrap();
    assert_eq!(rows.len(), 2);
    assert_eq!(rows[0]["private_meta"]["cwd"], "/project");
    assert_eq!(rows[1]["private_meta"]["gitBranch"], "dev");
    assert_ne!(rows[0]["source"], rows[1]["source"]);
}

#[test]
fn chatgpt_discloses_omitted_side_branches_vs_single_branch_export() {
    // 1. Export containing a discarded side branch (`n2_alt`) not on `current_node` (`n2_main`).
    let branched = json!([{
        "id": "conv-branch",
        "title": "Branched",
        "current_node": "n2_main",
        "mapping": {
            "n1": {"parent": null, "message": {"author": {"role": "user"}, "content": {"parts": ["question"]}}},
            "n2_main": {"parent": "n1", "message": {"author": {"role": "assistant"}, "content": {"parts": ["selected answer"]}}},
            "n2_alt": {"parent": "n1", "message": {"author": {"role": "assistant"}, "content": {"parts": ["discarded draft"]}}}
        }
    }]);
    let mut c_branch = Counts::default();
    let rows_branch = turns("chatgpt", &branched.to_string(), &mut c_branch);
    assert_eq!(rows_branch.len(), 2);
    assert!(!rows_branch.iter().any(|r| r["text"] == "discarded draft"));
    assert_eq!(c_branch.chatgpt_omitted_branch_nodes, 1);
    assert_eq!(c_branch.chatgpt_conversations_with_omitted_branches, 1);
    assert_eq!(c_branch.chatgpt_single_branch_conversations, 0);

    // 2. Linear / single-branch export (no omitted branches present in export).
    let linear = json!([{
        "id": "conv-linear",
        "title": "Linear",
        "current_node": "n2",
        "mapping": {
            "n1": {"parent": null, "message": {"author": {"role": "user"}, "content": {"parts": ["hello"]}}},
            "n2": {"parent": "n1", "message": {"author": {"role": "assistant"}, "content": {"parts": ["world"]}}}
        }
    }]);
    let mut c_linear = Counts::default();
    let rows_linear = turns("chatgpt", &linear.to_string(), &mut c_linear);
    assert_eq!(rows_linear.len(), 2);
    assert_eq!(c_linear.chatgpt_omitted_branch_nodes, 0);
    assert_eq!(c_linear.chatgpt_conversations_with_omitted_branches, 0);
    assert_eq!(c_linear.chatgpt_single_branch_conversations, 1);

    // 3. Invalid/missing current_node on a multi-leaf export MUST NOT guess newest leaf (skips & marks invalid_selection).
    let ambiguous = json!([{
        "id": "conv-ambig",
        "current_node": "missing_id",
        "mapping": {
            "n1": {"parent": null, "message": {"author": {"role": "user"}, "create_time": 1.0, "content": {"parts": ["q"]}}},
            "n2_old": {"parent": "n1", "message": {"author": {"role": "assistant"}, "create_time": 2.0, "content": {"parts": ["old"]}}},
            "n2_new_draft": {"parent": "n1", "message": {"author": {"role": "assistant"}, "create_time": 9.0, "content": {"parts": ["newer discarded draft"]}}}
        }
    }]);
    let mut c_ambig = Counts::default();
    let rows_ambig = turns("chatgpt", &ambiguous.to_string(), &mut c_ambig);
    assert!(rows_ambig.is_empty());
    assert_eq!(c_ambig.chatgpt_invalid_selection, 1);
    assert_eq!(c_ambig.chatgpt_single_branch_conversations, 0);

    // 4. Dangling parent pointer skips conversation and counts invalid_selection.
    let dangling = json!([{
        "id": "conv-dangle",
        "current_node": "n2",
        "mapping": {
            "n2": {"parent": "nonexistent", "message": {"author": {"role": "assistant"}, "content": {"parts": ["partial"]}}}
        }
    }]);
    let mut c_dangle = Counts::default();
    assert!(turns("chatgpt", &dangling.to_string(), &mut c_dangle).is_empty());
    assert_eq!(c_dangle.chatgpt_invalid_selection, 1);

    // 5. Off-path user message containing only injected wrapper (stripped empty) does NOT count as omitted visible branch.
    let wrapper_only = json!([{
        "id": "conv-wrap",
        "current_node": "n2",
        "mapping": {
            "n1": {"parent": null, "message": {"author": {"role": "user"}, "content": {"parts": ["real"]}}},
            "n2": {"parent": "n1", "message": {"author": {"role": "assistant"}, "content": {"parts": ["reply"]}}},
            "n_wrap": {"parent": "n1", "message": {"author": {"role": "user"}, "content": {"parts": ["<system-reminder>injected</system-reminder>"]}}}
        }
    }]);
    let mut c_wrap = Counts::default();
    assert_eq!(turns("chatgpt", &wrapper_only.to_string(), &mut c_wrap).len(), 2);
    assert_eq!(c_wrap.chatgpt_omitted_branch_nodes, 0);
    assert_eq!(c_wrap.chatgpt_single_branch_conversations, 1);
}

#[test]
fn gemini_patch_order_rewind_replace_and_duplicate_ids() {
    let raw = json!([
        {"messages":[{"id":"a","type":"user","content":"first"},
            {"id":"b","type":"user","content":"removed"},
            {"id":"a","type":"user","content":"second"},
            {"id":"c","type":"user","content":"hidden"}]},
        {"$patch":{"removeIds":["b"],"updates":[{"id":"a","content":"patched"},
            {"id":"c","content":"private","hidden":true}],"orderIds":["a"]}},
        {"type":"user","id":"a","content":"replacement"},
        {"type":"user","id":"x","content":"cut"},
        {"$rewindTo":"x"},
        {"$set":{"type":"user","id":"x","content":"tail"}},
        {"type":"user","id":"a","hidden":true,"content":"ignore"}
    ]);
    let rows = turns("gemini-cli", &raw.to_string(), &mut Counts::default());
    assert_eq!(
        rows.iter().map(|r| r["text"].as_str().unwrap()).collect::<Vec<_>>(),
        ["replacement", "patched", "tail"]
    );
}

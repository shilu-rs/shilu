fn cli(root: &std::path::Path) -> std::process::Command {
    let mut cmd = std::process::Command::new(env!("CARGO_BIN_EXE_shilu"));
    cmd.current_dir(root).args([
        "--db",
        "canonical.db",
        "--trust",
        "trust",
        "--allow",
        "file,clip,fixture",
    ]);
    cmd
}
fn call(root: &std::path::Path, args: &[&str]) -> Result<Vec<u8>> {
    let out = cli(root).args(args).output()?;
    ensure!(
        out.status.success(),
        "CLI error {}",
        String::from_utf8_lossy(&out.stderr)
    );
    ensure!(out.stdout.len() <= 6000);
    Ok(out.stdout)
}
fn mcp(r: &std::path::Path, lines: &[Value], write: bool) -> Result<Vec<(Value, usize)>> {
    use std::io::Write;
    use std::process::Stdio;
    let mut cmd = cli(r);
    cmd.args(["serve", "--stdio", "--mcp-structured"]);
    if write {
        cmd.arg("--allow-write");
    }
    let mut child = cmd.stdin(Stdio::piped()).stdout(Stdio::piped()).spawn()?;
    let mut pipe = child.stdin.take().unwrap();
    for line in lines {
        writeln!(pipe, "{line}")?
    }
    drop(pipe);
    let out = child.wait_with_output()?;
    ensure!(out.status.success());
    let mut values = vec![];
    for b in out.stdout.split_inclusive(|&x| x == b'\n') {
        ensure!(b.len() <= 6000);
        values.push((serde_json::from_slice(b)?, b.len()));
    }
    ensure!(values.len() == lines.len());
    Ok(values)
}
fn tool(name: &str, args: &Value) -> Value {
    json!({"jsonrpc":"2.0","method":"tools/call","id":1,"params":{"name":name,"arguments":args}})
}
#[test]
#[ignore]
fn gate05() -> Result<()> {
    let r = root();
    let fx = fixture(&r)?;
    let root = r.join("notes");
    fs::create_dir_all(root.join("sub"))?;
    let mut tests = vec![];
    let notes = [
        "M2A093XZ",
        "鲲鹏七号",
        "混合Moon82轨道",
        "Alpha中文M2",
        "CaféM2Probe",
        "甲辰星海",
        "M2denseCODE",
        "Wave777边界",
        "Tag4818",
        "首发M2v7",
        "明灯测算",
        "M2clipcase",
    ];
    for (j, note) in notes.iter().enumerate() {
        let path = if j % 2 == 0 {
            root.join(format!("{j}.md"))
        } else {
            root.join(format!("sub/{j}.txt"))
        };
        fs::write(
            path,
            format!("# {note}\n影子验证 unionM2{}", "猫".repeat(15)),
        )?;
        for op in ["locate", "collect"] {
            tests.push((op, json!({"query":note}), "hit"));
        }
    }
    call(&r, &["import", "--dir", "notes"])?;
    fs::write(r.join("one.md"), "单文件oneM2 unique")?;
    call(&r, &["import", "one.md"])?;
    call(&r, &["clip", "剪贴clipM2 unionM2"])?;
    // Seed hidden records separately. The reader under test has no grant
    // to create these fixtures via clip.
    {
        let mut store = Store::open(&r.join("canonical.db"), &r.join("trust"), true)?;
        for n in 0..6 {
            let text = format!("剪贴clipM2 {n}");
            store.commit_revision(
                &SourceRevision::text("forbidden", text.as_bytes(), "1", &text),
                hash(&text),
            )?;
        }
    }
    let listing = json!({"jsonrpc":"2.0","method":"tools/list","id":2});
    let write = json!({"subject":"test","key":"mcp","scope":"owner","witness":fx["w"][2]});
    let requests = [listing, tool("remember", &write)];
    let off = mcp(&r, &requests, false)?;
    let on = mcp(&r, &requests, true)?;
    ensure!(
        off[0].0["result"]["tools"].as_array().unwrap().len() == 4 && off[1].0["error"].is_object()
    );
    ensure!(
        on[0].0["result"]["tools"].as_array().unwrap().len() == 5
            && on[1].0["result"]["structuredContent"]["action"].is_number()
    );
    for word in ["oneM2", "clipM2"] {
        for op in ["locate", "collect"] {
            tests.push((op, json!({"query":word}), "hit"))
        }
    }
    tests.extend([
        ("locate",json!({"query":"unionM2","namespaces":["file","clip"],"external_coverage":"gap: 采集缺页"}),"budget"),
        ("collect",json!({"query":"unionM2","namespaces":["clip","forbidden"]}),"hit"),
        ("collect",json!({"query":"unionM2","namespaces":["forbidden"]}),"blocked"),
        ("open",json!({"witness":fx["w"][1]}),"blocked"),
        ("open",json!({"witness":fx["w"][6],"offset":4000,"length":1024}),"hit"),
        ("open",json!({"witness":fx["w"][6],"length":6000}),"budget"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"conflict"}),"conflict"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"conflict","budget":1100}),"compact"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"conflict","budget":640}),"budget"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"mcp"}),"hit"),
        ("resolve",json!({"subject":"test","scope":"owner","key":"replace"}),"unknown"),
        ("locate",json!({"query":"unionM2","cursor":"stale"}),"blocked"),
        ("locate",json!({"query":"nonexistentM2zzz"}),"none"),
        ("collect",json!({"query":"..."}),"weak")
    ]);
    let db = r.join("canonical.db");
    let s = Store::open(&db, &r.join("trust"), false)?;
    let i = Index::open(&location(&db))?;
    let mut peak = 0;
    let mut matched = 0;
    let mut frames = Wire::default();
    for (op, args, expected) in &tests {
        let rust = api(&s, &i, op, args.clone(), &permits())?;
        let cli: Value = serde_json::from_slice(&call(&r, &[op, "--json", &args.to_string()])?)?;
        let m = mcp(&r, &[tool(op, args)], false)?;
        peak = peak.max(m[0].1);
        ensure!(
            rust == cli && rust == m[0].0["result"]["structuredContent"],
            "host mismatch {matched}"
        );
        let ev = rust["evidence"].as_array().unwrap();
        ensure!(
            ev.len() <= 3
                && ev
                    .iter()
                    .all(|e| e["namespace"] != "forbidden" && e["w"] != fx["w"][1])
        );
        if let Some(water) = args.get("external_coverage") {
            ensure!(rust["external_coverage"] == *water)
        }
        match *expected {
            "hit" => ensure!(!ev.is_empty(), "missing {matched}"),
            "budget" => {
                ensure!(rust["reason"] == "budget_truncated" && (*op != "resolve" || ev.is_empty()))
            }
            "blocked" => {
                ensure!(rust["reason"] == "blocked_by_policy_or_conflict" && ev.is_empty())
            }
            "unknown" => ensure!(rust["unknown_after_erasure"] == true && ev.is_empty()),
            "compact" => ensure!(
                ev.len() == 2
                    && rust["conflict"] == true
                    && ev
                        .iter()
                        .all(|e| e["action"].is_number() && e["text"] == "")
            ),
            "conflict" => ensure!(ev.len() == 2 && rust["conflict"] == true),
            "weak" => ensure!(rust["reason"] == "weak_relevance"),
            "none" => ensure!(rust["reason"] == "no_evidence"),
            _ => unreachable!(),
        }
        frames.bytes(&serde_json::to_vec(&rust)?);
        matched += 1;
    }
    save(
        &r,
        "gate-05-host-parity",
        json!({"identical_triples":matched,"cases":tests.len(),"hosts":["Rust","CLI","MCP"],"frame_digest":hex::encode(frames.digest()),"peak_mcp_frame":peak,"dir_notes":notes.len(),"dir_hits_each":notes.len(),"single_import_clip_hits":4,"illegal_disclosures":0,"read_tools":4,"opt_in_tools":5}),
    )
}

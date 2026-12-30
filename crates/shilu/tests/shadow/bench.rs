#[test]
#[ignore]
fn gate01() -> Result<()> {
    let r = root();
    let db = r.join("canonical.db");
    let trust = r.join("trust");
    let dir = location(&db);
    let mut s = Store::open(&db, &trust, true)?;
    let fx = fixture(&r)?;
    let prior_erased = s.verify()?.erased;
    let w = fx["w"][1].as_i64().unwrap();
    let u = s.info(w)?.unwrap().u;
    let mut i = Index::open(&dir)?;
    modalities(&dir, &s)?;
    let p = s.prepare(s.logical_record(u)?)?;
    let digest = p.plan().digest();
    s.revoke_with(p, digest, &mut Managed::new(&mut i, None)?)?;
    i.sync(&s)?;
    modalities(&dir, &s)?;
    let before = summary(&s, &i)?;
    drop((i, s));
    fs::remove_dir_all(&dir)?;
    ensure!(!dir.exists());
    let s = Store::open(&db, &trust, false)?;
    let mut i = Index::open(&dir)?;
    i.rebuild(&s)?;
    modalities(&dir, &s)?;
    let after = summary(&s, &i)?;
    ensure!(before == after && s.info(w)?.is_none());
    ensure!(s.verify()?.erased == prior_erased + 1);
    let part = api(
        &s,
        &i,
        "open",
        json!({"witness":fx["w"][6],"offset":4000,"length":1024}),
        &permits(),
    )?;
    ensure!(
        part["pieces"] == 2
            && part["body_bytes_decrypted"] == 8192
            && part["evidence"][0]["range_sha256"] != part["evidence"][0]["quote_sha256"]
    );
    save(
        &r,
        "gate-01-rebuild",
        json!({"before":before,"after":after,"authority_actions":fx["actions"],"loss":0,"revivals":0,"unknown_after_erasure":true,"range":{"parent_bytes":2097152,"requested":1024,"pieces":part["pieces"],"body":part["body_bytes_decrypted"],"metadata":part["metadata_bytes_decrypted"]}}),
    )
}

fn percentile(xs: &[u128], percent: usize) -> u128 {
    let mut xs = xs.to_vec();
    xs.sort_unstable();
    xs[(xs.len() * percent).div_ceil(100) - 1]
}
fn clocked(s: &Store, i: &Index, q: &Value, g: &BTreeSet<String>) -> Result<(u128, Value)> {
    let t = std::time::Instant::now();
    let b = api(s, i, "resolve", q.clone(), g)?;
    Ok((t.elapsed().as_micros(), b))
}
#[test]
#[ignore]
fn gate03() -> Result<()> {
    use std::time::Instant;
    let r = root();
    let db = r.join("canonical.db");
    let trust = r.join("trust");
    let dir = location(&db);
    let sql = ro(&dir.join("read.db"))?;
    let (hot,frequency):(Hash,usize)=sql.query_row("SELECT subject,count(*) FROM subject_witness WHERE s=1 GROUP BY subject ORDER BY count(*) DESC,subject LIMIT 1",[],|r|Ok((r.get(0)?,r.get(1)?)))?;
    let mut grants = permits();
    for ns in ro(&db)?
        .prepare("SELECT DISTINCT namespace FROM revision WHERE s=1")?
        .query_map([], |r| r.get::<_, String>(0))?
    {
        grants.insert(ns?);
    }
    let qs = [
        (
            "real_ciphertext",
            json!({"subject":"test","scope":"owner","key":"real"}),
        ),
        (
            "exact",
            json!({"subject":"test","scope":"owner","key":"active"}),
        ),
        ("ambiguous", json!({"alias":"ambiguous"})),
        (
            "historical",
            json!({"subject":"test","scope":"owner","key":"replace","known_at":fixture(&r)?["historical"],"valid_at":101}),
        ),
        (
            "valid_time",
            json!({"subject":"test","scope":"owner","key":"replace","valid_at":99}),
        ),
        (
            "conflict",
            json!({"subject":"test","scope":"owner","key":"conflict"}),
        ),
        ("frequent", json!({"subject_tag":hex::encode(hot)})),
    ];
    let mut plans = vec![];
    for sqltext in [
        SLICE,
        MEMBERS,
        SUPPORT,
        "SELECT * FROM actions WHERE scope=? AND subject=? AND key=? AND s<=?",
        "SELECT plain_len,ciphertext FROM piece WHERE u=? AND pos=? AND codec=1",
        "SELECT * FROM witness WHERE w=?",
        "SELECT * FROM unit_key WHERE u=?",
    ] {
        let conn = if sqltext.contains("piece")
            || sqltext.contains("FROM witness")
            || sqltext.contains("unit_key")
        {
            ro(&db)?
        } else {
            ro(&dir.join("read.db"))?
        };
        let mut st = conn.prepare(&format!("EXPLAIN QUERY PLAN {sqltext}"))?;
        let n = st.parameter_count();
        for x in st.query_map(rusqlite::params_from_iter(vec![0; n]), |r| {
            r.get::<_, String>(3)
        })? {
            let x = x?;
            ensure!(!x.contains("SCAN "));
            plans.push(x)
        }
    }
    let mut cold = vec![];
    for (_, q) in &qs {
        let t = Instant::now();
        let s = Store::open(&db, &trust, false)?;
        let i = Index::open(&dir)?;
        api(&s, &i, "resolve", q.clone(), &grants)?;
        cold.push(t.elapsed().as_micros());
    }
    let s = Store::open(&db, &trust, false)?;
    let i = Index::open(&dir)?;
    let mut cases = json!({});
    for (name, q) in &qs {
        let mut times = vec![];
        for _ in 0..50 {
            times.push(clocked(&s, &i, q, &grants)?.0)
        }
        let (_, b) = clocked(&s, &i, q, &grants)?;
        let n = b["evidence"].as_array().unwrap().len();
        match *name {
            "ambiguous" => ensure!(n == 0 && b["reason"] == "blocked_by_policy_or_conflict"),
            "conflict" => ensure!(n == 2 && b["conflict"] == true),
            "historical" | "valid_time" => {
                ensure!(n == 1 && b["evidence"][0]["text"] == "archived old")
            }
            "real_ciphertext" => ensure!(n == 1 && b["evidence"][0]["w"] == fixture(&r)?["real"]),
            _ => ensure!(n > 0, "case {name}"),
        }
        let p95 = percentile(&times, 95);
        ensure!(p95 < 100000);
        cases[*name] = json!({"samples":times.len(),"p95_us":p95,"body":b["body_bytes_decrypted"],"metadata":b["metadata_bytes_decrypted"],"evidence":n});
    }
    let mut readers = json!({});
    for n in [1, 2, 4] {
        let barrier = std::sync::Barrier::new(n);
        let times = std::thread::scope(|scope| -> Result<Vec<u128>> {
            let mut threads = vec![];
            for _ in 0..n {
                threads.push(scope.spawn(|| -> Result<Vec<u128>> {
                    let s = Store::open(&db, &trust, false)?;
                    let i = Index::open(&dir)?;
                    barrier.wait();
                    let mut times = vec![];
                    for _ in 0..20 {
                        for (_, q) in &qs {
                            times.push(clocked(&s, &i, q, &grants)?.0)
                        }
                    }
                    Ok(times)
                }));
            }
            let mut pooled = vec![];
            for t in threads {
                pooled.extend(t.join().unwrap()?);
            }
            Ok(pooled)
        })?;
        ensure!(percentile(&times, 95) < 100000);
        readers[n.to_string()] = json!({"samples":times.len(),"p50_us":percentile(&times,50),"p95_us":percentile(&times,95),"max_us":times.iter().max()});
    }
    save(
        &r,
        "gate-03-resolve",
        json!({"cases":cases,"connection_cold_us":cold,"connection_cold_p95_us":percentile(&cold,95),"readers":readers,"counts":i.counts()?,"plans":plans,"real_subject_frequency":frequency}),
    )
}

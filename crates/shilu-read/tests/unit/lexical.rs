use super::*;

#[test]
fn batched_coverage_matches_point_probes_on_sparse_scoped_ids() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(TABLES)?;
    let high = Id::MAX - 10;
    for (w, text) in [
        (1, "北辰 launch"),
        (3, "launch 北辰"),
        (4, "北辰 launch"), // outside the pool, inside its rowid range
        (5, "launches launches"),
        (7, "北辰 重复 北辰"),
        (high, "北辰 launch"),
    ] {
        db.execute(
            "INSERT INTO surface(rowid,tokens) VALUES(?,?)",
            params![w, tokenize(text)],
        )?;
        db.execute(
            "INSERT INTO terms(rowid,tokens) VALUES(?,?)",
            params![w, tokenize(text)],
        )?;
    }
    let mut point =
        db.prepare("SELECT EXISTS(SELECT 1 FROM terms WHERE rowid=? AND terms MATCH ?)")?;
    for text in [
        "北辰 launch",
        "北辰",
        "launch",
        "北辰 北辰",
        "launching 北辰",
    ] {
        let q = Query::parse(text).unwrap();
        let mut actual = vec![(high, 1.0), (7, 1.5), (5, 1.5), (3, 1.0), (1, 1.0)];
        let mut expected = actual.clone();
        for (w, score) in &mut expected {
            let mut matched = |t: &str| point.query_row(params![*w, t], |r| r.get::<_, bool>(0));
            let (mut count, mut scripts) = (0, 0);
            for t in &q.terms {
                if matched(t)? {
                    count += 1;
                    scripts |= if cjk(&t[1..]) { 1 } else { 2 };
                }
            }
            if scripts == 3 {
                *score *= 2.0;
            }
            let fraction = count as f64 / q.terms.len() as f64;
            let exact: bool = db.query_row(
                "SELECT EXISTS(SELECT 1 FROM surface WHERE rowid=? AND surface MATCH ?)",
                params![*w, q.exact],
                |r| r.get(0),
            )?;
            let factor = 1.0 + 0.7 * fraction;
            *score *= factor;
            if exact {
                *score *= if q.short { 2.5 } else { 1.0 + 1.0 / factor };
            }
        }
        rerank(&db, &q, &mut actual)?;
        expected.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
        assert_eq!(actual, expected, "{text}");
    }
    Ok(())
}

#[test]
fn presence_scans_one_posting_list_per_clause() -> Result<()> {
    let db = Connection::open_in_memory()?;
    db.execute_batch(TABLES)?;
    let mut plan = db.prepare(&format!("EXPLAIN QUERY PLAN {PRESENCE}"))?;
    let steps = plan
        .query_map(params!["launch", 1, 5, "[1,3,5]"], |row| {
            row.get::<_, String>(3)
        })?
        .collect::<rusqlite::Result<Vec<_>>>()?;
    // With a bare rowid IN, SQLite restarts FTS5 at each equality constraint (=M1).
    let fts = steps
        .iter()
        .find(|s| s.contains("terms VIRTUAL TABLE"))
        .unwrap();
    assert!(fts.contains("M1") && !fts.contains('='), "{steps:?}");
    Ok(())
}

#[test]
fn structural_phrases_are_bounded_and_retain_stop_words_and_zeroes() {
    assert_eq!(
        code_phrases("查D-00000000-01、v0.3.59，AB-120X"),
        [r#""D 00000000 01""#, r#""v0 3 59""#]
    );
    assert!(code_phrases("2026-12-28 high-quality 59 1.23 ACME  --1").is_empty());
    assert_eq!(code_phrases("SKU-004-XL SKU-004-XL"), [r#""SKU 004 XL""#]);
}

#[test]
fn fusion_rewards_consensus_and_preserves_single_channel_rank() {
    assert_eq!(
        super::fuse_channels(&[vec![4, 3], vec![2, 3]]),
        vec![3, 2, 4]
    );
    assert_eq!(super::fuse_channels(&[vec![8, 5], vec![]]), vec![8, 5]);
}

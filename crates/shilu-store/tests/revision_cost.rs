//! Compare the same fixture across releases with --release -- --nocapture.
use anyhow::Result;
use shilu_core::{SourceRevision, hash};
use shilu_store::Store;
use std::{fs, time::Instant};

#[test]
fn same_batch_erased_overlay_and_point_reads() -> Result<()> {
    for n in [1000, 2000] {
        let dir = std::env::temp_dir().join(format!("revision-cost-{}-{n}", std::process::id()));
        fs::create_dir(&dir)?;
        let mut s = Store::init(&dir.join("db"), &dir.join("trust"), [0; 32])?;
        s.append_bulk(hash("key"), hash("request"), |writer| {
            for i in 0..n {
                let name = format!("source{i}");
                writer.commit_revision(&SourceRevision::text(
                    "file",
                    name.as_bytes(),
                    "v1",
                    "bench",
                ))?;
            }
            Ok(())
        })?;
        let sources = s.revisions_at_batch(&["file"].into(), 1)?;
        let keys = sources.keys().cloned().collect();
        assert_eq!(sources.len(), n);
        for erased in [false, true] {
            if erased {
                let plan = s.prepare(s.logical_record(1)?)?;
                let digest = plan.plan().digest();
                s.revoke(plan, digest)?;
            }
            let mut samples = vec![];
            for _ in 0..3 {
                let start = Instant::now();
                let rows = s.erased_revisions_for(&keys)?;
                let overlay = start.elapsed();
                assert_eq!(rows.len(), usize::from(erased));
                let start = Instant::now();
                for ((ns, tag), (r, _)) in &sources {
                    assert_eq!(s.revision_at(ns, tag, 1)?, Some((*r, !erased || *r != 1)));
                }
                samples.push((overlay.as_micros(), start.elapsed().as_micros()));
            }
            eprintln!("{n} revisions erased={erased} (overlay us, point reads us) {samples:?}");
        }
        drop(s);
        fs::remove_dir_all(dir)?;
    }
    Ok(())
}

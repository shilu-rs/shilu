use super::*;
use std::fs;

#[test]
fn signed_multi_batch_recovers_partial_waterline_without_accepting_divergence() -> Result<()> {
    let root = std::env::temp_dir().join(format!("shilu-append-{}", std::process::id()));
    fs::create_dir(&root)?;
    let (db, trust) = (root.join("canonical.db"), root.join("trust"));
    let mut store = Store::init(&db, &trust, [0; 32])?;
    let cp = trust.join("checkpoint");
    let waterline = trust.join("waterline");
    let before = fs::read(&cp)?;
    let rows = ["a", "b", "c"].map(|k| {
        (
            hash(k),
            SourceRevision::text("file", k.as_bytes(), "1", "content"),
        )
    });
    store.commit_keyed_revisions(&rows)?;
    let expected = store.verify()?;
    let signed = fs::read(&cp)?;
    let all = fs::read(&waterline)?;
    let pins = all[32..96].as_chunks::<32>().0;
    let h = stored_head(&store.db, &store.trust)?;
    fs::write(&cp, before)?;
    store.trust.stage_append(&h, &signed, pins)?;
    drop(store);
    fs::write(trust.join("next"), &signed[..5])?;
    let mut partial = all[..73].to_vec();
    partial[72] ^= 1;
    fs::write(&waterline, &partial)?;
    assert!(Store::recover(&db, &trust, &mut Empty).is_err());
    fs::write(&waterline, &all[..73])?;
    assert!(Store::open(&db, &trust, false).is_err());
    assert!(Store::recover(&db, &trust, &mut Empty)?);
    assert!(!Store::recover(&db, &trust, &mut Empty)?);
    let verified = Store::open(&db, &trust, false)?.verify()?;
    assert_eq!(
        (verified.root, verified.content_root),
        (expected.root, expected.content_root)
    );
    assert_eq!(fs::read(&waterline)?, all);
    fs::remove_dir_all(root)?;
    Ok(())
}

use super::*;

#[test]
fn stable_local_mark_skips_bytes_and_same_size_overwrite_rehashes() -> Result<()> {
    let path = std::env::temp_dir().join(format!("watch-file-{}.md", std::process::id()));
    fs::write(&path, b"alpha")?;
    let meta = path.symlink_metadata()?;
    let (raw, prior) = read(&path, &meta, None)?;
    assert_eq!(raw, b"alpha");
    let mut future = prior.clone();
    future["mtime_ns"] = json!(0);
    assert_eq!(read(&path, &meta, Some(&future))?.0, b"alpha");
    std::thread::sleep(std::time::Duration::from_millis(1050));
    let (bytes, again) = read(&path, &meta, Some(&prior))?;
    assert_eq!(again, prior);
    if local(&fs::File::open(&path)?)
        && ["ctime_ns", "mtime_ns"].iter().all(|k| prior[k].as_u64().is_some_and(|n| n % 1_000_000_000 != 0))
    {
        assert!(bytes.is_empty());
    }
    fs::write(&path, b"bravo")?;
    fs::File::options().write(true).open(&path)?.set_modified(meta.modified()?)?;
    let (bytes, updated) = read(&path, &path.symlink_metadata()?, Some(&prior))?;
    assert_eq!(bytes, b"bravo");
    assert_ne!(prior["sha256"], updated["sha256"]);
    fs::remove_file(path)?;
    Ok(())
}

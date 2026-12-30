use super::*;
#[test]
fn utf8_spans_and_metadata() -> Result<()> {
    let mut row = json!({"namespace":"x","source":"y","text":format!("{}界Rust","a".repeat(4095)),
            "logical":"one","family":"chat","observed_us":11,"occurred_from":5,"occurred_to":9,
            "bindings":[{"subject":"甲","role":3,"grade":4,"valid_from":1,"valid_to":2},{"subject":"乙"}],
            "private_meta":{"flag":true}});
    let (_, r) = serde_json::from_value::<Record>(row.clone())?.revision()?;
    let unit = &r.units[0];
    assert_eq!(unit.logical, b"one");
    assert_eq!(unit.family, b"chat");
    assert_eq!(unit.private, br#"{"flag":true}"#);
    assert_eq!(unit.witnesses.len(), 2);
    assert_eq!(unit.witnesses[0].span, 0..4095);
    assert_eq!(&r.raw[unit.witnesses[1].span.clone()], "界Rust".as_bytes());
    for w in &unit.witnesses {
        assert_eq!((w.observed, w.occurred), (11, (Some(5), Some(9))));
        assert_eq!(w.bindings.len(), 2);
        let b = &w.bindings[0];
        assert_eq!((b.role, b.grade, b.from, b.to), (3, 4, Some(1), Some(2)));
    }
    row["text"] = json!("");
    assert!(serde_json::from_value::<Record>(row)?.revision().is_err());
    Ok(())
}

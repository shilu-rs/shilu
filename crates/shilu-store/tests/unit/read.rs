use super::*;

#[test]
fn normalizes_event_precision_before_projection() {
    for (input, expected) in [
        (" DAY ", "day"),
        ("Second\t", "second"),
        ("minute", "unknown"),
    ] {
        let meta = serde_json::json!({"context_meta":{"date_precision":input}});
        assert_eq!(
            coordinates(meta.to_string().as_bytes()).date_precision,
            expected
        );
    }
}

#[test]
fn reply_header_aliases_split_the_same_message_ids() {
    let expected = BTreeSet::from([("mail_thread", hash("<a>")), ("mail_thread", hash("<b>"))]);
    for key in ["In-Reply-To", "IN_REPLY_TO", "References"] {
        let meta = serde_json::json!({"source_reference":{(key):"<a> \t\r\n <b>"}});
        assert_eq!(
            coordinates(meta.to_string().as_bytes()).anchors,
            expected,
            "{key}"
        );
    }
}

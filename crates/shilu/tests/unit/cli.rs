use super::*;
#[test]
fn chunk_boundaries() {
    assert!(!chunk_full(255, DIRECTORY_LIMIT - 1, 1));
    assert!(chunk_full(256, 256, 1));
    assert!(chunk_full(1, DIRECTORY_LIMIT, 1));
}
#[test]
fn write_schema_fits_maximum_id() {
    for write in [false, true] {
        let frame = json!({"jsonrpc":"2.0","id":"x".repeat(126),"result":tool_list(write)});
        let bytes = frame.to_string().len() + 1;
        assert!(bytes <= 6000, "{write}: {bytes}");
    }
}

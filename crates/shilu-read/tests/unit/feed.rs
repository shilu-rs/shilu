use super::*;
#[test]
fn coverage_keeps_holes_and_merges_replays() {
    assert_eq!(
        runs(vec![(7, 8), (2, 2), (3, 4), (2, 3), (8, 8), (10, 10)]),
        [(2, 4), (7, 8), (10, 10)]
    );
}

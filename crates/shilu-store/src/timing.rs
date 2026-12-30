//! Per-command monotonic timings. No wall clock, paths or request payloads.
use serde_json::{Value, json};
use std::{cell::RefCell, time::Instant};
thread_local! {static STATS: RefCell<Value> = const {RefCell::new(Value::Null)};}
pub struct Span(&'static str, Instant);
pub fn start(op: &str) -> Option<Span> {
    if std::env::var_os("SHILU_TIMING_STDERR")?.as_os_str() != "1" {
        return None;
    }
    let keys = match op {
        "forget" => {
            "verify_integrity_ms verify_delta_ms verify_decrypt_ms targets_ms preflight_ms purge_sql_ms fts_optimize_ms final_sync_ms"
        }
        "verify" => "integrity_ms delta_ms decrypt_coverage_ms",
        "index" => "read_decrypt_ms doc_fts_ms secondary_idx_ms chains_ms integrity_check_ms",
        "changes_since" => "scan_ms decrypt_units emitted",
        _ => return None,
    };
    let mut data = json!({"op":op,"total_ms":0});
    for k in keys.split_whitespace() {
        data[k] = json!(0);
    }
    STATS.set(data);
    span("total_ms")
}
pub fn span(k: &'static str) -> Option<Span> {
    STATS.with_borrow(|v| v.get(k).map(|_| Span(k, Instant::now())))
}
pub fn count(k: &str, n: usize) {
    STATS.with_borrow_mut(|v| {
        if let Some(x) = v.get_mut(k) {
            *x = json!(x.as_u64().unwrap() + n as u64);
        }
    });
}
impl Drop for Span {
    fn drop(&mut self) {
        STATS.with_borrow_mut(|v| {
            v[self.0] = json!(v[self.0].as_f64().unwrap() + self.1.elapsed().as_secs_f64() * 1000.);
            if self.0 == "total_ms" {
                for (outer, inner) in [
                    ("doc_fts_ms", "read_decrypt_ms"),
                    ("purge_sql_ms", "fts_optimize_ms"),
                ] {
                    if let Some(x) = v[outer].as_f64() {
                        v[outer] = json!((x - v[inner].as_f64().unwrap()).max(0.));
                    }
                }
                let mut data = v.take();
                for (k, x) in data.as_object_mut().unwrap() {
                    if k.ends_with("_ms") {
                        *x = json!((x.as_f64().unwrap() * 1000.).round() / 1000.);
                    }
                }
                eprintln!("{data}");
            }
        });
    }
}

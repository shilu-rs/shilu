use super::*;

// Keep intent separate from the vector that frame fitting may shorten.
// Ranges are [w, byte offset, length], with null length meaning to EOF.
pub(super) fn intent(body: &mut Value, r: &Request) {
    let ids = r.witnesses.clone().unwrap_or_else(|| vec![r.witness]);
    body["_request"] = if let Some(ranges) = &r.ranges {
        Value::Array(
            ranges
                .iter()
                .skip(r.start)
                .map(|v| json!([v["w"], v["offset"], v["length"]]))
                .collect(),
        )
    } else {
        Value::Array(ids.iter().map(|w| json!([w, r.offset, r.length])).collect())
    };
}
pub(crate) fn stage(body: &mut Value, item: &Value) {
    let list = body
        .as_object_mut()
        .unwrap()
        .entry("_opened")
        .or_insert(json!([]));
    list.as_array_mut().unwrap().push(item["w"].clone());
}
// Sorted union per witness, including adjacent half-open byte intervals.
fn union(mut ranges: Vec<(u64, u64)>) -> Vec<(u64, u64)> {
    ranges.sort_unstable();
    let mut out = Vec::<(u64, u64)>::new();
    for (a, b) in ranges {
        if let Some((_, end)) = out.last_mut()
            && a <= *end
        {
            *end = (*end).max(b);
        } else {
            out.push((a, b));
        }
    }
    out
}
pub(super) fn account(body: &Value) -> Value {
    let mut out = body.clone();
    let Some(rows) = body["evidence"].as_array() else {
        return out;
    };
    let map = out.as_object_mut().unwrap();
    let delivered: Vec<_> = rows.iter().map(|v| &v["w"]).collect();
    let opened = map.remove("_opened").unwrap_or_else(|| json!(delivered));
    let request = map.remove("_request");
    // Dense metadata pages reference the opened set. Intent alone proves no access.
    let verified = if request.is_none() && delivered.len() >= 16 {
        json!("=opened")
    } else {
        opened.clone()
    };
    let selected = map.remove("_selected").unwrap_or_else(|| verified.clone());
    let requested = match request.as_ref().and_then(Value::as_array) {
        Some(ranges) => json!(ranges.iter().map(|v| &v[0]).collect::<Vec<_>>()),
        None => verified.clone(),
    };
    let mut missing = vec![];
    if let Some(ranges) = request {
        let ranges = ranges.as_array().unwrap();
        for w in ranges
            .iter()
            .filter_map(|r| r[0].as_i64())
            .collect::<BTreeSet<_>>()
        {
            let mut total = u64::MAX;
            let delivered = union(
                rows.iter()
                    .filter(|r| r["w"] == w)
                    .filter_map(|r| {
                        let a = r["offset"].as_u64()?;
                        total = r["total_bytes"].as_u64()?;
                        Some((a, a + r["length"].as_u64()?))
                    })
                    .collect(),
            );
            let requested = union(
                ranges
                    .iter()
                    .filter(|r| r[0] == w)
                    .map(|r| {
                        let a = r[1].as_u64().unwrap_or(0);
                        (
                            a,
                            total.min(a.saturating_add(r[2].as_u64().unwrap_or(u64::MAX))),
                        )
                    })
                    .collect(),
            );
            for (mut start, end) in requested {
                for &(a, b) in &delivered {
                    if a >= end {
                        break;
                    }
                    if a > start {
                        missing.push(json!([w, start, a - start]));
                    }
                    start = start.max(b);
                }
                if start < end {
                    missing.push(json!([w, start, (end != u64::MAX).then(|| end - start)]));
                }
            }
        }
    } else {
        for w in opened.as_array().unwrap() {
            if !delivered.contains(&w) {
                missing.push(json!([w, 0, null]))
            }
        }
    }
    out["read_sigma"] = json!({"requested":requested,"located":verified,"authorized":verified,"opened":opened,"selected":selected,"delivered":delivered,"missing_ranges":missing});
    out
}

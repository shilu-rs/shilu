//! Lossless v6 witness provenance. Dictionary codes and packed hexadecimal identifiers
//! keep the private metadata independently decodable after a sibling is erased.
use super::*;
// A dash reserves a retired dictionary code. Never renumber subsequent entries.
const WORDS: &str = "record_occurrence anchor occurrence_entity entity_id binding_id occurrence_id revision_id record_id anchor_id quote_sha256 start_byte end_byte date_precision observed_utc_us observed_offset_minutes speaker source_kind stance topics context_meta sha256 basis_anchor_ids identity_grade source_reported confirmed role span_anchor_id effective_from_utc_us effective_to_utc_us mentioned day second millisecond - entity_ref entity_alias memory_item receipt revision erasable_blob source source_id upstream_object_id namespace blob_sha256 media_type parent_revision_id upstream_version byte_len ciphertext_sha256 key_id idempotency_key producer_namespace request_sha256 result tx_seq";
fn dictionary() -> &'static HashMap<&'static str, u8> {
    static D: std::sync::OnceLock<HashMap<&str, u8>> = std::sync::OnceLock::new();
    D.get_or_init(|| {
        WORDS
            .split_whitespace()
            .enumerate()
            .filter(|(_, x)| *x != "-")
            .map(|(i, x)| (x, 16 + i as u8))
            .collect()
    })
}
fn word(w: &mut Wire, s: &str) {
    if let Some(tag) = dictionary().get(s) {
        w.0.push(*tag);
        return;
    }
    if s.len() >= 64
        && let Some((prefix, h)) = s.split_at_checked(s.len() - 64)
        && h.bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
    {
        w.0.push(6);
        w.bytes(prefix.as_bytes());
        w.0.extend(hex::decode(h).expect("lower hex"));
        return;
    }
    w.0.push(4);
    w.bytes(s.as_bytes());
}
fn encode(w: &mut Wire, v: &Value) -> Result<()> {
    match v {
        Value::Null => w.0.push(0),
        Value::Bool(x) => w.0.push(if *x { 1 } else { 2 }),
        Value::Number(n) => {
            w.0.push(3);
            w.i(n.as_i64().context("non-i64")?);
        }
        Value::String(s) => word(w, s),
        Value::Array(a) => {
            w.0.push(5);
            w.i(a.len() as i64);
            for v in a {
                encode(w, v)?;
            }
        }
        Value::Object(o) => {
            w.0.push(7);
            w.i(o.len() as i64);
            for (k, v) in o {
                word(w, k);
                encode(w, v)?;
            }
        }
    }
    Ok(())
}
fn decode(d: &mut Decoder<'_>) -> Option<Value> {
    let tag = d.take(1)?[0];
    Some(match tag {
        0 => Value::Null,
        1 => true.into(),
        2 => false.into(),
        3 => d.i()?.into(),
        4 => std::str::from_utf8(d.bytes()?).ok()?.into(),
        5 => {
            let mut a = vec![];
            for _ in 0..d.i()? {
                a.push(decode(d)?)
            }
            Value::Array(a)
        }
        6 => format!(
            "{}{}",
            std::str::from_utf8(d.bytes()?).ok()?,
            hex::encode(d.take(32)?)
        )
        .into(),
        7 => {
            let mut o = serde_json::Map::new();
            for _ in 0..d.i()? {
                let k = decode(d)?;
                o.insert(k.as_str()?.into(), decode(d)?);
            }
            Value::Object(o)
        }
        16.. => {
            static LIST: std::sync::LazyLock<Vec<&str>> =
                std::sync::LazyLock::new(|| WORDS.split_whitespace().collect());
            let word = *LIST.get((tag - 16) as usize)?;
            (word != "-").then_some(word)?.into()
        }
        _ => return None,
    })
}
pub fn add(out: &mut Vec<u8>, row: &Record, stats: &mut Stats) -> Result<()> {
    let mut w = Wire::default();
    w.i(row.seq).i(row.ordinal);
    word(&mut w, &row.table);
    encode(&mut w, &row.data)?;
    let mut d = Decoder(&w.0);
    ensure!(
        d.i() == Some(row.seq)
            && d.i() == Some(row.ordinal)
            && decode(&mut d).as_ref().and_then(Value::as_str) == Some(&row.table)
            && decode(&mut d).as_ref() == Some(&row.data)
            && d.0.is_empty(),
        "v6 provenance roundtrip"
    );
    out.extend(w.0);
    *stats.output.entry(row.table.clone()).or_default() += 1;
    Ok(())
}

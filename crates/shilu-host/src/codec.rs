use super::*;
use serde::Deserialize;
use std::fmt::Write;
fn quoted(s: &str, ascii: bool) -> String {
    let raw = serde_json::to_string(s).unwrap();
    if !ascii {
        return raw;
    }
    let mut out = String::new();
    for c in raw.encode_utf16() {
        if c >= 127 { write!(&mut out, "\\u{c:04x}").unwrap() } else { out.push(c as u8 as char) }
    }
    out
}
// Preserve object order in the session dialect, independently of serde_json's map backend.
pub fn canonical(raw: &str, ascii: bool) -> Result<String> {
    fn parse(s: &mut &str, ascii: bool) -> Result<String> {
        *s = s.trim_start();
        let ch = s.as_bytes()[0];
        if matches!(ch, b'{' | b'[') {
            let end = if ch == b'{' { '}' } else { ']' };
            *s = s[1..].trim_start();
            let mut parts = Vec::new();
            let mut keys = BTreeSet::new();
            while !s.starts_with(end) {
                let key = if ch == b'{' {
                    let k = String::deserialize(&mut serde_json::Deserializer::from_str(s))?;
                    ensure!(keys.insert(k.clone()), "duplicate key");
                    let _ = parse(s, ascii)?;
                    *s = &s.trim_start()[1..];
                    Some(k)
                } else {
                    None
                };
                let value = parse(s, ascii)?;
                parts.push((key, value));
                *s = s.trim_start();
                if let Some(rest) = s.strip_prefix(',') {
                    *s = rest.trim_start()
                }
            }
            *s = &s[1..];
            if !ascii && ch == b'{' {
                parts.sort_by(|a, b| a.0.cmp(&b.0))
            }
            let body = parts
                .into_iter()
                .map(|(k, v)| match k {
                    Some(k) => format!("{}:{v}", quoted(&k, ascii)),
                    None => v,
                })
                .collect::<Vec<_>>()
                .join(",");
            return Ok(format!("{}{body}{end}", ch as char));
        }
        let mut it = serde_json::Deserializer::from_str(s).into_iter::<Value>();
        let value = it.next().context("empty")??;
        let raw = &s[..it.byte_offset()];
        *s = &s[it.byte_offset()..];
        if let Some(t) = value.as_str() {
            return Ok(quoted(t, ascii));
        }
        if value.is_number() && !raw.contains(['.', 'e', 'E']) {
            return Ok(if raw == "-0" { "0" } else { raw }.into());
        }
        if let Some(n) = value.as_f64() {
            let f = format!("{n:?}");
            if let Some((a, b)) = f.split_once('e') {
                return Ok(format!("{a}e{:+03}", b.parse::<i32>()?));
            }
            return Ok(f);
        }
        Ok(value.to_string())
    }
    // Keep serde_json's depth limit before entering the ordered encoder.
    serde_json::from_str::<Value>(raw)?;
    parse(&mut &*raw, ascii)
}
pub fn digest(v: Value) -> String {
    sha(canonical(&v.to_string(), true).expect("JSON value"))
}
pub(crate) fn unique(s: &str) -> Result<Value> {
    canonical(s, true)?;
    Ok(serde_json::from_str(s)?)
}

fn year(y: i64) -> i64 {
    let n = y - 1;
    365 * n + n / 4 - n / 100 + n / 400
}
fn months(y: i64) -> [i64; 12] {
    [31, year(y + 1) - year(y) - 337, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
}
pub fn utc(sec: i64) -> String {
    let mut days = sec.div_euclid(86400) + year(1970);
    let mut y = days * 400 / 146097 + 1;
    while year(y) > days {
        y -= 1
    }
    while year(y + 1) <= days {
        y += 1
    }
    days -= year(y);
    let mut m = 1;
    for d in months(y) {
        if days < d {
            break;
        }
        days -= d;
        m += 1
    }
    let tod = sec.rem_euclid(86400);
    format!("{y:04}-{m:02}-{:02}T{:02}:{:02}:{:02}Z", days + 1, tod / 3600, tod / 60 % 60, tod % 60)
}
pub fn micros(s: &str) -> Option<i64> {
    let s = s.trim();
    let fraction = |s: &str, n: usize| format!("{s:0<n$.n$}").parse::<i64>().ok();
    if s.as_bytes().iter().all(|b| b.is_ascii_digit() || *b == b'.') {
        let (whole, frac) = s.split_once('.').unwrap_or((s, ""));
        let n = whole.parse::<i64>().ok()?;
        return match n {
            1_000_000_000..100_000_000_000 => Some(n * 1000000 + fraction(frac, 6)?),
            1_000_000_000_000..100_000_000_000_000 => Some(n * 1000 + fraction(frac, 3)?),
            1_000_000_000_000_000..253402300800000000 => Some(n),
            _ => None,
        };
    }
    if !s.is_ascii() || s.len() < 20 {
        return None;
    }
    if &s[4..5] != "-"
        || &s[7..8] != "-"
        || !matches!(&s[10..11], "T" | " ")
        || &s[13..14] != ":"
        || &s[16..17] != ":"
    {
        return None;
    }
    let num = |i, n| {
        let v: &str = s.get(i..i + n)?;
        v.bytes().all(|b| b.is_ascii_digit()).then(|| v.parse::<i64>().ok()).flatten()
    };
    let (y, m, d, h, min, sec) =
        (num(0, 4)?, num(5, 2)? as usize, num(8, 2)?, num(11, 2)?, num(14, 2)?, num(17, 2)?);
    let ms = months(y);
    if y < 1 || !(1..=12).contains(&m) || !(1..=ms[m - 1]).contains(&d) || h >= 24 || min >= 60 || sec >= 60 {
        return None;
    }
    let (i, zone) = if s.ends_with('Z') {
        (s.len() - 1, 0)
    } else {
        let i = s.len() - 6;
        let (a, b) = (num(i + 1, 2)?, num(i + 4, 2)?);
        if i < 19 || a >= 24 || b >= 60 || s.as_bytes()[i + 3] != b':' {
            return None;
        }
        (
            i,
            (a * 60 + b)
                * match s.as_bytes()[i] {
                    b'+' => 1,
                    b'-' => -1,
                    _ => return None,
                },
        )
    };
    let f = if i == 19 { 0 } else { fraction(s[19..i].strip_prefix('.')?, 6)? };
    Some(
        (((year(y) - year(1970) + ms[..m - 1].iter().sum::<i64>() + d - 1) * 1440 + h * 60 + min - zone) * 60
            + sec)
            * 1000000
            + f,
    )
}

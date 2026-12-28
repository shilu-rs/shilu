use super::*;
use ring::aead::{self, Aad, LessSafeKey, Nonce, UnboundKey};
use std::ops::Range;
use zeroize::Zeroizing;

fn cipher(key: &Hash) -> Result<LessSafeKey> {
    Ok(LessSafeKey::new(
        UnboundKey::new(&aead::CHACHA20_POLY1305, key).map_err(|_| anyhow!("DEK"))?,
    ))
}
// A new independent DEK per unit. Signed positions are injective within a DEK.
fn context(store: &Hash, u: Id, pos: i64, len: i64) -> (Nonce, Vec<u8>) {
    let mut nonce = [0; 12];
    nonce[4..].copy_from_slice(&pos.to_be_bytes());
    let mut w = Wire::default();
    w.bytes(b"piece/v7").bytes(store).i(u).i(pos).i(len).i(1);
    (Nonce::assume_unique_for_key(nonce), w.0)
}
fn leaf(t: &mut Merkle, pos: i64, len: i64, b: &[u8]) {
    let mut w = Wire::default();
    w.i(pos).i(len).i(1).bytes(b);
    t.push(&w.0)
}
fn key_check(store: &Hash, u: Id, k: &Hash) -> Hash {
    Wire::default()
        .bytes(b"dek/v7")
        .bytes(store)
        .i(u)
        .bytes(k)
        .digest()
}

pub(crate) fn layout(t: &mut Merkle, u: Id, ranges: &[Range<usize>]) {
    let mut w = Wire::default();
    w.i(u);
    for r in ranges {
        w.i(r.start as i64).i(r.end as i64);
    }
    t.push(&w.0)
}
impl Writer<'_> {
    pub(crate) fn seal(
        &mut self,
        r: Id,
        rev: &SourceRevision,
        unit: &Unit,
        logical: Hash,
    ) -> Result<()> {
        let u = self.next_u;
        let key = Zeroizing::new(random()?);
        let aead = cipher(&key)?;
        let mut meta = Wire::default();
        meta.i(7).i(unit.ranges.len() as i64);
        let mut raw = vec![];
        for x in &unit.ranges {
            meta.i(x.start as i64).i(x.end as i64);
            raw.extend(&rev.raw[x.clone()]);
        }
        meta.i(unit.witnesses.len() as i64);
        for w in &unit.witnesses {
            ensure!(
                !w.span.is_empty()
                    && unit
                        .ranges
                        .iter()
                        .any(|x| x.start <= w.span.start && w.span.end <= x.end),
                "witness outside owned bytes"
            );
            meta.0.extend(hash(&rev.raw[w.span.clone()]));
        }
        meta.bytes(&unit.private);
        let mut tree = Merkle::default();
        let first = -(meta.0.len().div_ceil(65536) as i64);
        let mut piece = self
            .db
            .prepare_cached("INSERT INTO piece VALUES(?,?,?,1,?)")?;
        for (i, b) in meta
            .0
            .chunks(65536)
            .chain(raw.chunks(if unit.kind == 1 { 4096 } else { 65536 }))
            .enumerate()
        {
            let pos = first + i as i64;
            let n = b.len() as i64;
            let (nonce, ad) = context(&self.head.id, u, pos, n);
            let mut ct = self.compressor.compress(b)?;
            aead.seal_in_place_append_tag(nonce, Aad::from(ad), &mut ct)
                .map_err(|_| anyhow!("encryption"))?;
            leaf(&mut tree, pos, n, &ct);
            piece.execute(params![u, pos, n, ct])?;
        }
        let family = self.trust.tag("family", &rev.namespace, &unit.family)?;
        self.db
            .prepare_cached("INSERT INTO unit VALUES(?,?,?,?,?,?,?,?,?,?)")?
            .execute(params![
                u,
                self.seq,
                r,
                logical,
                family,
                unit.kind,
                raw.len(),
                tree.count,
                tree.root(),
                key_check(&self.head.id, u, &key)
            ])?;
        self.db
            .prepare_cached("INSERT INTO unit_key VALUES(?,1,0,?,NULL)")?
            .execute(params![u, &*key])?;
        Ok(())
    }
}
pub(crate) struct Opened {
    pub ranges: Vec<Range<usize>>,
    pub bytes: Vec<u8>,
    pub private: Vec<u8>,
    pub quotes: usize,
}
fn decode(meta: &[u8], raw: Vec<u8>, db: &Connection, u: Id, r: Id) -> Result<Opened> {
    let mut d = Decoder(meta);
    ensure!(d.i() == Some(7));
    let n = d.i().context("range count")?;
    ensure!(n > 0);
    let mut ranges = vec![];
    let mut offsets = vec![];
    let mut total = 0usize;
    for _ in 0..n {
        let a = usize::try_from(d.i().context("start")?)?;
        let b = usize::try_from(d.i().context("end")?)?;
        ensure!(a < b && ranges.last().is_none_or(|x: &Range<usize>| x.end < a));
        ranges.push(a..b);
        offsets.push(total);
        total = total.checked_add(b - a).context("length")?;
    }
    ensure!(total == raw.len());
    let quotes = usize::try_from(d.i().context("quotes")?)?;
    ensure!(quotes > 0);
    let mut st =
        db.prepare_cached("SELECT r,start_byte,end_byte FROM witness WHERE u=? ORDER BY w")?;
    let mut rows = st.query([u])?;
    for _ in 0..quotes {
        let row = rows.next()?.context("missing witness")?;
        ensure!(row.get::<_, Id>(0)? == r);
        let a: usize = row.get(1)?;
        let b: usize = row.get(2)?;
        let idx = ranges.partition_point(|x| x.end <= a);
        let x = ranges.get(idx).context("missing span")?;
        ensure!(a >= x.start && a < b && b <= x.end);
        let off = offsets[idx];
        ensure!(
            d.take(32) == Some(hash(&raw[off + (a - x.start)..off + (b - x.start)]).as_slice()),
            "quote_sha256"
        );
    }
    ensure!(rows.next()?.is_none());
    let private = d.bytes().context("private frame")?.to_vec();
    ensure!(d.0.is_empty());
    Ok(Opened {
        ranges,
        bytes: raw,
        private,
        quotes,
    })
}
pub(crate) fn decrypt(
    db: &Connection,
    store: &Hash,
    u: Id,
    decoder: &mut zstd::bulk::Decompressor<'_>,
) -> Result<Opened> {
    let (r,len,count,root,check,key)=db.prepare_cached("SELECT r,byte_len,piece_count,cipher_root,key_check,key_bytes FROM unit JOIN unit_key USING(u) WHERE u=? AND status=0")?.query_row([u],|x|Ok((x.get::<_,Id>(0)?,x.get::<_,usize>(1)?,x.get::<_,i64>(2)?,x.get::<_,Hash>(3)?,x.get::<_,Hash>(4)?,Zeroizing::new(x.get::<_,Hash>(5)?))))?;
    ensure!(key_check(store, u, &key) == check, "DEK commitment");
    let aead = cipher(&key)?;
    let mut tree = Merkle::default();
    let mut meta = vec![];
    let mut raw = vec![];
    let mut st = db.prepare_cached(
        "SELECT pos,plain_len,codec,ciphertext FROM piece WHERE u=? ORDER BY pos",
    )?;
    let mut rows = st.query([u])?;
    let mut expected = None;
    while let Some(p) = rows.next()? {
        let pos: i64 = p.get(0)?;
        let n: i64 = p.get(1)?;
        ensure!(
            expected.map_or(pos < 0, |e| e == pos)
                && p.get::<_, i64>(2)? == 1
                && (1..=65536).contains(&n),
            "piece sequence"
        );
        expected = pos.checked_add(1);
        let mut ct: Vec<u8> = p.get(3)?;
        leaf(&mut tree, pos, n, &ct);
        let (nonce, ad) = context(store, u, pos, n);
        let compressed = aead
            .open_in_place(nonce, Aad::from(ad), &mut ct)
            .map_err(|_| anyhow!("AEAD authentication"))?;
        let plain = decoder.decompress(compressed, n as usize)?;
        ensure!(plain.len() == n as usize);
        if pos < 0 {
            meta.extend(plain)
        } else {
            raw.extend(plain)
        }
    }
    ensure!(
        tree.root() == root && tree.count == count && raw.len() == len && len > 0,
        "cipher_root / length"
    );
    decode(&meta, raw, db, u, r)
}

pub(super) type Route = std::collections::BTreeMap<&'static str, String>;

// Treat values as opaque identifiers. Never normalize a path or infer provenance.
fn event_route(private: &[u8]) -> Route {
    let mut route = Route::new();
    let Ok(serde_json::Value::Object(fields)) = serde_json::from_slice(private) else {
        return route;
    };
    for (name, len) in [("cwd_root", 20), ("session_tag", 64), ("topic_tag", 64)] {
        if let Some(tag) = fields.get(name).and_then(serde_json::Value::as_str)
            && tag.len() == len
            && tag.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
        {
            route.insert(name, tag.to_owned());
        }
    }
    if let Some(scope @ ("work" | "personal")) =
        fields.get("scope").and_then(serde_json::Value::as_str)
    {
        route.insert("scope", scope.to_owned());
    }
    route
}

/// Negative pieces contain layout, quote commitments and then private data.
/// Only native evidence opens need the authenticated private tail.
pub(super) fn part(
    db: &Connection,
    store: Hash,
    info: &Info,
    w: Id,
    (offset, len): (usize, usize),
    route: Option<&mut Route>,
    decoder: &mut zstd::bulk::Decompressor<'_>,
) -> Result<Part> {
    let u = info.u;
    let (kind,key,check,first,first_w)=db.prepare_cached("SELECT kind,key_bytes,key_check,(SELECT min(pos) FROM piece WHERE u=?),(SELECT min(w) FROM witness WHERE u=?) FROM unit JOIN unit_key USING(u) WHERE u=? AND status=0")?.query_row([u,u,u],|r|Ok((r.get::<_,Id>(0)?,Zeroizing::new(r.get::<_,Hash>(1)?),r.get::<_,Hash>(2)?,r.get::<_,Id>(3)?,r.get::<_,Id>(4)?)))?;
    ensure!(first < 0 && key_check(&store, u, &key) == check);
    let cipher = cipher(&key)?;
    let mut get = db
        .prepare_cached("SELECT plain_len,ciphertext FROM piece WHERE u=? AND pos=? AND codec=1")?;
    let mut read = |pos: Id| -> Result<Vec<u8>> {
        let (n, mut ct) = get.query_row([u, pos], |r| {
            Ok((r.get::<_, i64>(0)?, r.get::<_, Vec<u8>>(1)?))
        })?;
        let (nonce, ad) = context(&store, u, pos, n);
        let b = cipher
            .open_in_place(nonce, Aad::from(ad), &mut ct)
            .map_err(|_| anyhow!("piece authentication"))?;
        let plain = decoder.decompress(b, n as usize)?;
        ensure!(plain.len() == n as usize);
        Ok(plain)
    };
    let mut meta = read(first)?;
    let mut header = Decoder(&meta);
    ensure!(header.i() == Some(7));
    let count = usize::try_from(header.i().context("layout")?)?;
    let prefix = count
        .checked_mul(16)
        .and_then(|n| n.checked_add(24))
        .context("overflow")?;
    let route = route.filter(|_| kind == 1 && info.kind == 1);
    let mut next = first + 1;
    while meta.len() < prefix || (route.is_some() && next < 0) {
        ensure!(next < 0);
        meta.extend(read(next)?);
        next += 1;
    }
    let mut d = Decoder(&meta[16..]);
    let mut base = 0;
    let mut start = None;
    for _ in 0..count {
        let a = usize::try_from(d.i().context("range")?)?;
        let b = usize::try_from(d.i().context("range")?)?;
        ensure!(a < b);
        if a <= info.start && info.start + info.len <= b {
            start = Some(base + info.start - a)
        }
        base += b - a;
    }
    let index = w - first_w;
    let quotes = d.i().context("count")?;
    ensure!(index >= 0 && index < quotes);
    if let Some(out) = route {
        let size = usize::try_from(quotes)?
            .checked_mul(32)
            .context("quote size")?;
        d.take(size).context("quote commitments")?;
        let private = d.bytes().context("private frame")?;
        ensure!(d.0.is_empty(), "trailing metadata");
        *out = event_route(private);
        if quotes > 1 {
            out.insert("capture", format!("{first_w}:{quotes}"));
        }
    }
    let addr = prefix + index as usize * 32;
    let mut metadata = meta.len();
    let mut quote = [0; 32];
    let mut copied = 0;
    while copied < 32 {
        let i = addr + copied;
        let buf;
        let b = if i < meta.len() {
            &meta[i..]
        } else {
            let pos = first + (i / 65536) as Id;
            ensure!(pos < 0);
            buf = read(pos)?;
            metadata += buf.len();
            buf.get(i % 65536..).context("quote offset")?
        };
        let n = (32 - copied).min(b.len());
        ensure!(n > 0);
        quote[copied..copied + n].copy_from_slice(&b[..n]);
        copied += n;
    }
    let lo = start.context("layout mismatch")? + offset;
    let hi = lo + len;
    let chunk = if kind == 1 { 4096 } else { 65536 };
    let mut res = Part {
        bytes: Vec::with_capacity(len),
        pieces: 0,
        decrypted: 0,
        metadata,
        quote,
    };
    for i in lo / chunk..=(hi - 1) / chunk {
        let b = read(i as Id)?;
        res.decrypted += b.len();
        res.pieces += 1;
        res.bytes.extend(
            b.get(lo.saturating_sub(i * chunk)..(hi - i * chunk).min(b.len()))
                .context("piece range")?,
        );
    }
    ensure!(res.bytes.len() == len);
    if len == info.len {
        ensure!(hash(&res.bytes) == quote, "quote mismatch")
    }
    Ok(res)
}

pub(super) fn quote(db: &Connection, store: Hash, w: Id) -> Result<Hash> {
    let (u, start, len) = db.query_row(
        "SELECT w.u,w.start_byte,w.end_byte-w.start_byte FROM witness w JOIN unit_key k ON k.u=w.u WHERE w.w=? AND k.status=0",
        [w],
        |r| Ok((r.get(0)?, r.get::<_, usize>(1)?, r.get::<_, usize>(2)?)),
    )?;
    let info = Info {
        u,
        r: 0,
        ns: String::new(),
        access: String::new(),
        seq: 0,
        kind: 0,
        start,
        len,
        source: [0; 32],
        parent_r: None,
        family: [0; 32],
        observed_us: 0,
        occurred_from: None,
        occurred_to: None,
        family_kind: String::new(),
        source_order: None,
        native_key: None,
        actor: None,
        audience: vec![],
        forward_origin: None,
    };
    Ok(part(
        db,
        store,
        &info,
        w,
        (0, len),
        None,
        &mut zstd::bulk::Decompressor::new()?,
    )?
    .quote)
}

impl Store {
    /// Open a bounded evidence range and align partial UTF-8 code points when possible.
    /// Read routing data once, even if the requested range needs realignment.
    pub fn open_evidence(&self, w: Id, offset: usize, len: usize) -> Result<(usize, Part, Route)> {
        let mut route = Route::new();
        let mut part = self.read_part(w, offset, len, Some(&mut route))?;
        if std::str::from_utf8(&part.bytes).is_ok() {
            return Ok((offset, part, route));
        }
        let raw_start = offset.saturating_sub(3);
        let requested_end = offset - raw_start + part.bytes.len();
        let inspect = self.open_part(w, raw_start, (requested_end + 3).min(6000))?;
        part.metadata += inspect.metadata;
        part.decrypted += inspect.decrypted;
        part.pieces += inspect.pieces;
        let mut start = offset - raw_start;
        while start > 0 && (inspect.bytes[start] & 0xc0) == 0x80 {
            start -= 1;
        }
        let candidate = &inspect.bytes[start..];
        let text = match std::str::from_utf8(candidate) {
            Ok(text) => text,
            Err(e) if e.error_len().is_none() => {
                std::str::from_utf8(&candidate[..e.valid_up_to()])?
            }
            Err(_) => return Ok((offset, part, route)),
        };
        let Some(first) = text.chars().next() else {
            return Ok((offset, part, route));
        };
        let len = text
            .floor_char_boundary(requested_end - start)
            .max(first.len_utf8());
        let offset = raw_start + start;
        let mut snapped = self.open_part(w, offset, len)?;
        snapped.metadata += part.metadata;
        snapped.decrypted += part.decrypted;
        snapped.pieces += part.pieces;
        Ok((offset, snapped, route))
    }
}

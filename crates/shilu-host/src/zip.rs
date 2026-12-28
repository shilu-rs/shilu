//! Single-disk ZIP32. No extraction, no external processes.
use anyhow::{Context, Result, bail, ensure};
use std::collections::BTreeMap;

struct Bits<'a>(&'a [u8], usize);
impl Bits<'_> {
    fn take(&mut self, n: usize) -> Result<usize> {
        let mut x = 0;
        for i in 0..n {
            let byte = self.0.get(self.1 / 8).context("truncated deflate")?;
            x |= usize::from((byte >> (self.1 % 8)) & 1) << i;
            self.1 += 1;
        }
        Ok(x)
    }
}
// Canonical codes in length order. Unlike extra bits, codes arrive MSB first.
struct Tree {
    counts: [usize; 16],
    symbols: Vec<usize>,
}
impl Tree {
    fn new(lens: &[usize]) -> Result<Self> {
        let mut counts = [0; 16];
        let mut symbols = vec![];
        let mut free = 1;
        for (width, count) in counts.iter_mut().enumerate().skip(1) {
            let start = symbols.len();
            symbols.extend((0..lens.len()).filter(|&i| lens[i] == width));
            *count = symbols.len() - start;
            free = (free * 2usize).checked_sub(*count).context("oversubscribed tree")?;
        }
        ensure!(free == 0 || symbols.len() == counts[1] && counts[1] <= 1, "incomplete tree");
        Ok(Self { counts, symbols })
    }
    fn read(&self, b: &mut Bits) -> Result<usize> {
        let (mut code, mut offset) = (0, 0);
        for &count in &self.counts[1..] {
            code = code * 2 + b.take(1)?;
            if code < count {
                return Ok(self.symbols[offset + code]);
            }
            code -= count;
            offset += count;
        }
        bail!("invalid huffman code")
    }
}
fn trees(b: &mut Bits, kind: usize) -> Result<(Tree, Tree)> {
    if kind == 1 {
        let mut lens = [8; 288];
        lens[144..256].fill(9);
        lens[256..280].fill(7);
        return Ok((Tree::new(&lens)?, Tree::new(&[5; 32])?));
    }
    ensure!(kind == 2);
    let (n, m, k) = (257 + b.take(5)?, 1 + b.take(5)?, 4 + b.take(4)?);
    ensure!(n <= 286);
    let mut sizes = [0; 19];
    for &i in &[16, 17, 18, 0, 8, 7, 9, 6, 10, 5, 11, 4, 12, 3, 13, 2, 14, 1, 15][..k] {
        sizes[i] = b.take(3)?
    }
    let t = Tree::new(&sizes)?;
    let mut lens = vec![];
    while lens.len() < n + m {
        let (v, len) = match t.read(b)? {
            16 => (*lens.last().context("repeat")?, 3 + b.take(2)?),
            17 => (0, 3 + b.take(3)?),
            18 => (0, 11 + b.take(7)?),
            x => (x, 1),
        };
        lens.extend(std::iter::repeat_n(v, len));
    }
    ensure!(lens.len() == n + m && lens[256] != 0);
    Ok((Tree::new(&lens[..n])?, Tree::new(&lens[n..])?))
}
fn inflate(raw: &[u8], size: usize) -> Result<Vec<u8>> {
    let mut b = Bits(raw, 0);
    let mut out = Vec::with_capacity(size);
    let mut blocks = 0;
    loop {
        blocks += 1;
        ensure!(blocks <= 65536, "oversized");
        let last = b.take(1)?;
        let kind = b.take(2)?;
        if kind == 0 {
            b.1 = b.1.next_multiple_of(8);
            let len = b.take(16)?;
            ensure!(len + b.take(16)? == 65535 && out.len() + len <= size);
            let start = b.1 / 8;
            out.extend_from_slice(raw.get(start..start + len).context("stored block")?);
            b.1 += 8 * len;
        } else {
            let (lit, dist) = trees(&mut b, kind)?;
            loop {
                let x = lit.read(&mut b)?;
                if x == 256 {
                    break;
                }
                ensure!(out.len() < size && x <= 285);
                if x < 256 {
                    out.push(x as u8);
                    continue;
                }
                let i = x - 257;
                let length = [
                    3, 4, 5, 6, 7, 8, 9, 10, 11, 13, 15, 17, 19, 23, 27, 31, 35, 43, 51, 59, 67, 83, 99, 115, 131,
                    163, 195, 227, 258,
                ][i] + b.take(if i == 28 { 0 } else { (i / 4).saturating_sub(1) })?;
                let d = dist.read(&mut b)?;
                ensure!(d < 30);
                let extra = (d / 2).saturating_sub(1);
                let back = if d < 4 { d + 1 } else { 1 + ((2 + d % 2) << extra) + b.take(extra)? };
                ensure!(back <= out.len() && out.len() + length <= size);
                for _ in 0..length {
                    out.push(out[out.len() - back])
                }
            }
        }
        if last != 0 {
            break;
        }
    }
    ensure!(b.1.div_ceil(8) == raw.len());
    Ok(out)
}
fn word(raw: &[u8], i: usize) -> Result<usize> {
    Ok(u16::from_le_bytes(raw.get(i..i + 2).context("truncated zip")?.try_into()?) as usize)
}
fn long(raw: &[u8], i: usize) -> Result<usize> {
    Ok(word(raw, i)? + (word(raw, i + 2)? << 16))
}
pub type Extracted = (BTreeMap<String, Vec<u8>>, Vec<String>);
pub fn entries(raw: &[u8]) -> Result<BTreeMap<String, Vec<u8>>> {
    entries_matching(raw, |_| true).map(|(files, _)| files)
}
pub fn entries_matching(raw: &[u8], keep: impl Fn(&str) -> bool) -> Result<Extracted> {
    ensure!(raw.len() <= 512 << 20, "oversized");
    let end = raw.windows(4).rposition(|s| s == b"PK\x05\x06").context("zip directory")?;
    ensure!(long(raw, end + 4)? == 0 && end + 22 + word(raw, end + 20)? == raw.len());
    let n = word(raw, end + 10)?;
    let mut p = long(raw, end + 16)?;
    ensure!(n <= 4096 && word(raw, end + 8)? == n && p.checked_add(long(raw, end + 12)?) == Some(end));
    let data = &raw[..p];
    let mut total = 0u64;
    let mut compressed_total = 0u64;
    let mut files = BTreeMap::new();
    let mut skipped = vec![];
    for _ in 0..n {
        ensure!(long(raw, p)? == 0x02014b50 && word(raw, p + 8)? & 1 == 0 && word(raw, p + 34)? == 0);
        let (method, crc, compressed, size) =
            (word(raw, p + 10)?, long(raw, p + 16)?, long(raw, p + 20)?, long(raw, p + 24)?);
        let k = word(raw, p + 28)?;
        let name = std::str::from_utf8(raw.get(p + 46..p + 46 + k).context("name")?)?;
        ensure!(
            !name.is_empty()
                && !name.starts_with('/')
                && !name.contains(['\\', ':', '\0'])
                && !name.split('/').any(|s| s == "..")
        );
        let next = p + 46 + k + word(raw, p + 30)? + word(raw, p + 32)?;
        if !keep(name) {
            skipped.push(name.into());
            p = next;
            continue;
        }
        total += size as u64;
        compressed_total += compressed as u64;
        ensure!(
            size <= 32 << 20
                && total <= 64 << 20
                && compressed_total <= raw.len() as u64
                && size as u64 <= compressed as u64 * 200 + 4096
                && total <= compressed_total * 200 + 4096,
            "oversized"
        );
        let i = long(raw, p + 42)?;
        ensure!(i < data.len());
        ensure!(
            long(data, i)? == 0x04034b50
                && word(data, i + 8)? == method
                && word(data, i + 6)? == word(raw, p + 8)?
        );
        ensure!(word(data, i + 26)? == k && data.get(i + 30..i + 30 + k) == Some(name.as_bytes()));
        if word(raw, p + 8)? & 8 == 0 {
            ensure!(
                long(data, i + 14)? == crc && long(data, i + 18)? == compressed && long(data, i + 22)? == size
            );
        }
        let off = i + 30 + k + word(data, i + 28)?;
        let input = data.get(off..off + compressed).context("bad entry")?;
        let bytes = match method {
            0 if compressed == size => input.to_vec(),
            8 => inflate(input, size)?,
            _ => bail!("unsupported ZIP method"),
        };
        let mut check = !0u32;
        for &byte in &bytes {
            check ^= u32::from(byte);
            for _ in 0..8 {
                check = (check >> 1) ^ ((check & 1).wrapping_neg() & 0xedb88320)
            }
        }
        ensure!(bytes.len() == size && (!check) as usize == crc && files.insert(name.into(), bytes).is_none());
        p = next;
    }
    ensure!(p == end);
    Ok((files, skipped))
}

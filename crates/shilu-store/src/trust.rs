use super::*;
use ring::{
    hmac,
    rand::{SecureRandom, SystemRandom},
    signature::{self, Ed25519KeyPair, KeyPair},
};
#[cfg(unix)]
use std::os::unix::fs::{DirBuilderExt, OpenOptionsExt};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
};
use zeroize::Zeroizing;

pub(crate) fn random() -> Result<Hash> {
    let mut b = [0; 32];
    SystemRandom::new()
        .fill(&mut b)
        .map_err(|_| anyhow!("entropy unavailable"))?;
    Ok(b)
}
pub(crate) fn private_options() -> OpenOptions {
    #[cfg(unix)]
    {
        let mut options = OpenOptions::new();
        options.mode(0o600);
        options
    }
    #[cfg(not(unix))]
    OpenOptions::new()
}
pub(crate) fn put(path: &Path, b: &[u8]) -> Result<()> {
    let mut f = private_options().write(true).create_new(true).open(path)?;
    f.write_all(b)?;
    f.sync_all()?;
    Ok(())
}
pub(crate) struct Trust {
    pub dir: PathBuf,
    pub public: Hash,
    pub blind: Option<hmac::Key>,
    pub can_sign: bool,
}
fn fixed(p: PathBuf) -> Result<Hash> {
    fs::read(p)?
        .try_into()
        .map_err(|_| anyhow!("invalid trust file"))
}
impl Trust {
    pub fn create(dir: &Path) -> Result<Self> {
        #[cfg(unix)]
        fs::DirBuilder::new().mode(0o700).create(dir)?;
        #[cfg(not(unix))]
        fs::DirBuilder::new().create(dir)?;
        let seed = Zeroizing::new(random()?);
        let signer =
            Ed25519KeyPair::from_seed_unchecked(&*seed).map_err(|_| anyhow!("signing key"))?;
        put(&dir.join("seed"), &*seed)?;
        put(&dir.join("blind"), &random()?)?;
        put(&dir.join("public"), signer.public_key().as_ref())?;
        put(&dir.join("journal"), b"")?;
        Self::open(dir, true)
    }
    pub fn open(dir: &Path, writer: bool) -> Result<Self> {
        let public = fixed(dir.join("public"))?;
        let blind = if writer {
            Some(hmac::Key::new(
                hmac::HMAC_SHA256,
                &*Zeroizing::new(fixed(dir.join("blind"))?),
            ))
        } else {
            None
        };
        Ok(Self {
            dir: dir.into(),
            public,
            blind,
            can_sign: writer,
        })
    }
    /// Open the blind HMAC key without granting access to the signing seed.
    /// Read-only callers use this for deterministic subject coordinates.
    pub fn open_blind(dir: &Path) -> Result<Self> {
        let public = fixed(dir.join("public"))?;
        let blind = Some(hmac::Key::new(
            hmac::HMAC_SHA256,
            &*Zeroizing::new(fixed(dir.join("blind"))?),
        ));
        Ok(Self {
            dir: dir.into(),
            public,
            blind,
            can_sign: false,
        })
    }
    pub fn tag(&self, domain: &str, ns: &str, value: &[u8]) -> Result<Hash> {
        let b = Wire::default()
            .bytes(domain.as_bytes())
            .bytes(ns.as_bytes())
            .bytes(value)
            .digest();
        Ok(
            hmac::sign(self.blind.as_ref().context("writer key required")?, &b)
                .as_ref()
                .try_into()?,
        )
    }
    pub fn sign(&self, msg: &[u8]) -> Result<Vec<u8>> {
        ensure!(self.can_sign, "signing requires a writer");
        let key = Ed25519KeyPair::from_seed_and_public_key(
            &*Zeroizing::new(fixed(self.dir.join("seed"))?),
            &self.public,
        )
        .map_err(|_| anyhow!("signer mismatch"))?;
        Ok([msg, key.sign(msg).as_ref()].concat())
    }
    pub fn check<'a>(&self, signed: &'a [u8]) -> Result<&'a [u8]> {
        ensure!(signed.len() >= 64, "truncated signature");
        let (b, sig) = signed.split_at(signed.len() - 64);
        signature::UnparsedPublicKey::new(&signature::ED25519, self.public)
            .verify(b, sig)
            .map_err(|_| anyhow!("invalid signature"))?;
        Ok(b)
    }
    pub fn pre_sign(&self, head: &Head) -> Result<Vec<u8>> {
        ensure!(
            !self.dir.join("next").try_exists()?,
            "incomplete checkpoint pending"
        );
        self.sign(&head.encode())
    }
    pub fn checkpoint(&self, head: &Head, signed: &[u8], prior: &[Hash]) -> Result<()> {
        ensure!(self.check(signed)? == head.encode());
        let temp = self.dir.join("next");
        put(&temp, signed)?;
        // Independent append-only high-water pin, outside the database restore set.
        let mut pins = private_options()
            .append(true)
            .create(true)
            .open(self.dir.join("waterline"))?;
        ensure!(
            pins.metadata()?.len() + prior.len() as u64 * 32 == head.s as u64 * 32,
            "waterline continuity"
        );
        pins.write_all(prior.as_flattened())?;
        pins.write_all(&hash(head.encode()))?;
        pins.sync_all()?;
        fs::rename(temp, self.dir.join("checkpoint"))?;
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
    pub fn check_head(&self, h: &Head) -> Result<()> {
        let signed = fs::read(self.dir.join("checkpoint"))?;
        let mut pins = File::open(self.dir.join("waterline"))?;
        ensure!(
            h.s >= 0
                && pins.metadata()?.len()
                    == (h.s as u64 + 1).checked_mul(32).context("waterline size")?,
            "waterline rollback"
        );
        let mut pin = [0; 32];
        pins.seek(SeekFrom::End(-32))?;
        pins.read_exact(&mut pin)?;
        ensure!(pin == hash(h.encode()), "waterline divergence");
        ensure!(
            self.check(&signed)? == h.encode(),
            "checkpoint rollback or divergence"
        );
        ensure!(
            h.epoch >= 0
                && self.dir.join("journal").metadata()?.len()
                    == (h.epoch as u64)
                        .checked_mul(ENTRY as u64)
                        .context("epoch overflow")?,
            "journal epoch mismatch"
        );
        if h.epoch > 0 {
            let mut j = File::open(self.dir.join("journal"))?;
            j.seek(SeekFrom::End(-(ENTRY as i64)))?;
            let mut entry = [0; ENTRY];
            j.read_exact(&mut entry)?;
            ensure!(hash(entry) == h.journal, "journal divergence");
            self.check(&entry)?;
        }
        Ok(())
    }
    pub fn check_pin_tail(&self, start: u64, expected: &[u8]) -> Result<usize> {
        let mut f = File::open(self.dir.join("waterline"))?;
        let len = usize::try_from(
            f.metadata()?
                .len()
                .checked_sub(start)
                .context("short waterline")?,
        )?;
        ensure!(len <= expected.len(), "long waterline");
        f.seek(SeekFrom::Start(start))?;
        let mut buf = [0; 8192];
        for chunk in expected[..len].chunks(buf.len()) {
            f.read_exact(&mut buf[..chunk.len()])?;
            ensure!(chunk == &buf[..chunk.len()], "waterline divergence");
        }
        Ok(len)
    }
}
// Domain + store + prior journal hash + epoch + plan commitment + signature.
pub(crate) const ENTRY: usize = 8 + 32 + 32 + 8 + 32 + 64;
pub(crate) fn journal_message(h: &Head, digest: Hash) -> Vec<u8> {
    [
        b"deny/v07".as_slice(),
        &h.id,
        &h.journal,
        &(h.epoch + 1).to_be_bytes(),
        &digest,
    ]
    .concat()
}
#[derive(Clone, Debug)]
pub(crate) struct Head {
    pub id: Hash,
    pub s: i64,
    pub root: Hash,
    pub epoch: i64,
    pub journal: Hash,
}
impl Head {
    pub(crate) fn encode(&self) -> Vec<u8> {
        [
            b"head/v07".as_slice(),
            &self.id,
            &self.s.to_be_bytes(),
            &self.root,
            &self.epoch.to_be_bytes(),
            &self.journal,
        ]
        .concat()
    }
}
impl Trust {
    pub fn durable(&self, name: &str, data: &[u8]) -> Result<()> {
        let tmp = self.dir.join(format!("{name}.tmp"));
        if tmp.try_exists()? {
            fs::remove_file(&tmp)?;
        }
        put(&tmp, data)?;
        fs::rename(tmp, self.dir.join(name))?;
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }
    pub fn finish_erasure(&self) -> Result<()> {
        fs::remove_file(self.dir.join("intent"))?;
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        let pending = self.dir.join("pending-head");
        if pending.try_exists()? {
            fs::remove_file(pending)?;
        }
        Ok(())
    }
    pub fn resume_checkpoint(&self, h: &Head) -> Result<()> {
        let signed = fs::read(self.dir.join("pending-head"))?;
        ensure!(
            self.check(&signed)? == h.encode(),
            "unexpected committed head"
        );
        let len = self.dir.join("waterline").metadata()?.len();
        let prior = h.s as u64 * 32;
        ensure!((prior..=prior + 32).contains(&len));
        self.check_pin_tail(prior, &hash(h.encode()))?;
        let next = self.dir.join("next");
        if next.try_exists()? {
            fs::remove_file(next)?;
        }
        if len < prior + 32 {
            let mut f = OpenOptions::new()
                .append(true)
                .open(self.dir.join("waterline"))?;
            f.write_all(&hash(h.encode())[(len - prior) as usize..])?;
            f.sync_all()?;
        }
        self.durable("checkpoint", &signed)?;
        self.check_head(h)
    }
}

// A signed transition is durable before COMMIT. A restart may finish this
// exact transition, never infer a new checkpoint from an untrusted database.
impl Trust {
    pub fn writer_lock(&self) -> Result<File> {
        // Stable inode shared by all writers, including direct library users.
        let gate = File::open(self.dir.join("public"))?;
        gate.lock()?;
        Ok(gate)
    }
    pub fn stage_append(&self, head: &Head, signed: &[u8], prior: &[Hash]) -> Result<()> {
        let base = fs::read(self.dir.join("checkpoint"))?;
        let mut transition = Wire::default();
        transition
            .bytes(b"append/v07")
            .bytes(&base)
            .bytes(signed)
            .bytes(prior.as_flattened())
            .bytes(&hash(head.encode()));
        self.durable("append", &self.sign(&transition.0)?)
    }

    pub fn finish_append(&self) -> Result<()> {
        fs::remove_file(self.dir.join("append"))?;
        #[cfg(unix)]
        File::open(&self.dir)?.sync_all()?;
        Ok(())
    }

    pub fn recover_append(&self, h: &Head) -> Result<()> {
        let pending = fs::read(self.dir.join("append"))?;
        let mut d = Decoder(self.check(&pending)?);
        ensure!(
            d.bytes() == Some(b"append/v07".as_slice()),
            "invalid transition"
        );
        let base = d.bytes().context("base")?;
        let target = d.bytes().context("target")?;
        let prior = d.bytes().context("intermediate pins")?;
        let last = d.bytes().context("last pin")?;
        ensure!(d.0.is_empty() && prior.len().is_multiple_of(32));
        let checkpoint = fs::read(self.dir.join("checkpoint"))?;
        ensure!(
            checkpoint == base || checkpoint == target,
            "unexpected checkpoint"
        );
        let old = self.check(base)?;
        if old == h.encode() {
            self.check_head(h)?;
            return self.finish_append();
        }
        ensure!(
            self.check(target)? == h.encode() && last == hash(h.encode()),
            "wrong append head"
        );
        let start = usize::try_from(h.s)?
            .checked_mul(32)
            .and_then(|n| n.checked_sub(prior.len()))
            .context("invalid append range")?;
        let path = self.dir.join("waterline");
        ensure!(start >= 32);
        let delta = [hash(old).as_slice(), prior, last].concat();
        let written = self.check_pin_tail((start - 32) as u64, &delta)?;
        ensure!(written >= 32, "append discontinuity");
        let mut pins = OpenOptions::new().append(true).open(path)?;
        pins.write_all(&delta[written..])?;
        pins.sync_all()?;
        self.durable("checkpoint", target)?;
        self.check_head(h)?;
        if self.dir.join("next").try_exists()? {
            fs::remove_file(self.dir.join("next"))?;
        }
        self.finish_append()
    }
}

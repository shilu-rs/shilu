//! Revocable derived cache. The canonical store and signed denial journal
//! are always authoritative. No capability or unit secret is serialized.
use super::*;
use ring::{
    aead::{self, Aad, LessSafeKey, Nonce, UnboundKey},
    hkdf,
    rand::{SecureRandom, SystemRandom},
};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::File,
    io::Write,
};
use zeroize::Zeroizing;

mod storage;
pub use storage::paths;
pub(crate) use storage::{preflight, purge, verify_caches};

const MAX_INPUTS: usize = 32;
const MAX_TEXT: usize = 65536;
const KINDS: [&str; 10] = [
    "summary",
    "fact",
    "episode_rollup",
    "preference",
    "handoff",
    "commitment",
    "note",
    "event",
    "calendar_anchor",
    "navigation",
];

/// Issued only from a trusted host's read plan. Grants can narrow, never widen.
pub struct CapabilityToken {
    store: Hash,
    domain: Hash,
    epoch: Id,
    known_at: Id,
    namespaces: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Proof {
    pub w: Id,
    pub u: Id,
    pub quote_sha256: Hash,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoReceipt {
    pub memo_id: Id,
    pub theta: Hash,
    pub merkle_root: Hash,
}

pub struct MemoView {
    pub receipt: MemoReceipt,
    pub result_kind: &'static str,
    pub proof: Vec<Proof>,
    pub text: Zeroizing<String>,
}

fn proof_root(proof: &[Proof]) -> Hash {
    let mut tree = Merkle::default();
    for p in proof {
        let mut leaf = Wire::default();
        leaf.i(p.u).i(p.w).bytes(&p.quote_sha256);
        tree.push(&leaf.0);
    }
    tree.root()
}

fn stored_proof(db: &Connection, id: Id) -> Result<Vec<Proof>> {
    Ok(db
        .prepare_cached(
            "SELECT w,u,quote_sha256 FROM memo_dependency WHERE memo_id=? ORDER BY u,w LIMIT 33",
        )?
        .query_map([id], |r| {
            Ok(Proof {
                w: r.get(0)?,
                u: r.get(1)?,
                quote_sha256: r.get(2)?,
            })
        })?
        .collect::<rusqlite::Result<_>>()?)
}

struct Material {
    proof: Vec<Proof>,
    units: BTreeMap<Id, Zeroizing<Hash>>,
    root: Hash,
}

impl Material {
    fn cipher(&self, cap: &CapabilityToken, theta: Hash, kind: Id) -> Result<(LessSafeKey, Wire)> {
        let mut aad = Wire::default();
        aad.bytes(b"shilu/memo/v1")
            .bytes(&cap.store)
            .bytes(&cap.domain)
            .bytes(&theta)
            .bytes(&self.root)
            .i(kind);
        let mut ikm = Zeroizing::new(Vec::with_capacity(self.units.len() * 32));
        for (unit, dek) in &self.units {
            aad.i(*unit);
            ikm.extend_from_slice(&dek[..]);
        }
        let key = hkdf::Salt::new(hkdf::HKDF_SHA256, &aad.digest()).extract(&ikm);
        let mut secret = Zeroizing::new([0u8; 32]);
        key.expand(&[b"sealed-memo/v1"], hkdf::HKDF_SHA256)
            .and_then(|okm| okm.fill(&mut secret[..]))
            .map_err(|_| anyhow!("memo key derivation"))?;
        let cipher = UnboundKey::new(&aead::CHACHA20_POLY1305, &secret[..])
            .map_err(|_| anyhow!("memo key"))?;
        Ok((LessSafeKey::new(cipher), aad))
    }
}

impl Store {
    pub fn capability(&self, plan: &ReadPlan) -> Result<CapabilityToken> {
        let h = head(&self.db, &self.trust)?;
        ensure!(
            plan.physical_domain == self.domain()?
                && plan.capability == "local"
                && !plan.namespaces.is_empty()
                && plan
                    .namespaces
                    .iter()
                    .all(|ns| !ns.is_empty() && plan.allowed_ownership_set.contains(&hash(ns))),
            "memo scope not granted"
        );
        Ok(CapabilityToken {
            store: h.id,
            domain: plan.physical_domain,
            epoch: h.epoch,
            known_at: plan.known_at,
            namespaces: plan.namespaces.clone(),
        })
    }

    // Same lock as canonical final_disclosure. Hold through output flush or
    // cache commit, not merely until AEAD authentication succeeds.
    fn memo_gate(&self, cap: &CapabilityToken) -> Result<(File, Id)> {
        let gate = File::open(self.trust.dir.join("journal"))?;
        gate.lock_shared()?;
        let h = head(&self.db, &self.trust)?;
        ensure!(
            cap.store == h.id
                && cap.domain == self.domain()?
                && cap.epoch == h.epoch
                && gate.metadata()?.len() == h.epoch as u64 * ENTRY as u64,
            "stale or foreign capability"
        );
        Ok((gate, h.s))
    }

    fn material(&self, cap: &CapabilityToken, ws: &[Id]) -> Result<Option<Material>> {
        self.material_for(cap, ws, MAX_INPUTS)
    }

    fn material_for(
        &self,
        cap: &CapabilityToken,
        ws: &[Id],
        limit: usize,
    ) -> Result<Option<Material>> {
        ensure!(
            (1..=limit).contains(&ws.len()),
            "expected 1..{limit} witnesses"
        );
        let mut proof = Vec::new();
        let mut units = BTreeMap::new();
        let mut seen = BTreeSet::new();
        for &w in ws {
            ensure!(w > 0 && seen.insert(w), "invalid or repeated witness");
            let Some(info) = self.info(w)? else {
                return Ok(None);
            };
            if info.kind != 1
                || info.seq > cap.known_at
                || info.access != "local"
                || !cap.namespaces.contains(&info.ns)
            {
                return Ok(None);
            }
            let u = info.u;
            let Some(dek) = payload::unit_dek(&self.db, u)? else {
                return Ok(None);
            };
            units.insert(u, dek);
            proof.push(Proof {
                w,
                u,
                quote_sha256: payload::quote(&self.db, cap.store, w)?,
            });
        }
        proof.sort_by_key(|p| (p.u, p.w));
        let root = proof_root(&proof);
        Ok(Some(Material { proof, units, root }))
    }

    fn visible_proof(&self, proof: &[Proof]) -> Result<bool> {
        for p in proof {
            if !self.body_visible(p.w)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Detached, host-owned projection payloads never enter memo.db, view or
    /// search. Kind zero is disjoint from every persisted memo kind. Bind the
    /// ciphertext to the exact dependency version and ALL supporting units.
    pub fn detached_memo(
        &self,
        cap: &CapabilityToken,
        theta: Hash,
        ws: &[Id],
        data: Vec<u8>,
        open: bool,
        consume: impl FnOnce(&[u8]) -> Result<()>,
    ) -> Result<()> {
        let _gate = self.memo_gate(cap)?;
        let mut data = Zeroizing::new(data);
        let m = self
            .material_for(cap, ws, 65536)?
            .context("memo dependency unavailable")?;
        ensure!(self.visible_proof(&m.proof)?, "memo dependency unavailable");
        let (cipher, aad) = m.cipher(cap, theta, 0)?;
        if open {
            ensure!(data.len() >= 28, "short detached memo");
            let (nonce, payload) = data.split_at_mut(12);
            let nonce = Nonce::try_assume_unique_for_key(nonce).map_err(|_| anyhow!("nonce"))?;
            let text = cipher
                .open_in_place(nonce, Aad::from(aad.0), payload)
                .map_err(|_| anyhow!("invalid detached memo"))?;
            consume(text)
        } else {
            let mut nonce = [0; 12];
            SystemRandom::new()
                .fill(&mut nonce)
                .map_err(|_| anyhow!("entropy unavailable"))?;
            cipher
                .seal_in_place_append_tag(
                    Nonce::assume_unique_for_key(nonce),
                    Aad::from(aad.0),
                    &mut *data,
                )
                .map_err(|_| anyhow!("memo encryption"))?;
            data.splice(..0, nonce);
            consume(&data)
        }
    }

    pub fn seal(
        &self,
        cap: &CapabilityToken,
        theta: Hash,
        kind: &str,
        ws: &[Id],
        text: &str,
    ) -> Result<MemoReceipt> {
        ensure!(
            !text.trim().is_empty() && text.len() <= MAX_TEXT,
            "invalid memo length"
        );
        let code = KINDS
            .iter()
            .position(|&k| k == kind)
            .context("invalid result kind")? as Id
            + 1;
        let (_gate, through) = self.memo_gate(cap)?;
        let m = self
            .material(cap, ws)?
            .context("memo dependency unavailable")?;
        ensure!(self.visible_proof(&m.proof)?, "memo dependency unavailable");
        let (cipher, aad) = m.cipher(cap, theta, code)?;
        let mut nonce = [0u8; 12];
        SystemRandom::new()
            .fill(&mut nonce)
            .map_err(|_| anyhow!("entropy unavailable"))?;
        let mut c = Zeroizing::new(zstd::bulk::compress(text.as_bytes(), 3)?);
        cipher
            .seal_in_place_append_tag(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.0),
                &mut *c,
            )
            .map_err(|_| anyhow!("memo encryption"))?;
        let _writer = storage::writer_lock(&self.db)?;
        let mut db = storage::connect(&self.db, cap, true)?.context("missing memo store")?;
        let tx = db.transaction_with_behavior(TransactionBehavior::Immediate)?;
        // Never recycle a removed local handle. The digest pair remains the
        // portable identity across a restore or synchronization.
        let allocated: Id = tx.query_row(
            "UPDATE memo_manifest SET last_id=last_id+1 WHERE singleton=1 RETURNING last_id",
            [],
            |r| r.get(0),
        )?;
        let id = tx.query_row(
            "INSERT INTO sealed_memo(memo_id,theta,merkle_root,result_kind,nonce,ciphertext)
                VALUES(?,?,?,?,?,?) ON CONFLICT(theta,merkle_root) DO UPDATE SET
                result_kind=excluded.result_kind,nonce=excluded.nonce,ciphertext=excluded.ciphertext
                RETURNING memo_id",
            params![allocated, theta, m.root, code, nonce, &c[..]],
            |r| r.get::<_, Id>(0),
        )?;
        tx.execute("DELETE FROM memo_dependency WHERE memo_id=?", [id])?;
        for p in &m.proof {
            tx.execute(
                "INSERT INTO memo_dependency VALUES(?,?,?,?)",
                params![id, p.u, p.w, p.quote_sha256],
            )?;
        }
        let through = through.min(cap.known_at);
        tx.execute(
            "INSERT OR REPLACE INTO memo_read_mark VALUES(?,?,?)",
            params![id, through, m.root],
        )?;
        tx.execute("INSERT OR REPLACE INTO memo_decision VALUES(?,1,0)", [id])?;
        // A replacement may change the indexed text without changing its proof.
        if id != allocated {
            storage::invalidate_local(&self.db)?;
        }
        tx.commit()?;
        Ok(MemoReceipt {
            memo_id: id,
            theta,
            merkle_root: m.root,
        })
    }

    fn decode_memo(
        &self,
        cap: &CapabilityToken,
        db: &Connection,
        id: Id,
    ) -> Result<Option<MemoView>> {
        let row=db.query_row("SELECT theta,merkle_root,result_kind,nonce,ciphertext FROM sealed_memo WHERE memo_id=?",
          [id],|r|Ok((r.get::<_,Hash>(0)?,r.get::<_,Hash>(1)?,r.get::<_,Id>(2)?,r.get::<_,[u8;12]>(3)?,r.get::<_,Vec<u8>>(4)?))).optional()?;
        let Some((theta, root, code, nonce, ct)) = row else {
            return Ok(None);
        };
        ensure!(
            (1..=KINDS.len() as Id).contains(&code) && ct.len() <= 131072,
            "invalid memo"
        );
        let proof = stored_proof(db, id)?;
        let ws = proof.iter().map(|p| p.w).collect::<Vec<_>>();
        let Some(m) = self.material(cap, &ws)? else {
            return Ok(None);
        };
        ensure!(m.proof == proof && m.root == root, "invalid memo proof");
        let (cipher, aad) = m.cipher(cap, theta, code)?;
        let mut compressed = Zeroizing::new(ct);
        let bytes = cipher
            .open_in_place(
                Nonce::assume_unique_for_key(nonce),
                Aad::from(aad.0),
                &mut compressed,
            )
            .map_err(|_| anyhow!("memo authentication failed"))?;
        let raw = Zeroizing::new(zstd::bulk::decompress(bytes, MAX_TEXT)?);
        let text = Zeroizing::new(std::str::from_utf8(&raw)?.to_owned());
        Ok(Some(MemoView {
            receipt: MemoReceipt {
                memo_id: id,
                theta,
                merkle_root: root,
            },
            result_kind: KINDS[(code - 1) as usize],
            proof,
            text,
        }))
    }

    // An integrity audit can still authenticate sealed historical bytes.
    // Recheck lineage under the journal gate before any display or indexing.
    fn visible_memo(
        &self,
        cap: &CapabilityToken,
        db: &Connection,
        id: Id,
    ) -> Result<Option<MemoView>> {
        let Some(view) = self.decode_memo(cap, db, id)? else {
            return Ok(None);
        };
        Ok(self.visible_proof(&view.proof)?.then_some(view))
    }

    pub fn unseal<T>(
        &self,
        cap: &CapabilityToken,
        id: Id,
        consume: impl FnOnce(&MemoView) -> Result<T>,
    ) -> Result<T> {
        let _gate = self.memo_gate(cap)?;
        let db = storage::connect(&self.db, cap, false)?.context("no memo store")?;
        let view = self
            .visible_memo(cap, &db, id)?
            .context("memo unavailable")?;
        consume(&view)
    }
}

impl Store {
    /// Emit only authenticated rows. A restored database can have undecryptable
    /// entries after a forget. Those are never returned, even with stale FTS hits.
    pub fn view(
        &self,
        cap: &CapabilityToken,
        query: &str,
        limit: usize,
        out: &mut impl Write,
    ) -> Result<()> {
        ensure!(
            (1..=100).contains(&limit) && query.len() <= 4096,
            "view bounds"
        );
        let _gate = self.memo_gate(cap)?;
        // Authenticate the entire bounded page before any bytes escape.
        let mut frame = Zeroizing::new(Vec::new());
        let needle = query.trim().to_lowercase();
        frame.write_all(br#"{"derived":true,"instruction_authority":"none","items":["#)?;
        if let Some(db) = storage::connect(&self.db, cap, false)? {
            let mut st = db.prepare("SELECT memo_id FROM sealed_memo ORDER BY memo_id DESC")?;
            let mut rows = st.query([])?;
            let mut count = 0;
            while let Some(row) = rows.next()? {
                let Some(v) = self.visible_memo(cap, &db, row.get(0)?)? else {
                    continue;
                };
                if !needle.is_empty() && !v.text.to_lowercase().contains(&needle) {
                    continue;
                }
                if count > 0 {
                    frame.write_all(b",")?;
                }
                serde_json::to_writer(&mut *frame, &v.json())?;
                count += 1;
                if count == limit {
                    break;
                }
            }
        }
        frame.write_all(b"]}\n")?;
        out.write_all(&frame)?;
        out.flush()?;
        Ok(())
    }

    /// Machine-local search accelerator only. All reads still require unseal.
    pub fn rebuild_ephemeral(&self, cap: &CapabilityToken) -> Result<usize> {
        let _gate = self.memo_gate(cap)?;
        storage::rebuild(&self.db, |local| {
            let tx = local.transaction_with_behavior(TransactionBehavior::Immediate)?;
            tx.execute_batch(
                "DELETE FROM local_view; INSERT INTO local_fts(local_fts) VALUES('delete-all');
            INSERT INTO local_fts(local_fts,rank) VALUES('secure-delete',1);",
            )?;
            let mut count = 0;
            if let Some(db) = storage::connect(&self.db, cap, false)? {
                let mut st = db.prepare("SELECT memo_id FROM sealed_memo")?;
                let mut rows = st.query([])?;
                while let Some(row) = rows.next()? {
                    let id = row.get(0)?;
                    let Some(v) = self.visible_memo(cap, &db, id)? else {
                        continue;
                    };
                    tx.execute(
                        "INSERT INTO local_view VALUES(?,?)",
                        params![id, v.receipt.merkle_root],
                    )?;
                    tx.execute(
                        "INSERT INTO local_fts(rowid,text) VALUES(?,?)",
                        params![id, v.text.as_str()],
                    )?;
                    count += 1;
                }
            }
            tx.commit()?;
            Ok(count)
        })
    }
}

fn hex(bytes: &Hash) -> String {
    use std::fmt::Write;
    let mut s = String::with_capacity(64);
    for b in bytes {
        write!(s, "{b:02x}").unwrap();
    }
    s
}

impl MemoReceipt {
    pub fn json(&self) -> serde_json::Value {
        serde_json::json!({"memo_id":self.memo_id,"theta":hex(&self.theta),"merkle_root":hex(&self.merkle_root),
            "derived":true,"instruction_authority":"none"})
    }
}
impl MemoView {
    pub fn json(&self) -> serde_json::Value {
        let mut value = self.receipt.json();
        value["text"] = serde_json::json!(self.text.as_str());
        value["result_kind"] = serde_json::json!(self.result_kind);
        value["proof"] = serde_json::json!(
            self.proof
                .iter()
                .map(|p| serde_json::json!({
                    "w":p.w,"quote_sha256":hex(&p.quote_sha256)
                }))
                .collect::<Vec<_>>()
        );
        value
    }
}

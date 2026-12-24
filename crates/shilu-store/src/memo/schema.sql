CREATE TABLE IF NOT EXISTS memo_manifest(
 singleton INTEGER PRIMARY KEY CHECK(singleton=1),
 store_id BLOB NOT NULL CHECK(length(store_id)=32),
 domain_id BLOB NOT NULL CHECK(length(domain_id)=32),
 version INTEGER NOT NULL CHECK(version=1),
 last_id INTEGER NOT NULL DEFAULT 0 CHECK(last_id>=0)
) STRICT;
CREATE TABLE IF NOT EXISTS sealed_memo(
 memo_id INTEGER PRIMARY KEY,
 theta BLOB NOT NULL CHECK(length(theta)=32),
 merkle_root BLOB NOT NULL CHECK(length(merkle_root)=32),
 result_kind INTEGER NOT NULL CHECK(result_kind BETWEEN 1 AND 10),
 nonce BLOB NOT NULL UNIQUE CHECK(length(nonce)=12),
 ciphertext BLOB NOT NULL CHECK(length(ciphertext) BETWEEN 16 AND 131072),
 UNIQUE(theta,merkle_root)
) STRICT;
CREATE TABLE IF NOT EXISTS memo_dependency(
 memo_id INTEGER NOT NULL REFERENCES sealed_memo(memo_id) ON DELETE CASCADE,
 u INTEGER NOT NULL CHECK(u>0), w INTEGER NOT NULL CHECK(w>0),
 quote_sha256 BLOB NOT NULL CHECK(length(quote_sha256)=32),
 PRIMARY KEY(memo_id,u,w), UNIQUE(memo_id,w)
) STRICT;
CREATE INDEX IF NOT EXISTS by_unit ON memo_dependency(u,memo_id);
CREATE TABLE IF NOT EXISTS memo_read_mark(
 memo_id INTEGER PRIMARY KEY REFERENCES sealed_memo(memo_id) ON DELETE CASCADE,
 through_s INTEGER NOT NULL CHECK(through_s>0),
 content_sha256 BLOB NOT NULL CHECK(length(content_sha256)=32)
) STRICT;
CREATE TABLE IF NOT EXISTS memo_decision(
 memo_id INTEGER PRIMARY KEY REFERENCES sealed_memo(memo_id) ON DELETE CASCADE,
 accepted INTEGER NOT NULL CHECK(accepted IN (0,1)),
 reason INTEGER NOT NULL CHECK(reason BETWEEN 0 AND 255)
) STRICT;

import { spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { accessSync, constants, existsSync, mkdirSync, statSync } from "node:fs";
import { createRequire } from "node:module";
import { delimiter, join, resolve } from "node:path";

export interface Evidence {
  w: number;
  namespace: string;
  source: string;
  revision: number;
  quote_sha256: string;
  text: string;
}
export interface Answer {
  question: string;
  text: string;
  evidence: Evidence[];
  citations: number[];
}
type ReaderResult = string | { text: string; citations?: number[] } | { answer: string; citations?: number[] };
export type Reader = (question: string, evidence: Evidence[]) => ReaderResult | Promise<ReaderResult>;
type Options = Record<string, unknown>;
type ReadOptions = { reader?: Reader; namespaces?: string[]; limit?: number; start?: number };
type Slot = { subject: string; key: string; scope: string };
type Premise = Slot & {
  witness_id: number; action_id: number; namespace: string; length: number; quote_sha256: string;
};
type Payload = {
  conclusion: string; head_seq: number; head_root: string; revocation_epoch: number;
  premises: Premise[]; grants: string[];
};
export type DecisionReceipt = Payload & { receipt_sha256: string };
type Reason = { kind: string; key?: string; old_w?: number; new_w?: number;
                new_text?: string; new_quote_sha256?: string; revocation_epoch?: number };
export type ReceiptCheck = {
  status: "VALID" | "INVALIDATED" | "UNVERIFIABLE"; reusable: boolean;
  conclusion: string | null; reasons: Reason[];
};
export interface Frame {
  searchable_s: number;
  cursor: string;
  revocation_epoch: number;
  evidence: (Omit<Evidence, "text"> & {
    text?: string; bytes_hex?: string; total_bytes: number; range_sha256?: string;
    offset?: number; length?: number; kind: number; derived?: boolean;
  } & Options)[];
  body_bytes_decrypted: number;
  metadata_bytes_decrypted: number;
  pieces: number;
  unknown_after_erasure: boolean;
  conflict: boolean;
  reason: string | null;
  total?: number;
  exhausted?: boolean;
  next_start?: number | null;
}
type Commit = { committed_s: number; searchable_s: number };
export class ShiluError extends Error {}

function check(ok: unknown): asserts ok {
  if (!ok) throw new ShiluError("Incomplete or inconsistent native evidence");
}

function executable(path: string) {
  try {
    accessSync(path, constants.X_OK);
    return statSync(path).isFile();
  } catch {
    return false;
  }
}

export function resolveBinary(binary?: string): string {
  const name = process.platform === "win32" ? "shilu.exe" : "shilu";
  const platform = `@shilu-rs/${process.platform}-${process.arch}`;
  if (binary === undefined) {
    const require = createRequire(import.meta.url);
    for (const file of [`bin/${name}`, name]) {
      try {
        binary = require.resolve(`${platform}/${file}`);
        break;
      } catch (e) {
        const code = (e as NodeJS.ErrnoException).code;
        if (code !== "MODULE_NOT_FOUND" && code !== "ERR_PACKAGE_PATH_NOT_EXPORTED") throw e;
      }
    }
    binary ??= process.env.SHILU_BINARY || (process.env.PATH ?? "").split(delimiter)
      .filter(Boolean).map(dir => join(dir, name)).find(executable);
  }
  if (!binary || !executable(binary)) {
    throw new ShiluError("Set binary or SHILU_BINARY to an executable shilu path");
  }
  return resolve(binary);
}

const sha = (bytes: Buffer | string) => createHash("sha256").update(bytes).digest("hex");

function receiptHash(payload: Payload) {
  return sha(JSON.stringify(payload, (_, value) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(k => [k, value[k]])) : value));
}

export class Memory {
  private readonly grants: string[];
  readonly binary: string;
  private readonly args: string[];

  constructor(directory: string, options: { binary?: string; allow?: string[] } = {}) {
    this.binary = resolveBinary(options.binary);
    const allow = options.allow ?? ["file", "clip"];
    if (!Array.isArray(allow) || !allow.length || allow.some(n => !n || n.includes(","))) {
      throw new TypeError("allow must contain individual namespace names");
    }
    const db = resolve(directory, "canonical.db");
    const trust = resolve(directory, "trust");
    this.grants = [...allow];
    this.args = ["--db", db, "--trust", trust, "--allow", allow.join(",")];
    mkdirSync(resolve(directory), { recursive: true, mode: 0o700 });
    if (!existsSync(db) && !existsSync(trust)) this.run(["init"]);
    else if (!statSync(db, { throwIfNoEntry: false })?.isFile()
          || !statSync(trust, { throwIfNoEntry: false })?.isDirectory()) {
      throw new ShiluError("Incomplete store: canonical.db and trust must both exist");
    }
  }

  private run(args: string[], input = "") {
    const result = spawnSync(this.binary, [...this.args, ...args], { input, encoding: "utf8" });
    if (result.error) throw result.error;
    if (result.status !== 0) throw new ShiluError(`${args[0]} failed: ${result.stderr.trim()}`);
    return result.stdout.trim();
  }

  private frame(command: string, request: Options): Frame {
    return JSON.parse(this.run([command, "--json", "-"], JSON.stringify(request)));
  }

  mcpConfig() {
    return { command: this.binary, args: [...this.args, "serve", "--stdio"] };
  }

  ingest(text: string, { namespace = "file", source = sha(text) } = {}) {
    const row = { text, namespace, source, auto_parent: true };
    const result: Commit & { witness_ids: number[]; logical_tags: string[]; inserted: number } =
      JSON.parse(this.run(["import", "--jsonl", "-"], JSON.stringify(row) + "\n"));
    return { ...result, logical: result.logical_tags[0], witness: result.witness_ids[0] };
  }

  remember(action: Slot & Options & ({ text: string } | { witness: number })):
    Commit & { action: number; retired_action?: number; logical?: string; witness?: number } {
    return JSON.parse(this.run(["remember", "--json", JSON.stringify(action)]));
  }

  resolve(subject: string, options: Omit<Slot, "subject"> & Options) {
    return this.frame("resolve", { ...options, subject });
  }

  locate(query: string, options: Options = {}) {
    return this.frame("locate", { ...options, query });
  }

  open(witness: number, options: Options = {}) {
    return this.frame("open", { ...options, witness });
  }

  private original(w: number, cursor: string, snapshot?: Frame): Evidence {
    check(Number.isSafeInteger(w) && w > 0);
    const parts: Buffer[] = [];
    let offset = 0;
    let identity: string | undefined;
    for (;;) {
      const page = this.open(w, { cursor, offset, length: 2048 });
      if (snapshot) check(page.searchable_s === snapshot.searchable_s &&
                          page.revocation_epoch === snapshot.revocation_epoch);
      check(page.cursor === cursor && page.evidence.length === 1);
      const row = page.evidence[0];
      const { namespace, source, revision, quote_sha256 } = row;
      const key = JSON.stringify([namespace, source, revision, quote_sha256, row.total_bytes]);
      identity ??= key;
      check(row.w === w && row.kind === 1 && row.derived === false &&
            row.offset === offset && identity === key);
      const bytes = row.text === undefined ? Buffer.from(row.bytes_hex!, "hex") : Buffer.from(row.text);
      check(bytes.length && bytes.length === row.length && sha(bytes) === row.range_sha256);
      parts.push(bytes);
      offset += bytes.length;
      if (offset >= row.total_bytes) {
        const data = Buffer.concat(parts);
        check(offset === row.total_bytes && sha(data) === quote_sha256);
        const text = new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(data);
        return { w, namespace, source, revision, quote_sha256, text };
      }
    }
  }

  async read(question: string, { reader, ...options }: ReadOptions = {}): Promise<Answer> {
    const page = this.locate(question, { ...options, kind: 1, fields: "index" });
    const originals = new Map<number, Evidence>();
    for (const hit of page.evidence) {
      const item = this.original(hit.w, page.cursor);
      check(item.quote_sha256 === hit.quote_sha256);
      originals.set(hit.w, item);
    }
    const items = [...originals.values()];
    let ids = [...originals.keys()];
    let text = items.map(e => e.text).join("\n");
    if (reader && items.length) {
      const result = await reader(question, structuredClone(items));
      if (typeof result === "string") text = result;
      else {
        text = "text" in result ? result.text : result.answer;
        if (result.citations !== undefined) ids = result.citations;
      }
      if (typeof text !== "string" || !Array.isArray(ids) || !ids.length ||
          ids.some(w => !originals.has(w)) || new Set(ids).size !== ids.length) {
        throw new TypeError("Expected text and unique citations from the supplied witnesses");
      }
    }
    return { question, text, evidence: ids.map(w => originals.get(w)!), citations: [...ids] };
  }

  private store(): Record<string, string> {
    const report = this.run(["verify"]);
    check(/^PASS seq=\d+ root=[a-f0-9]{64}(?: [a-z_]+=\d+)+$/.test(report));
    return Object.fromEntries(report.split(" ").slice(1).map(pair => pair.split("=")));
  }

  verifyStore(): boolean {
    try { this.store(); return true; } catch { return false; }
  }

  verify(answer: Answer): boolean {
    try {
      const { root } = this.store();
      const { evidence, citations } = answer;
      if (!Array.isArray(evidence) || !Array.isArray(citations) || !evidence.length ||
          evidence.length !== citations.length || new Set(citations).size !== citations.length) return false;
      for (const [index, e] of evidence.entries()) {
        const live = this.original(e.w, root);
        if (e.w !== citations[index] || e.namespace !== live.namespace || e.source !== live.source ||
            e.revision !== live.revision || e.quote_sha256 !== live.quote_sha256 || e.text !== live.text) return false;
      }
      return true;
    } catch {
      return false;
    }
  }

  forgetPreview(logical: string) {
    const raw = this.run(["forget", "--logical", logical]);
    const match = /^targets=([1-9]\d*) plan=([a-f0-9]{64})$/.exec(raw);
    check(match);
    return { logical, target_count: Number(match[1]), plan: match[2] };
  }

  // Native forget receipts provide a count, so compare scoped index pages at both roots.
  private visible(cursor: string, known_at: number) {
    const ids = new Set<number>();
    let start = 0;
    for (;;) {
      const page = this.locate("", { order: "scan", fields: "index", collapse: "none",
                                     known_at, cursor, start, limit: 64 });
      check(page.cursor === cursor);
      for (const row of page.evidence) ids.add(row.w);
      if (page.exhausted) {
        check(ids.size === page.total);
        return ids;
      }
      check(page.next_start != null && page.next_start > start);
      start = page.next_start;
    }
  }

  forgetConfirm(logical: string, plan: string) {
    const preview = this.forgetPreview(logical);
    if (preview.plan !== plan) throw new ShiluError("Unexpected erasure plan");
    const before = this.store();
    const seq = Number(before.seq);
    const visible = this.visible(before.root, seq);
    const receipt = this.run(["forget", "--logical", logical, "--expected", plan]);
    try {
      const match = /^targets=(\d+) plan=([a-f0-9]{64})\nrevoked seq=(\d+) epoch=(\d+) journal=([a-f0-9]{64})$/.exec(receipt);
      const after = this.store();
      check(match && Number(match[1]) === preview.target_count && match[2] === plan &&
            Number(match[3]) === seq + 1 && after.seq === match[3] &&
            Number(after.erased) - Number(before.erased) === preview.target_count);
      const remaining = this.visible(after.root, seq);
      const witnesses = [...visible].filter(w => !remaining.has(w)).sort((a, b) => a - b);
      check(witnesses.length && witnesses.length === Number(before.quotes) - Number(after.quotes));
      let bytes_decryptable = 0;
      for (const w of witnesses) {
        const page = this.open(w, { cursor: after.root, length: 4096 });
        check(page.cursor === after.root && page.revocation_epoch === Number(match[4]) &&
              page.evidence.length === 0 && page.pieces === 0 &&
              page.metadata_bytes_decrypted === 0 && page.body_bytes_decrypted === 0);
        bytes_decryptable += page.body_bytes_decrypted;
      }
      return { ...preview, sequence: Number(match[3]), epoch: Number(match[4]),
               journal: match[5], witnesses, bytes_decryptable, verified: true };
    } catch (cause) {
      throw new ShiluError(`Erasure committed but proof incomplete: ${receipt}`, { cause });
    }
  }

  private receiptSnapshot(conclusion: string, premises: Slot[], prior?: Premise[]) {
    check(typeof conclusion === "string" && conclusion.trim() && Array.isArray(premises) && premises.length);
    const { root, seq } = this.store();
    const bound: Premise[] = [], reasons: Reason[] = [];
    let epoch: number | undefined;
    for (const [i, { scope, subject, key }] of premises.entries()) {
      check([scope, subject, key].every(v => typeof v === "string" && v.trim()));
      const old = prior?.[i];
      if (prior) check(old && this.grants.includes(old.namespace));
      const frame = this.resolve(subject, { scope, key, cursor: root });
      check(frame.cursor === root && Number.isSafeInteger(frame.searchable_s) &&
            frame.searchable_s === Number(seq) && Number.isSafeInteger(frame.revocation_epoch));
      epoch ??= frame.revocation_epoch;
      check(epoch === frame.revocation_epoch);
      const reason = { key, old_w: old?.witness_id };
      if (frame.unknown_after_erasure) {
        reasons.push({ ...reason, kind: "premise_erased", revocation_epoch: epoch });
      } else if (frame.conflict || frame.evidence.length > 1) {
        reasons.push({ ...reason, kind: "premise_conflict" });
      } else if (!frame.evidence.length && frame.reason === "no_evidence") {
        reasons.push({ ...reason, kind: "premise_retired" });
      } else {
        check(frame.evidence.length === 1 && !frame.reason);
        const row = frame.evidence[0];
        const live = this.original(row.w, root, frame);
        check(row.namespace === live.namespace && this.grants.includes(live.namespace) &&
              row.instruction_authority === "explicit" && !row.challenged &&
              typeof row.action === "number" && Number.isSafeInteger(row.action) && row.action > 0 &&
              row.quote_sha256 === live.quote_sha256 && row.total_bytes === Buffer.byteLength(live.text));
        bound.push({ scope, subject, key, witness_id: row.w, action_id: row.action,
                     namespace: live.namespace, length: row.total_bytes, quote_sha256: live.quote_sha256 });
        if (old && (old.witness_id !== live.w || old.action_id !== row.action)) {
          reasons.push({ ...reason, kind: "premise_superseded", new_w: live.w,
                         new_text: live.text, new_quote_sha256: live.quote_sha256 });
        } else if (old) {
          check(old.namespace === live.namespace && old.length === row.total_bytes &&
                old.quote_sha256 === live.quote_sha256);
        }
      }
    }
    const after = this.store();
    check(epoch !== undefined && after.root === root && after.seq === seq);
    const payload: Payload = { conclusion, head_seq: Number(seq), head_root: root,
                               revocation_epoch: epoch, premises: bound, grants: [...this.grants] };
    return { payload, reasons };
  }

  /** Keep the hashed payload in trusted storage. Check it before each reuse. */
  issueReceipt(conclusion: string, premises: Slot[]): DecisionReceipt {
    const { payload, reasons } = this.receiptSnapshot(conclusion, premises);
    check(!reasons.length);
    return { ...payload, receipt_sha256: receiptHash(payload) };
  }

  checkReceipt(receipt: DecisionReceipt): ReceiptCheck {
    try {
      const { receipt_sha256, ...payload } = receipt;
      check(receipt_sha256 === receiptHash(payload) && payload.grants.length &&
            payload.grants.every(g => this.grants.includes(g)));
      const { payload: live, reasons } = this.receiptSnapshot(payload.conclusion, payload.premises, payload.premises);
      if (live.head_seq < payload.head_seq || live.revocation_epoch < payload.revocation_epoch ||
          (live.head_seq === payload.head_seq && (live.head_root !== payload.head_root ||
                                                live.revocation_epoch !== payload.revocation_epoch))) {
        return { status: "UNVERIFIABLE", reusable: false, conclusion: null, reasons: [{ kind: "waterline_rollback" }] };
      }
      if (live.revocation_epoch !== payload.revocation_epoch && !reasons.length) {
        reasons.push({ kind: "revocation_epoch_changed", revocation_epoch: live.revocation_epoch });
      }
      if (reasons.length) return { status: "INVALIDATED", reusable: false, conclusion: null, reasons };
      return { status: "VALID", reusable: true, conclusion: payload.conclusion, reasons };
    } catch {
      return { status: "UNVERIFIABLE", reusable: false, conclusion: null, reasons: [{ kind: "verification_failed" }] };
    }
  }
}

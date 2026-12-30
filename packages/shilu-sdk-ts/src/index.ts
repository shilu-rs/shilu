import { execFile, spawn, spawnSync } from "node:child_process";
import { createHash } from "node:crypto";
import { accessSync, constants, existsSync, mkdirSync, readFileSync, statSync } from "node:fs";
import { homedir } from "node:os";
import { createInterface } from "node:readline";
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
type Reason = { kind: string; seq?: number; issued_seq?: number; head_seq?: number; key?: string; old_w?: number; new_w?: number;
                new_text?: string; new_quote_sha256?: string; revocation_epoch?: number };
export type ReceiptCheck = {
  status: "VALID" | "INVALIDATED" | "MUST_REREAD" | "UNVERIFIABLE"; reusable: boolean;
  conclusion: string | null; reasons: Reason[];
};
type Mark = Pick<Payload, "head_seq" | "head_root" | "revocation_epoch">;

function prefix(mark: Mark) {
  check(Number.isSafeInteger(mark.head_seq) && mark.head_seq >= 0 &&
        Number.isSafeInteger(mark.revocation_epoch) && mark.revocation_epoch >= 0 &&
        /^[0-9a-f]{64}$/.test(mark.head_root));
  return [mark.head_seq, mark.head_root, mark.revocation_epoch];
}

export function checkExit(result: ReceiptCheck | ReceiptCheck[]): 0 | 1 | 3 {
  const rows = Array.isArray(result) ? result : [result];
  if (rows.some(r => !r || !["VALID", "INVALIDATED", "MUST_REREAD"].includes(r.status) ||
                     r.reusable !== (r.status === "VALID"))) return 3;
  return rows.some(r => !r.reusable) ? 1 : 0;
}

export interface Frame {
  prefix_verified?: boolean;
  replay?: Reason | null;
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
  unknown_count?: number;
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
  binary ??= process.env.SHILU_BINARY || (process.env.PATH ?? "").split(delimiter)
    .filter(Boolean).map(dir => join(dir, name)).find(executable) || join(homedir(), ".local", "bin", name);
  if (!binary || !executable(binary)) {
    throw new ShiluError("Install shilu via install.sh / install.ps1 / brew, or set SHILU_BINARY");
  }
  return resolve(binary);
}

const sha = (bytes: Buffer | string) => createHash("sha256").update(bytes).digest("hex");

function receiptHash(payload: object) {
  return sha(JSON.stringify(payload, (_, value) =>
    value && typeof value === "object" && !Array.isArray(value)
      ? Object.fromEntries(Object.keys(value).sort().map(k => [k, value[k]])) : value));
}

const number = (n: unknown): n is number => typeof n === "number" && Number.isSafeInteger(n) && n >= 0;

function wire(raw: string) {
  // Validate tokens before JSON.parse can fold object keys or round numbers.
  // The final parse checks the grammar. Decode only key strings in this pass.
  const tokens = /"(?:[^"\\]|\\.)*"|-?[0-9][0-9.eE+-]*|true|false|null|[{}\[\],:]|\s+/y;
  const objects: Set<string>[] = [];
  let previous = "";
  while (tokens.lastIndex < raw.length) {
    const match = tokens.exec(raw);
    check(match);
    const token = match[0];
    if (/^\s/.test(token)) continue;
    if (token === "{") objects.push(new Set());
    else if (token === "}") objects.pop();
    else if (token === ":") {
      const keys = objects.at(-1);
      check(keys && previous.startsWith('"'));
      const key: string = JSON.parse(previous);
      check(!keys.has(key));
      keys.add(key);
    } else if (/^[-0-9]/.test(token)) {
      check(/^-?[0-9]+$/.test(token) && Number.isSafeInteger(Number(token)));
    }
    previous = token;
  }
  return JSON.parse(raw);
}

function frameProof(frame: Frame, indexOnly: boolean) {
  const digest = (s: unknown) => typeof s === "string" && /^[a-f0-9]{64}$/.test(s);
  check(frame && digest(frame.cursor) && [frame.searchable_s, frame.revocation_epoch, frame.body_bytes_decrypted,
        frame.metadata_bytes_decrypted, frame.pieces].every(number) &&
        typeof frame.unknown_after_erasure === "boolean" && typeof frame.conflict === "boolean" &&
        [null, "weak_relevance", "no_evidence", "blocked_by_policy_or_conflict", "budget_truncated"].includes(frame.reason) &&
        Array.isArray(frame.evidence) &&
        [frame.exhausted, frame.prefix_verified].every(v => v === undefined || typeof v === "boolean") &&
        [frame.total, frame.unknown_count].every(n => n === undefined || number(n)) &&
        (frame.next_start == null || number(frame.next_start)));
  for (const row of frame.evidence) {
    if (frame.conflict && frame.reason === "blocked_by_policy_or_conflict" &&
        row && typeof row === "object" && !Object.hasOwn(row, "revision")) {
      check(Object.keys(row).every(k => ["w", "action", "authority", "challenged", "quote_sha256", "text"].includes(k)) &&
            [row.w, row.action, row.authority].every(n => number(n) && n > 0) &&
            typeof row.challenged === "boolean" && digest(row.quote_sha256) &&
            (!("text" in row) || row.text === ""));
      continue;
    }
    check(row && [row.w, row.revision, row.kind].every(n => number(n) && n > 0) &&
          number(row.total_bytes) && digest(row.quote_sha256) && digest(row.source) &&
          typeof row.namespace === "string" && row.namespace &&
          (row.action == null || (number(row.action) && row.action > 0)) &&
          (!("challenged" in row) || typeof row.challenged === "boolean"));
    if (!indexOnly) {
      check(number(row.offset) && number(row.length) && typeof row.derived === "boolean" &&
            digest(row.range_sha256) && ("text" in row) !== ("bytes_hex" in row) &&
            (typeof row.text === "string" || (typeof row.bytes_hex === "string" && /^(?:[a-f0-9]{2})*$/.test(row.bytes_hex))));
    }
  }
}

export class Memory {
  private readonly grants: string[];
  readonly binary: string;
  readonly initialDiagnostics: ReturnType<typeof wire>;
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
    this.initialDiagnostics = this.diagnostics;
  }

  private run(args: string[], input = "") {
    const result = spawnSync(this.binary, [...this.args, ...args], { input, encoding: "utf8", maxBuffer: 32 * 1024 * 1024 });
    if (result.error) throw result.error;
    if (args[1] === "--dependencies") {
      const frame = wire(result.stdout);
      const code = frame.error ? 3 : Array.isArray(frame.result) || frame.result?.receipt_id ? checkExit(frame.result) : 0;
      check(result.status === code);
    } else if (result.status !== 0) throw new ShiluError(`${args[0]} failed: ${result.stderr.trim()}`);
    return result.stdout.trim();
  }

  private frame(command: string, request: Options): Frame {
    const frame: Frame = wire(this.run([command, "--json", "-"], JSON.stringify(request)));
    frameProof(frame, command === "locate" && (request.fields === "index" || request.fields === "outline"));
    return frame;
  }

  get diagnostics() {
    return wire(this.run(["export"], JSON.stringify({ op: "diagnostics", client_name: "shilu-node" })));
  }

  openSession() {
    return new MemorySession(this);
  }

  collect(query: string, options: Options = {}) {
    return this.frame("collect", { ...options, query });
  }

  mcpConfig() {
    return { command: this.binary, args: [...this.args, "serve", "--stdio"] };
  }

  ingest(text: string, { namespace = "file", source = sha(text), observed_us = Date.now() * 1000 } = {}) {
    const row = { text, namespace, source, observed_us, auto_parent: true };
    const result: Commit & { witness_ids: number[]; logical_tags: string[]; inserted: number } =
      wire(this.run(["import", "--jsonl", "-"], JSON.stringify(row) + "\n"));
    return { ...result, logical: result.logical_tags[0], witness: result.witness_ids[0] };
  }

  remember(action: Slot & Options & { text: string }):
    Commit & { action: number; actor: "agent"; authority: 0; basis: "agent_asserted"; witness: number } {
    return wire(this.run(["remember", "--agent", "--json", JSON.stringify(action)]));
  }

  confirm(action: Slot & Options & ({ text: string } | { witness: number })):
    Commit & { action: number; retired_action?: number; logical?: string; witness?: number } {
    return wire(this.run(["remember", "--json", JSON.stringify(action)]));
  }

  resolve(subject: string, options: Omit<Slot, "subject"> & Options) {
    return this.frame("resolve", { ...options, subject });
  }

  locate(query: string, options: Options = {}) {
    return this.frame("locate", { ...options, query });
  }

  open(witness: number, options: Options = {}) {
    check(number(witness) && witness > 0);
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

  forgetConfirm(logical: string, plan: string) {
    const preview = this.forgetPreview(logical);
    if (preview.plan !== plan) throw new ShiluError("Unexpected erasure plan");
    const before = this.store();
    const seq = Number(before.seq);
    const receipt = this.run(["forget", "--format", "json", "--logical", logical, "--expected", plan]);
    try {
      const proof = wire(receipt);
      const after = this.store();
      const {seq: sequence, epoch, journal, erased_witness_ids: witnesses} = proof;
      const location = "key_location" in proof ? proof.key_location : "legacy";
      const kind = typeof location === "object" ? location?.kind : location;
      check(proof.plan === plan && number(sequence) && sequence === seq + 1 &&
            String(sequence) === after.seq && after.root !== before.root &&
            number(epoch) && epoch > 0 && typeof journal === "string" && /^[a-f0-9]{64}$/.test(journal) &&
            proof.erased_units === preview.target_count && proof.keys_destroyed === preview.target_count &&
            proof.projections_purged === true && Number(after.erased) - Number(before.erased) === preview.target_count &&
            typeof kind === "string" && kind.trim().length > 0 &&
            (!("prior_copies" in proof) || proof.prior_copies === "not_addressed"));
      check(Array.isArray(witnesses) && witnesses.length && witnesses.every((w, i) =>
            number(w) && w > 0 && (i === 0 || w > witnesses[i - 1])) &&
            witnesses.length === Number(before.quotes) - Number(after.quotes));
      for (const w of witnesses) {
        const page = this.open(w, { cursor: after.root, length: 4096 });
        check(page.cursor === after.root && page.revocation_epoch === epoch && page.searchable_s === sequence &&
              page.evidence.length === 0 && page.pieces === 0 &&
              page.metadata_bytes_decrypted === 0 && page.body_bytes_decrypted === 0);
      }
      return { ...preview, sequence, epoch, journal, witnesses: witnesses as number[], key_location: location,
               bytes_decryptable: 0, verified: true };
    } catch (cause) {
      throw new ShiluError(`Erasure committed but proof incomplete: ${receipt}`, { cause });
    }
  }

  private dependencies(op: string, fields: Options) {
    const frame = wire(this.run(["verify", "--dependencies"], JSON.stringify({protocol: 1, op, ...fields})));
    check(frame.protocol === 1);
    if ("error" in frame) throw new ShiluError(frame.error);
    prefix(frame.head);
    check(number(frame.checked_at_us) && frame.checked_at_us > 0);
    return frame;
  }

  issueReceipt(conclusion: string, premises: Slot[]): DecisionReceipt {
    const frame = this.dependencies("issue", { conclusion, premises });
    const {receipt_sha256, ...body} = frame.result;
    check(receiptHash(body) === receipt_sha256 && body.conclusion === conclusion &&
          JSON.stringify(prefix(frame.result)) === JSON.stringify(prefix(frame.head)) &&
          Array.isArray(body.grants) && body.grants.length === this.grants.length && this.grants.every(g => body.grants.includes(g)));
    return frame.result;
  }

  checkReceipt(receipt: DecisionReceipt): ReceiptCheck {
    try {
      const row = this.dependencies("check", {records: [receipt]}).result;
      return checked(row, receipt.receipt_sha256, receipt.conclusion);
    } catch (e) { return blocked(e); }
  }

  private chainHead(path: string) {
    const {head} = this.dependencies("prefix", {floor: wire(readFileSync(path,"utf8"))});
    return {seq: head.head_seq, root: head.head_root, epoch: head.revocation_epoch};
  }

  validateChain(records: (DecisionReceipt | DependencyReceipt)[], watermarkPath?: string): ChainResult[] {
    check(Array.isArray(records) && records.every(r => r && typeof r === "object"));
    const expected = new Map(records.map(n => ["receipt" in n ? n.receipt_id : n.receipt_sha256, n]));
    check(expected.size === records.length);
    if (!records.length) return [];
    const path = watermarkPath ?? this.args[1] + ".dependency.floor";
    try {
      const raw = watermarkPath || existsSync(path) || records.some(n => "cursor_seq" in n) ? readFileSync(path,"utf8") : undefined;
      const rows = this.dependencies("chain", { records, floor: raw === undefined ? undefined : wire(raw) }).result;
      check(Array.isArray(rows) && rows.length === expected.size && new Set(rows.map(r => r.receipt_id)).size === expected.size);
      if (raw !== undefined) check(readFileSync(path,"utf8") === raw);
      return rows.map(row => {
        const node = expected.get(row.receipt_id);
        check(node && (!("receipt" in node) || node.dependency_sha256 === row.dependency_sha256));
        const payload = "receipt" in node ? node.receipt : node;
        return {receipt_id: row.receipt_id, ...checked(row, row.receipt_id, payload.conclusion, true)};
      });
    } catch (e) {
      if (e instanceof ShiluError && ["receipt_hash", "missing dependency", "dependency cycle"].includes(e.message)) throw e;
      return Array.from(expected.keys(), receipt_id => ({receipt_id, ...blocked(e)}));
    }
  }

  affectedReceipts(receipts: (DecisionReceipt | DependencyReceipt)[], watermarkPath?: string) {
    return this.validateChain(receipts, watermarkPath).filter(r => !r.reusable);
  }
}

export type DependencyReceipt = {
  binding?: {action_sha256: string; authorization_version: string; valid_at: number; known_at: number};
  cursor_seq?: number; revocation_epoch?: number; parent_witnesses?: number[]; previous_dependency_sha256?: string;
  receipt_id: string; receipt: DecisionReceipt; action_kind: string | null;
  depends_on: string[]; parent_hashes: Record<string, string>; dependency_sha256: string;
};
export type ChainResult = ReceiptCheck & { receipt_id: string };

function blocked(e: unknown): ReceiptCheck {
  const kind = e instanceof Error && e.message === "waterline_rollback" ? e.message : "verification_failed";
  return {status:"UNVERIFIABLE", reusable:false, conclusion:null, reasons:[{kind}]};
}

function checked(row: ChainResult & {root_causes: Reason[], topological_depth: number, dependency_sha256: string}, key: string, expected?: string, chain = false): ReceiptCheck {
  const {status, reusable, conclusion, reasons} = row;
  const ok = status === "VALID";
  check(row.receipt_id === key && number(row.topological_depth) && typeof row.dependency_sha256 === "string" &&
        /^[0-9a-f]{64}$/.test(row.dependency_sha256) &&
        ["VALID", "INVALIDATED", "MUST_REREAD", "UNVERIFIABLE"].includes(status) &&
        reusable === ok && typeof expected === "string" && conclusion === (ok ? expected : null) &&
        Array.isArray(reasons) && Boolean(reasons.length) !== ok &&
        reasons.every(r => typeof r.kind === "string" && r.kind) &&
        JSON.stringify(row.root_causes) === JSON.stringify(status === "UNVERIFIABLE" ? [] : reasons));
  return {status, reusable, conclusion, reasons: chain ? reasons.map(({kind}) => ({kind})) : reasons};
}

class Disconnected extends ShiluError {}

function reader(memory: Memory) {
  const { command, args } = memory.mcpConfig();
  const child = spawn(command, [...args, "--mcp-text-only"], { stdio: ["pipe", "pipe", "ignore"] });
  const closed = new Promise<void>(done => child.once("close", () => done()));
  const lines = createInterface({ input: child.stdout, crlfDelay: Infinity });
  const replies = lines[Symbol.asyncIterator]();
  const disconnect = () => { lines.close(); child.kill(); };
  child.on("error", () => lines.close());
  child.stdin.on("error", disconnect);
  lines.on("error", disconnect);
  let id = 0;
  async function rpc(method: string, params: Options) {
    child.stdin.write(JSON.stringify({ jsonrpc: "2.0", id: ++id, method, params }) + "\n");
    const line = await replies.next();
    if (line.done) throw new Disconnected("Shilu reader exited");
    const reply = wire(line.value);
    check(reply?.id === id && reply.jsonrpc === "2.0");
    if (reply.error) throw new ShiluError(JSON.stringify(reply.error));
    check(reply.result && typeof reply.result === "object");
    return reply.result;
  }
  return {
    child,
    async request(name: string, args: Options) {
      if (!id) {
        const init = await rpc("initialize", { protocolVersion: "2025-06-18", capabilities: {},
                                               clientInfo: { name: "shilu-node", version: "1" } });
        check(init.protocolVersion === "2025-06-18");
        child.stdin.write('{"jsonrpc":"2.0","method":"notifications/initialized"}\n');
      }
      const result = await rpc("tools/call", { name, arguments: args });
      const content = result.content;
      check(!result.isError && Array.isArray(content) && content.length === 1 &&
            content[0]?.type === "text" && typeof content[0].text === "string");
      const frame: Frame = wire(content[0].text);
      frameProof(frame, name === "locate" && (args.fields === "index" || args.fields === "outline"));
      return frame;
    },
    async stop() {
      child.stdin.end();
      const timer = setTimeout(() => child.kill("SIGKILL"), 1000);
      await closed;
      clearTimeout(timer);
    }
  };
}

// Match Python's explicit resolve budget. MCP text escaping can displace
// the entire conflict set even when the raw frame fits. Keep stdin private.
async function budgetedResolve(memory: Memory, request: Options) {
  const { command, args } = memory.mcpConfig();
  check(args.slice(-2).join(" ") === "serve --stdio");
  const input = JSON.stringify(request);
  const output = await new Promise<string>((resolve, reject) => {
    const child = execFile(command, [...args.slice(0, -2), "resolve", "--json", "-"],
      { encoding: "utf8", maxBuffer: 6000 }, (error, stdout) => {
        if (error) reject(new ShiluError("Native resolve failed"));
        else resolve(stdout);
      });
    child.stdin!.on("error", reject).end(input);
  });
  const frame: Frame = wire(output);
  frameProof(frame, false);
  return frame;
}

/** Serialized read-only calls, including budgeted raw resolves and close(). */
export class MemorySession {
  private readonly memory: Memory;
  private connection?: ReturnType<typeof reader>;
  private pending = Promise.resolve();
  private closed = false;

  constructor(memory: Memory) {
    this.memory = memory;
  }

  private read(name: string, args: Options) {
    if (this.closed) return Promise.reject<Frame>(new ShiluError("Session closed"));
    const task = this.pending.then(async () => {
      if (name === "resolve" && "budget" in args) return budgetedResolve(this.memory, args);
      this.connection ??= reader(this.memory);
      try {
        return await this.connection.request(name, args);
      } catch (error) {
        await this.stop();
        if (!(error instanceof Disconnected)) throw error;
        this.connection = reader(this.memory);
        return this.connection.request(name, args);
      }
    });
    this.pending = task.then(() => {}, () => this.stop());
    return task;
  }

  private async stop() {
    await this.connection?.stop();
    this.connection = undefined;
  }

  close() {
    this.closed = true;
    this.pending = this.pending.then(() => this.stop());
    return this.pending;
  }

  locate(query: string, options: Options = {}) { return this.read("locate", { ...options, query }); }
  collect(query: string, options: Options = {}) { return this.read("collect", { ...options, query }); }
  resolve(subject: string, options: Omit<Slot, "subject"> & Options) {
    return this.read("resolve", { ...options, subject });
  }
  async open(witness: number, options: Options = {}) {
    check(number(witness) && witness > 0);
    return this.read("open", { ...options, witness });
  }
}

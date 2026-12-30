import assert from "node:assert/strict";
import { copyFileSync, readFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join, resolve } from "node:path";
import { tmpdir } from "node:os";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Memory, ShiluError } from "../dist/index.js";
import { openaiTools, anthropicTools, vercelTools } from "../dist/adapters.js";

const binary = process.env.SHILU_TEST_BINARY || fileURLToPath(new URL("../../../target/release/shilu", import.meta.url));
const slot = { scope: "team", subject: "orchid", key: "release" };
const question = "When does Orchid launch?";

function temp(t) {
  const dir = mkdtempSync(join(tmpdir(), "sdk-"));
  t.after(() => rmSync(dir, { recursive: true, force: true }));
  return dir;
}

test("five-line lifecycle and async reader", async t => {
  const m = new Memory(temp(t), { binary });
  const r = m.ingest("Project Orchid launches Friday.", { namespace: "file", source: "plan-a" });
  const a = await m.read("When does Orchid launch?", { reader: async () => "Friday" });
  assert.ok(m.verify(a));
  assert.deepEqual(a.citations, [r.witness]);
  assert.equal(a.text, "Friday");
  assert.equal((await m.read(question)).text, "Project Orchid launches Friday.");
  assert.equal(m.mcpConfig().command, resolve(binary));
  assert.deepEqual(m.mcpConfig().args.slice(-2), ["serve", "--stdio"]);
});

test("reject empty evidence, tampered bytes, hash, witness and unbound citations", async t => {
  const m = new Memory(temp(t), { binary });
  assert.equal(m.verify(await m.read("missing")), false);
  m.ingest("Orchid launches Friday.");
  const a = await m.read(question);
  for (const patch of [{ quote_sha256: "0".repeat(64) }, { text: "Monday" }, { w: 99 }]) {
    const bad = structuredClone(a);
    Object.assign(bad.evidence[0], patch);
    assert.equal(m.verify(bad), false);
  }
  assert.equal(m.verify({ ...a, citations: [] }), false);
  assert.ok(m.verifyStore());
});

test("reader may cite a subset, foreign citations fail", async t => {
  const m = new Memory(temp(t), { binary });
  const r = m.ingest("Orchid Friday");
  m.ingest("Orchid notes");
  const a = await m.read("Orchid", { reader: async (_, evidence) => {
    evidence[0].text = "mutated";
    return { answer: "Fri", citations: [r.witness] };
  } });
  assert.ok(m.verify(a));
  assert.equal(a.evidence.length, 1);
  await assert.rejects(m.read("Orchid", { reader: () => ({ text: "fiction", citations: [999] }) }));
});

test("erase multi-witness UTF-8 after restart, reject stale plan and prior answer", async t => {
  const dir = temp(t);
  const m = new Memory(dir, { binary });
  const r = m.ingest("Orchid " + "兰".repeat(2100), { source: "long" });
  const a = await m.read("Orchid");
  assert.ok(m.verify(a));
  assert.ok(Buffer.byteLength(a.evidence[0].text) > 2048);
  const preview = m.forgetPreview(r.logical);
  assert.equal(preview.target_count, 1);
  assert.equal(r.witness_ids.length, 2);
  assert.throws(() => m.forgetConfirm(r.logical, "0".repeat(64)), ShiluError);
  assert.ok(m.verify(a));
  const receipt = new Memory(dir, { binary }).forgetConfirm(r.logical, preview.plan);
  assert.equal(receipt.bytes_decryptable, 0);
  assert.deepEqual(receipt.witnesses, r.witness_ids);
  assert.equal(m.verify(a), false);
  assert.ok(m.verifyStore());
});

test("supersede A with B then forget B leaves unknown", t => {
  const m = new Memory(temp(t), { binary });
  const a = m.confirm({ ...slot, text: "Friday" });
  const b = m.ingest("Monday", { source: "plan-b" });
  m.confirm({ ...slot, witness: b.witness, op: "SUPERSEDE", target: a.action });
  assert.deepEqual(m.resolve(slot.subject, slot).evidence.map(e => e.text), ["Monday"]);
  const preview = m.forgetPreview(b.logical);
  m.forgetConfirm(b.logical, preview.plan);
  const state = m.resolve(slot.subject, slot);
  assert.equal(state.unknown_after_erasure, true);
  assert.deepEqual(state.evidence, []);
});

test("namespace grants and decision scope", async t => {
  const dir = temp(t);
  const m = new Memory(dir, { binary });
  const r = m.confirm({ ...slot, text: "Orchid" });
  assert.deepEqual(m.resolve(slot.subject, { ...slot, scope: "other" }).evidence, []);
  const narrow = new Memory(dir, { binary, allow: ["file"] });
  assert.deepEqual(narrow.open(r.witness).evidence, []);
  assert.equal(narrow.verify(await m.read("Orchid")), false);
  assert.deepEqual(narrow.locate("Orchid").evidence, []);
  assert.throws(() => narrow.ingest("hello", { namespace: "clip" }), ShiluError);
  assert.throws(() => narrow.forgetPreview(r.logical), ShiluError);
});

test("binary precedence and user-local fallback", async t => {
  const dir = temp(t);
  const old = { ...process.env };
  t.after(() => {
    for (const key of ["PATH", "SHILU_BINARY", "HOME", "USERPROFILE"]) {
      if (old[key] === undefined) delete process.env[key];
      else process.env[key] = old[key];
    }
  });
  const name = process.platform === "win32" ? "shilu.exe" : "shilu";
  const pkg = join(dir, ".local", "bin");
  const path = join(dir, name);
  const bundled = join(pkg, name);
  const explicit = join(dir, "explicit");
  const env = join(dir, "env");
  for (const item of [path, explicit, env]) writeFileSync(item, "", { mode: 0o755 });
  const entry = join(dir, "index.mjs");
  copyFileSync(new URL("../dist/index.js", import.meta.url), entry);
  const { resolveBinary } = await import(pathToFileURL(entry));
  process.env.PATH = dir;
  delete process.env.SHILU_BINARY;
  assert.equal(resolveBinary(), path);
  process.env.SHILU_BINARY = env;
  assert.equal(resolveBinary(), env);
  mkdirSync(pkg, { recursive: true });
  writeFileSync(bundled, "", { mode: 0o755 });
  assert.equal(resolveBinary(explicit), explicit);
  delete process.env.SHILU_BINARY;
  process.env.HOME = process.env.USERPROFILE = dir;
  assert.equal(resolveBinary(), path);
  process.env.PATH = "";
  assert.equal(resolveBinary(), bundled);
  assert.throws(() => resolveBinary(join(dir, "absent")), /SHILU_BINARY/);
  assert.equal(JSON.parse(readFileSync(new URL("../package.json", import.meta.url))).optionalDependencies, undefined);
});

test("read-only provider schemas", () => {
  assert.deepEqual(openaiTools().map(t => t.function.name), ["locate", "open", "resolve"]);
  assert.deepEqual(anthropicTools()[1].input_schema.required, ["witness"]);
  assert.equal(vercelTools().open.inputSchema.properties.witness.type, "integer");
});

test("stale plan fails, fresh plan covers all revisions across scan pages", t => {
  const m = new Memory(temp(t), { binary });
  const a = m.ingest("Orchid " + "a".repeat(4096 * 20), { source: "same" });
  const old = m.forgetPreview(a.logical);
  const b = m.ingest("Orchid second", { source: "same" });
  assert.equal(a.logical, b.logical);
  assert.throws(() => m.forgetConfirm(a.logical, old.plan), ShiluError);
  const current = m.forgetPreview(a.logical);
  assert.equal(current.target_count, 2);
  const proof = m.forgetConfirm(a.logical, current.plan);
  assert.deepEqual(proof.witnesses, [...a.witness_ids, ...b.witness_ids]);
});

test("do not return a proof if a post-erasure open reports decrypted bytes", t => {
  const m = new Memory(temp(t), { binary });
  const { logical } = m.ingest("Orchid");
  const { plan } = m.forgetPreview(logical);
  const open = m.open.bind(m);
  m.open = (...args) => ({ ...open(...args), body_bytes_decrypted: 1 });
  assert.throws(() => m.forgetConfirm(logical, plan), /Erasure committed but proof incomplete/);
});

for (const change of ["superseded", "conflict", "erased"]) {
  test(`decision receipt invalidated when premise is ${change}`, t => {
    const dir = temp(t);
    const m = new Memory(dir, { binary });
    const first = m.confirm({ ...slot, text: "Approved" });
    const receipt = m.issueReceipt("Ship", [slot]);
    assert.equal(m.checkReceipt({ ...receipt, conclusion: "altered" }).status, "UNVERIFIABLE");
    assert.equal(new Memory(dir, { binary, allow: ["file"] }).checkReceipt(receipt).status, "UNVERIFIABLE");
    const other = m.ingest("Paused");
    assert.deepEqual(m.checkReceipt(JSON.parse(JSON.stringify(receipt))),
                     { status: "VALID", reusable: true, conclusion: "Ship", reasons: [] });
    if (change === "erased") m.forgetConfirm(first.logical, m.forgetPreview(first.logical).plan);
    else if (change === "conflict") m.confirm({ ...slot, text: "Paused" });
    else m.confirm({ ...slot, witness: other.witness, op: "SUPERSEDE", target: first.action });
    const result = m.checkReceipt(receipt);
    assert.equal(result.status, "INVALIDATED");
    assert.equal(result.reusable, false);
    assert.equal(result.conclusion, null);
    assert.equal(result.reasons[0].kind, "premise_" + change);
    assert.equal(result.reasons[0].old_w, first.witness);
    if (change === "superseded") assert.equal(result.reasons[0].new_text, "Paused");
  });
}

test("withdrawing a temporary conflict cannot revive a prior receipt", t => {
  const m = new Memory(temp(t), { binary });
  m.confirm({ ...slot, text: "Approved" });
  const receipt = m.issueReceipt("Ship", [slot]);
  const conflict = m.confirm({ ...slot, text: "Hold" });
  m.confirm({ ...slot, witness: conflict.witness, op: "RETIRE", target: conflict.action });
  const result = m.checkReceipt(receipt);
  assert.equal(result.status, "INVALIDATED");
  assert.equal(result.conclusion, null);
  assert.equal(result.reasons[0].kind, "premise_changed");
  assert.ok(m.checkReceipt(m.issueReceipt("Reviewed", [slot])).reusable);
});

test("dependency envelopes block transitive reuse and reject altered or incomplete edges", async t => {
  const { createHash } = await import("node:crypto");
  function bind(receipt, parents) {
    const body = { receipt, receipt_id: receipt.receipt_sha256, action_kind: null,
      depends_on: parents.map(p => p.receipt_id),
      parent_hashes: Object.fromEntries(parents.map(p => [p.receipt_id, p.dependency_sha256])) };
    const wire = JSON.stringify(body, (_, v) => v && typeof v === "object" && !Array.isArray(v)
      ? Object.fromEntries(Object.keys(v).sort().map(k => [k, v[k]])) : v);
    return { ...body, dependency_sha256: createHash("sha256").update(wire).digest("hex") };
  }
  const dir = temp(t);
  const m = new Memory(dir, { binary });
  const other = { ...slot, key: "other" };
  m.confirm({ ...slot, text: "Approved" });
  m.confirm({ ...other, text: "OK" });
  const root = bind(m.issueReceipt("Ship", [slot]), []);
  const leaf = bind(m.issueReceipt("Execute", [other]), [root]);
  const records = [leaf, root];
  assert.deepEqual(m.validateChain(records).map(r => r.conclusion), ["Ship", "Execute"]);
  assert.deepEqual(m.affectedReceipts(records), []);
  assert.throws(() => m.validateChain([leaf]), ShiluError);
  assert.throws(() => m.validateChain([root, { ...leaf, depends_on: [] }]), ShiluError);
  const { head_seq, head_root, revocation_epoch } = root.receipt;
  const versions = { [root.receipt_id]: "a".repeat(64), [leaf.receipt_id]: leaf.dependency_sha256 };
  const protectedFloor = join(dir, "versions");
  writeFileSync(protectedFloor, JSON.stringify({ head_seq, head_root, revocation_epoch, dependency_versions: versions }));
  const [parent, child] = m.validateChain(records, protectedFloor);
  assert.equal(parent.status, "UNVERIFIABLE");
  assert.equal(parent.conclusion, null);
  assert.equal(child.status, "INVALIDATED");
  assert.deepEqual(child.reasons, [{ kind: "dependency_reissued" }]);
  m.confirm({ ...slot, text: "Paused" });
  assert.equal(m.checkReceipt(leaf.receipt).reusable, true);
  const blocked = m.affectedReceipts(records);
  assert.equal(blocked.length, 2);
  for (const row of blocked) assert.deepEqual(row.reasons, [{ kind: "premise_conflict" }]);
  assert.ok(blocked.every(r => !r.reusable && r.conclusion === null));
  const floor = join(dir, "floor");
  writeFileSync(floor, JSON.stringify({ head_seq: 1000, revocation_epoch: 0, head_root: "0".repeat(64) }));
  assert.equal(m.validateChain(records, floor)[0].reasons[0].kind, "waterline_rollback");
});

test("verified historical prefix, exit codes and missing replay proof", async t => {
  const { checkExit } = await import("../dist/index.js");
  const dir = temp(t);
  const m = new Memory(dir, { binary });
  m.confirm({ ...slot, text: "Approved" });
  const receipt = m.issueReceipt("Ship", [slot]);
  m.ingest("unrelated");
  const floor = join(dir, "floor");
  writeFileSync(floor, JSON.stringify({ head_seq: receipt.head_seq, head_root: "0".repeat(64),
                                       revocation_epoch: receipt.revocation_epoch }));
  const denied = m.validateChain([receipt], floor);
  assert.equal(denied[0].reasons[0].kind, "waterline_rollback");
  assert.equal(checkExit(denied), 3);
  assert.equal(checkExit(m.checkReceipt(receipt)), 0);
  assert.equal(checkExit({ status: "MUST_REREAD", reusable: false }), 1);
  assert.equal(checkExit({ status: "VALID", reusable: false }), 3);
  m.run = () => "PASS seq=1";
  assert.equal(checkExit(m.checkReceipt(receipt)), 3);
});

test("malformed verify never releases a conclusion", t => {
  const m = new Memory(temp(t), { binary });
  m.confirm({ ...slot, text: "Approved" });
  const receipt = m.issueReceipt("Ship", [slot]);
  const run = m.run.bind(m);
  for (const key of ["protocol","head","status","reusable","conclusion","receipt_id","root_causes","reasons","topological_depth"]) {
    for (const missing of [true, false]) {
      m.run = (...args) => {
        const frame = JSON.parse(run(...args));
        const row = ["protocol","head"].includes(key) ? frame : frame.result;
        if (missing) delete row[key];
        else row[key] = ["protocol","topological_depth"].includes(key) ? true : 0;
        return JSON.stringify(frame);
      };
      const result = m.checkReceipt(receipt);
      assert.equal(result.status, "UNVERIFIABLE", key);
      assert.equal(result.conclusion, null);
    }
  }
});

test("genesis prefix", t => {
  const dir = temp(t);
  const m = new Memory(dir, { binary });
  const floor = join(dir, "initial");
  const mark = {head_seq: 0, head_root: m.store().root, revocation_epoch: 0};
  writeFileSync(floor, JSON.stringify(mark));
  assert.equal(m.chainHead(floor).seq, 0);
  m.confirm({ ...slot, text: "Approved" });
  const receipt = m.issueReceipt("Ship", [slot]);
  for (let n=0; n<3; n++) {
    assert.ok(m.validateChain([receipt], floor)[0].reusable);
    m.ingest(String(n));
  }
  writeFileSync(floor, JSON.stringify({...mark, head_root: "0".repeat(64)}));
  assert.equal(m.validateChain([receipt], floor)[0].status, "UNVERIFIABLE");
});

test("raw wire integer tokens and evidence types", t => {
  const m = new Memory(temp(t), { binary });
  const raw = readFileSync(new URL("../../sdk-wire-1.0.json", import.meta.url), "utf8");
  const good = raw.replace('"action": 1.0', '"action": 1');
  for (const call of [() => m.open(1), () => m.locate("x"), () => m.resolve(slot.subject, slot)]) {
    m.run = () => good;
    assert.equal(call().evidence[0].text, "1.0");
    for (const bad of [raw, good.replace('"w": 1', '"w": true'), good.replace('"revision": 1', '"revision": 1e0'),
      good.replace('"searchable_s": 1', '"searchable_s": true'),
      good.replace('"revocation_epoch": 0', '"revocation_epoch": 0.0'),
      good.replace('"length": 3', '"length": false'), good.replace('"namespace": "clip"', '"namespace": 7')]) {
      m.run = () => bad;
      assert.throws(call, ShiluError);
    }
  }
  m.run = () => good;
  assert.throws(() => m.open(true), ShiluError);
});

for (const [command, field, value] of [["verify", "protocol", "true"], ["verify", "protocol", "1.0"],
                                        ["verify", "revocation_epoch", "false"]]) {
  test(`raw wire ${command} errors block receipt reuse`, async t => {
    const { checkExit } = await import("../dist/index.js");
    const m = new Memory(temp(t), { binary });
    m.confirm({ ...slot, text: "Approved" });
    const receipt = m.issueReceipt("Ship", [slot]);
    const run = m.run.bind(m);
    m.run = (args, ...rest) => {
      const raw = run(args, ...rest);
      if (args[0] !== command) return raw;
      const token = `"${field}":${field === "revocation_epoch" ? 0 : 1}`;
      assert.ok(raw.includes(token));
      return raw.replace(token, `"${field}":${value}`);
    };
    const [result] = m.validateChain([receipt]);
    assert.equal(checkExit(result), 3);
    assert.equal(result.conclusion, null);
  });
}

const cases = JSON.parse(readFileSync(new URL("../../sdk-wire-cases.json", import.meta.url), "utf8"));
for (const [target, token, replacement, code] of cases) {
  test("shared raw JSON " + target + " " + replacement, async t => {
    const { checkExit } = await import("../dist/index.js");
    const dir = temp(t), floor = join(dir, "floor");
    const m = new Memory(dir, { binary });
    m.confirm({ ...slot, text: "1.0" });
    const receipt = m.issueReceipt("Ship", [slot]);
    const { head_seq, head_root, revocation_epoch } = receipt;
    const run = m.run.bind(m);
    function mutate(name, raw) {
      if (name !== target) return raw;
      assert.ok(raw.includes(token));
      return raw.replace(token, replacement);
    }
    writeFileSync(floor, mutate("floor", JSON.stringify({ head_seq, head_root, revocation_epoch })));
    m.run = (args, ...rest) => mutate(args[0], run(args, ...rest));
    const [result] = m.validateChain([receipt], floor);
    assert.equal(checkExit(result), code);
    assert.equal(result.conclusion, code === 0 ? "Ship" : null);
  });
}

test("persistent session serializes reads, survives crash and observes writes", async t => {
  const m = new Memory(temp(t), { binary });
  const w = m.ingest("Orchid").witness;
  const session = m.openSession();
  try {
    const first = await session.locate("Orchid");
    const child = session.connection.child;
    assert(!child.spawnargs.includes("--allow-write"));
    const [page, context] = await Promise.all([session.open(w), session.collect("Orchid")]);
    assert(page.evidence.length && context.evidence.length && first.evidence.length);
    assert.equal(session.connection.child, child);
    const exit = new Promise(done => child.once("close", done));
    child.kill();
    await exit;
    assert.equal((await session.open(w)).evidence[0].text, "Orchid");
    assert.notEqual(session.connection.child, child);
    m.confirm({ ...slot, text: "Monday" });
    assert.equal((await session.resolve(slot.subject, slot)).evidence[0].text, "Monday");
  } finally { await session.close(); }
  await assert.rejects(session.open(w), /closed/);
});

test("compact conflict wire and rejected mutations", t => {
  const m = new Memory(temp(t), { binary });
  const {frame, request, reject_mutations} = JSON.parse(readFileSync(
    new URL("../../../fixtures/v040_golden/wire_compact_conflict.json", import.meta.url)));
  const read = () => m.resolve(request.subject, request);
  m.run = () => JSON.stringify(frame);
  assert.deepEqual(read(), frame);
  for (const mutation of reject_mutations) {
    const bad = structuredClone(frame);
    const path = mutation.pointer.slice(1).split("/");
    const key = path.pop();
    const obj = path.reduce((current, k) => current[k], bad);
    if (mutation.remove) delete obj[key];
    else obj[key] = mutation.replace;
    m.run = () => JSON.stringify(bad);
    assert.throws(read, ShiluError);
  }
});

test("live four-way compact conflict has only coordinates until opened", async t => {
  const m = new Memory(temp(t), { binary });
  const values = [1, 2, 3, 4].map(i => i + "x".repeat(300));
  for (const text of values) m.confirm({ ...slot, text, valid_at: 1 });
  const opts = { ...slot, valid_at: 1, budget: 1200 };
  const session = m.openSession();
  try {
    for (const frame of [m.resolve(slot.subject, opts), await session.resolve(slot.subject, opts)]) {
      assert(frame.conflict && frame.reason === "blocked_by_policy_or_conflict");
      assert.equal(frame.evidence.length, 4);
      for (const row of frame.evidence) {
        assert(row.text === "" && !("offset" in row));
        const [original] = m.open(row.w, { cursor: frame.cursor }).evidence;
        assert(values.includes(original.text) && original.quote_sha256 === row.quote_sha256);
      }
    }
  } finally { await session.close(); }
});

test("forget opens only erased witnesses", t => {
  const m = new Memory(temp(t), { binary });
  m.ingest("unrelated");
  const r = m.ingest("target");
  m.locate = () => assert.fail("store scan");
  const opened = [];
  const native = m.open.bind(m);
  m.open = (w, opts) => { opened.push(w); return native(w, opts); };
  const proof = m.forgetConfirm(r.logical, m.forgetPreview(r.logical).plan);
  assert.deepEqual(opened, proof.witnesses);
  assert.deepEqual(opened, r.witness_ids);
});

for (const patch of [
  { key_location: {kind:""} }, { prior_copies: "erased" }, { erased_witness_ids: [true] },
  { seq: 42 }, { epoch: 99 }, { journal: "bad" }, { erased_units: 0 }
]) {
  test(`reject inconsistent erasure receipt field ${Object.keys(patch)[0]}`, t => {
    const m = new Memory(temp(t), { binary });
    const { logical } = m.ingest("target");
    const { plan } = m.forgetPreview(logical);
    const native = m.run.bind(m);
    m.run = (args, input) => {
      const raw = native(args, input);
      return args[0] === "forget" && args.includes("--expected")
        ? JSON.stringify({ ...JSON.parse(raw), ...patch }) : raw;
    };
    assert.throws(() => m.forgetConfirm(logical, plan), /committed but proof incomplete/);
  });
}

test("agent default", t => {
  const m = new Memory(temp(t), { binary });
  const r = m.remember({ ...slot, text: "unconfirmed" });
  assert.deepEqual([r.actor, r.authority, r.basis], ["agent", 0, "agent_asserted"]);
  assert.equal(m.confirm({ ...slot, text: "confirmed" }).authority, 1);
  assert.ok(m.diagnostics.capabilities.includes("agent_notes"));
});

test("external key receipt", t => {
  const m = new Memory(temp(t), { binary });
  const { logical } = m.ingest("target");
  const native = m.run.bind(m);
  m.run = (args, input) => {
    const raw = native(args, input);
    return args[0] === "forget" && args.includes("--expected")
      ? JSON.stringify({ ...JSON.parse(raw), key_location: {kind:"external"} }) : raw;
  };
  assert.equal(m.forgetConfirm(logical, m.forgetPreview(logical).plan).key_location.kind, "external");
});

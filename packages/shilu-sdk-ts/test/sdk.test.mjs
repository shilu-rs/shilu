import assert from "node:assert/strict";
import { copyFileSync, mkdirSync, mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { test } from "node:test";
import { fileURLToPath, pathToFileURL } from "node:url";
import { Memory, ShiluError } from "../src/index.ts";
import { openaiTools, anthropicTools, vercelTools } from "../src/adapters.ts";

const binary = fileURLToPath(new URL("../../../target/release/shilu", import.meta.url));
const slot = { scope: "team", subject: "orchid", key: "release" };
const question = "When does Orchid launch?";

function temp(t) {
  const dir = mkdtempSync(join(import.meta.dirname, "sdk-"));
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
  assert.equal(m.mcpConfig().command, binary);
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
  const a = m.remember({ ...slot, text: "Friday" });
  const b = m.ingest("Monday", { source: "plan-b" });
  m.remember({ ...slot, witness: b.witness, op: "SUPERSEDE", target: a.action });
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
  const r = m.remember({ ...slot, text: "Orchid" });
  assert.deepEqual(m.resolve(slot.subject, { ...slot, scope: "other" }).evidence, []);
  const narrow = new Memory(dir, { binary, allow: ["file"] });
  assert.deepEqual(narrow.open(r.witness).evidence, []);
  assert.equal(narrow.verify(await m.read("Orchid")), false);
  assert.deepEqual(narrow.locate("Orchid").evidence, []);
  assert.throws(() => narrow.ingest("hello", { namespace: "clip" }), ShiluError);
  assert.throws(() => narrow.forgetPreview(r.logical), ShiluError);
});

test("binary precedence includes optional package", async t => {
  const dir = temp(t);
  const old = { ...process.env };
  t.after(() => {
    for (const key of ["PATH", "SHILU_BINARY"]) {
      if (old[key] === undefined) delete process.env[key];
      else process.env[key] = old[key];
    }
  });
  const name = process.platform === "win32" ? "shilu.exe" : "shilu";
  const pkg = join(dir, "node_modules", "@shilu-rs", process.platform + "-" + process.arch, "bin");
  const path = join(dir, name);
  const bundled = join(pkg, name);
  const explicit = join(dir, "explicit");
  const env = join(dir, "env");
  for (const item of [path, explicit, env]) writeFileSync(item, "", { mode: 0o755 });
  const entry = join(dir, "index.ts");
  copyFileSync(new URL("../src/index.ts", import.meta.url), entry);
  const { resolveBinary } = await import(pathToFileURL(entry));
  process.env.PATH = dir;
  delete process.env.SHILU_BINARY;
  assert.equal(resolveBinary(), path);
  process.env.SHILU_BINARY = env;
  assert.equal(resolveBinary(), env);
  mkdirSync(pkg, { recursive: true });
  writeFileSync(bundled, "", { mode: 0o755 });
  assert.equal(resolveBinary(), bundled);
  assert.equal(resolveBinary(explicit), explicit);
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
    const first = m.remember({ ...slot, text: "Approved" });
    const receipt = m.issueReceipt("Ship", [slot]);
    assert.equal(m.checkReceipt({ ...receipt, conclusion: "altered" }).status, "UNVERIFIABLE");
    assert.equal(new Memory(dir, { binary, allow: ["file"] }).checkReceipt(receipt).status, "UNVERIFIABLE");
    const other = m.ingest("Paused");
    assert.deepEqual(m.checkReceipt(JSON.parse(JSON.stringify(receipt))),
                     { status: "VALID", reusable: true, conclusion: "Ship", reasons: [] });
    if (change === "erased") m.forgetConfirm(first.logical, m.forgetPreview(first.logical).plan);
    else if (change === "conflict") m.remember({ ...slot, text: "Paused" });
    else m.remember({ ...slot, witness: other.witness, op: "SUPERSEDE", target: first.action });
    const result = m.checkReceipt(receipt);
    assert.equal(result.status, "INVALIDATED");
    assert.equal(result.reusable, false);
    assert.equal(result.conclusion, null);
    assert.equal(result.reasons[0].kind, "premise_" + change);
    assert.equal(result.reasons[0].old_w, first.witness);
    if (change === "superseded") assert.equal(result.reasons[0].new_text, "Paused");
  });
}

import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readEvidenceRead } from "../lib/watch/evidence-read.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const evidenceDir = join(web, "public/watch/evidence-read");
const dropoutDir = join(web, "public/watch/delivery-dropout");
const intrusionDir = join(web, "public/watch/intrusion");

function withCopy(fn) {
  const dir = mkdtempSync(join(tmpdir(), "fss-evidence-read-"));
  try {
    cpSync(evidenceDir, dir, { recursive: true });
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("evidence-read exhibit verifies native hydration handles, frame custody, and both budgets", () => {
  const replay = readEvidenceRead(evidenceDir, dropoutDir, intrusionDir);
  assert.equal(replay.budgets.tight.tokens, 10000);
  assert.equal(replay.budgets.sufficient.tokens, 25000);
  assert.equal(replay.reads.summary.admittedInTight, true);
  assert.equal(replay.reads.frame.admittedInTight, false);
  assert.equal(replay.reads.receipt.admittedInTight, false);
  assert.equal(replay.reads.summary.admittedInSufficient, true);
  assert.equal(replay.reads.frame.admittedInSufficient, true);
  assert.equal(replay.reads.receipt.admittedInSufficient, true);
  assert.equal(replay.reads.receipt.refusalErrorId, "ERR-AUTH-DENIED-001");
  assert.ok(replay.reads.frame.measuredReadBytes > replay.reads.frame.deliveredObjectBytes * 100);
  assert.ok(replay.reads.receipt.deliveredObjectBytes > replay.reads.summary.deliveredObjectBytes);
});

test("evidence-read verifier rejects tampered frame JPEG bytes", () => {
  withCopy((dir) => {
    const jpg = join(dir, "frame-20.jpg");
    const raw = readFileSync(jpg);
    raw[Math.floor(raw.length / 2)] ^= 0xff;
    writeFileSync(jpg, raw);
    assert.throws(() => readEvidenceRead(dir, dropoutDir, intrusionDir), /frame-20\.jpg digest mismatch/);
  });
});

test("evidence-read verifier rejects tampered H1 hydration refusal outcome", () => {
  withCopy((dir) => {
    const manifestPath = join(dir, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    const h1Path = join(dir, "h1-exhausted.json");
    const tampered = readFileSync(h1Path, "utf8").replace('"outcome":"refused"', '"outcome":"ok"');
    writeFileSync(h1Path, tampered);
    manifest.files["h1-exhausted.json"] = "0".repeat(64);
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    assert.throws(() => readEvidenceRead(dir, dropoutDir, intrusionDir), /h1-exhausted\.json digest mismatch/);
  });
});

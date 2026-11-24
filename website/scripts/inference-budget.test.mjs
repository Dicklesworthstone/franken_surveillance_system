import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { diffInferenceBudgets, readInferenceBudget } from "../lib/watch/inference-budget.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const budgetDir = join(web, "public/watch/inference-budget");
const dropoutDir = join(web, "public/watch/delivery-dropout");
const intrusionDir = join(web, "public/watch/intrusion");

function withCopy(fn) {
  const dir = mkdtempSync(join(tmpdir(), "fss-inference-budget-"));
  try {
    cpSync(budgetDir, dir, { recursive: true });
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("inference-budget verifies both native YOLOX-Nano watch reports, charged MACs, and newly evaluated segment", () => {
  const replay = readInferenceBudget(budgetDir, dropoutDir, intrusionDir);
  assert.deepEqual(replay.budget1.inferredSegments, [18]);
  assert.deepEqual(replay.budget2.inferredSegments, [18, 19]);
  assert.deepEqual(replay.delta.newlyEvaluatedSegments, [19]);
  assert.equal(replay.budget1.totalExecutedMacs, 1216897006);
  assert.equal(replay.budget2.totalExecutedMacs, 2433794012);
  assert.equal(replay.delta.additionalExecutedMacs, 1216897006);
  assert.equal(replay.budget2.eventKind, "unclassified");
  assert.equal(replay.budget2.corroborated, false);
  assert.equal(replay.budget2.alertAuthorized, false);
});

test("diffInferenceBudgets still reports charged MACs and newly evaluated segments when the second run adds zero detections", () => {
  const r1 = JSON.parse(readFileSync(join(budgetDir, "watch-budget-1.json"), "utf8"));
  const r2 = JSON.parse(readFileSync(join(budgetDir, "watch-budget-2.json"), "utf8"));
  // Simulate an empty-detection second pass on segment 19 while keeping its real charged MACs.
  const seg19 = r2.detector_cascade.frames.find((f) => f.segment === 19);
  seg19.detections = [];
  const diff = diffInferenceBudgets(r1, r2);
  assert.deepEqual(diff.newlyEvaluatedSegments, [19]);
  assert.equal(diff.additionalInferences, 1);
  assert.equal(diff.additionalExecutedMacs, 1216897006);
  assert.equal(diff.additionalDetections, 0);
  assert.equal(diff.addedZeroDetections, true);
});

test("inference-budget verifier rejects tampered watch-budget-2.json report", () => {
  withCopy((dir) => {
    const p = join(dir, "watch-budget-2.json");
    writeFileSync(p, readFileSync(p, "utf8").replace("1216897006", "1216897007"));
    assert.throws(() => readInferenceBudget(dir, dropoutDir, intrusionDir), /watch-budget-2\.json digest mismatch/);
  });
});

test("inference-budget verifier rejects tampered newly evaluated frame-19.jpg bytes", () => {
  withCopy((dir) => {
    const jpg = join(dir, "frame-19.jpg");
    const raw = readFileSync(jpg);
    raw[Math.floor(raw.length / 2)] ^= 0xff;
    writeFileSync(jpg, raw);
    assert.throws(() => readInferenceBudget(dir, dropoutDir, intrusionDir), /frame-19\.jpg digest mismatch/);
  });
});

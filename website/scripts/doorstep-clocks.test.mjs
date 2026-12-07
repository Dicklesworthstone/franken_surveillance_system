import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readDoorstepClocks } from "../lib/watch/doorstep-clocks.mjs";

const BUNDLE = fileURLToPath(new URL("../public/watch/doorstep-clocks", import.meta.url));

test("advances capture clock across both sides of the 500 ms gate with identical pixels and live policy", () => {
  const data = readDoorstepClocks(BUNDLE);
  assert.equal(data.steps.length, 5);
  assert.equal(data.timeGateMs, 500);
  assert.equal(data.insideCount, 3);
  assert.equal(data.outsideCount, 2);

  // Every step keeps pixel digests, ground distance, and policy_digest strictly identical.
  const policyDigests = new Set(data.steps.map((s) => s.policyDigest));
  const drivePixelDigests = new Set(data.steps.map((s) => s.driveSourceSha256));
  const porchPixelDigests = new Set(data.steps.map((s) => s.porchSourceSha256));
  const driveImportIds = new Set(data.steps.map((s) => s.driveImportIdentity));

  assert.equal(policyDigests.size, 1, "live policy digest must remain invariant");
  assert.equal(drivePixelDigests.size, 1, "drive camera pixels must remain unchanged");
  assert.equal(porchPixelDigests.size, 1, "porch camera pixels must remain unchanged");
  assert.equal(driveImportIds.size, 5, "each capture-clock step must pin a distinct import generation");

  // Crossing the 500 ms gate drops the arrival sighting (+250 ms -> 502 ms sep) and large skew drops all pairs (+1500 ms -> 0 candidates).
  const nearEdge = data.steps.find((s) => s.id === "plus-200ms");
  const pastGate = data.steps.find((s) => s.id === "plus-250ms");
  const farOut = data.steps.find((s) => s.id === "plus-1500ms");
  assert.equal(nearEdge.insideGate, true);
  assert.equal(nearEdge.arrivalMatched, true);
  assert.equal(nearEdge.candidateCount, 2); // Both arrival (452 ms) and departure (302 ms) sit inside the 500 ms gate
  assert.equal(pastGate.insideGate, false);
  assert.equal(pastGate.arrivalMatched, false);
  assert.equal(pastGate.driveDisposition, "time_gate_uncertain");
  assert.equal(farOut.insideGate, false);
  assert.equal(farOut.arrivalMatched, false);
  assert.equal(farOut.candidateCount, 0);
});

test("detects tampering with a pinned pair report or import receipt", () => {
  const tmp = mkdtempSync(join(tmpdir(), "fss-doorstep-clocks-tamper-"));
  try {
    cpSync(BUNDLE, tmp, { recursive: true });
    const target = join(tmp, "pair-plus-1500ms.json");
    const orig = readFileSync(target, "utf8");
    assert.ok(orig.includes('"candidate_count":0'));
    writeFileSync(target, orig.replace('"candidate_count":0', '"candidate_count":1'));
    assert.throws(() => readDoorstepClocks(tmp), /SHA-256 mismatch/);
  } finally {
    rmSync(tmp, { recursive: true, force: true });
  }
});

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readArchivePause } from "../lib/watch/archive-pause.mjs";

const BUNDLE_DIR = fileURLToPath(new URL("../public/watch/archive-pause", import.meta.url));

test("archive-pause bundle verifies all 4 disposable-archive stages and crash-matrix proofs", () => {
  const replay = readArchivePause(BUNDLE_DIR);
  assert.match(replay.digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(replay.stages.length, 4);

  const [s1, s2, s3, s4] = replay.stages;
  assert.equal(s1.id, "baseline");
  assert.equal(s1.doctor.verdict, "healthy");
  assert.equal(s1.doctor.visibleRoots, 1);

  assert.equal(s2.id, "paused");
  assert.equal(s2.doctor.verdict, "attention_required");
  assert.equal(s2.doctor.visibleRoots, 1);
  assert.equal(s2.doctor.unreferencedCount, 1);
  assert.equal(s2.verifyRoot1.readable, true);
  assert.equal(s2.verifyRoot2.readable, false);

  assert.equal(s3.id, "resumed");
  assert.equal(s3.doctor.verdict, "healthy");
  assert.equal(s3.doctor.visibleRoots, 2);
  assert.equal(s3.doctor.unreferencedCount, 0);
  assert.equal(s3.verifyRoot1.readable, true);
  assert.equal(s3.verifyRoot2.readable, true);
  assert.equal(s3.importOperation, "new");

  assert.equal(s4.id, "retried");
  assert.equal(s4.doctor.verdict, "healthy");
  assert.equal(s4.doctor.visibleRoots, 2);
  assert.equal(s4.importOperation, "idempotent_existing");
  assert.equal(s4.authoritySequence, s3.authoritySequence);
});

test("1-byte tampering on any native archive receipt fails SHA-256 verification", () => {
  const targets = [
    "stage-1-doctor.json",
    "stage-2-doctor.json",
    "stage-2-verify-root1.json",
    "stage-2-verify-root2.json",
    "stage-3-doctor.json",
    "stage-4-doctor.json",
    "root2-import.json",
    "root2-retry.json",
    "crash-matrix-publish.json",
  ];
  for (const name of targets) {
    const dir = mkdtempSync(join(tmpdir(), "fss-archive-pause-tamper-"));
    try {
      cpSync(BUNDLE_DIR, dir, { recursive: true });
      const target = join(dir, name);
      const buf = Buffer.from(readFileSync(target));
      buf[buf.length - 1] ^= 0x01;
      writeFileSync(target, buf);
      assert.throws(() => readArchivePause(dir), /SHA-256 mismatch/, `tampered ${name} must fail`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

test("host filesystem path leaked in doctor receipt is rejected even with re-sealed manifest", () => {
  const dir = mkdtempSync(join(tmpdir(), "fss-archive-pause-hostpath-"));
  try {
    cpSync(BUNDLE_DIR, dir, { recursive: true });
    const docPath = join(dir, "stage-1-doctor.json");
    const doc = JSON.parse(readFileSync(docPath, "utf8"));
    doc.root = "/data/tmp/leaked-disposable-archive";
    const updatedBytes = Buffer.from(JSON.stringify(doc, null, 2) + "\n");
    writeFileSync(docPath, updatedBytes);

    const manifestPath = join(dir, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["stage-1-doctor.json"] =
      "sha256:" + createHash("sha256").update(updatedBytes).digest("hex");
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(() => readArchivePause(dir), /must not leak host filesystem paths/);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
});

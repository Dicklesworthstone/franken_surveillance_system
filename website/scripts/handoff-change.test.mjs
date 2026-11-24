import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readHandoffChange } from "../lib/watch/handoff-change.mjs";

const source = fileURLToPath(new URL("../public/watch/handoff-change/", import.meta.url));
const intrusion = fileURLToPath(new URL("../public/watch/intrusion/", import.meta.url));

test("native resumes agree on shared handoff and separate unchanged vs changed anchors", () => {
  const replay = readHandoffChange(source, intrusion);
  assert.equal(replay.anchorBefore.sequence, 3);
  assert.equal(replay.anchorBefore.workspaceRevision, 0);
  assert.equal(replay.anchorBefore.invalidations, 0);
  assert.equal(replay.anchorAfter.sequence, 6);
  assert.equal(replay.anchorAfter.previousSequence, 3);
  assert.equal(replay.anchorAfter.workspaceRevision, 1);
  assert.ok(replay.anchorAfter.invalidations >= 6);
  assert.notEqual(replay.anchorBefore.authorityRoot, replay.anchorAfter.authorityRoot);
  assert.ok(replay.changedFields.length >= 6);
  assert.ok(replay.preservedItems.length >= 4);
  assert.ok(replay.invalidations.some((i) => i.kind === "assumption" && i.id === "assumption:anchor-current"));
  assert.ok(replay.invalidations.some((i) => i.kind === "affordance"));
  assert.ok(replay.invalidations.some((i) => i.kind === "claim" && i.id === "claim:deployment:imports"));
});

test("tampered payload digest, dropped invalidations, or swapped import fail verification", (t) => {
  const copy = mkdtempSync(join(tmpdir(), "fss-handoff-change-test-"));
  t.after(() => rmSync(copy, { recursive: true, force: true }));
  cpSync(source, copy, { recursive: true });

  function replace(file, content) {
    const buf = typeof content === "string" ? Buffer.from(content, "utf8") : content;
    writeFileSync(join(copy, file), buf);
    const manifest = JSON.parse(readFileSync(join(copy, "replay.json"), "utf8"));
    manifest.files[file] = createHash("sha256").update(buf).digest("hex");
    writeFileSync(join(copy, "replay.json"), JSON.stringify(manifest, null, 2) + "\n");
  }

  // 1. Mutating resume-after payload without updating payloadDigest must fail even when replay.json matches.
  const afterRaw = readFileSync(join(copy, "resume-after.json"), "utf8");
  const tamperedPayload = afterRaw.replace(
    "2 completed file imports are retained at this anchor.",
    "1 completed file import is retained at this anchor.",
  );
  assert.notEqual(tamperedPayload, afterRaw);
  replace("resume-after.json", tamperedPayload);
  assert.throws(() => readHandoffChange(copy, intrusion), /payloadDigest must match/);

  // 2. Dropping invalidations from resume-after while keeping payloadDigest valid must fail.
  const afterObj = JSON.parse(afterRaw);
  afterObj.executionBoundary.invalidated = [];
  replace("resume-after.json", JSON.stringify(afterObj) + "\n");
  assert.throws(() => readHandoffChange(copy, intrusion), /must report explicit invalidations/);

  // 3. Restoring resume-after and falsifying unchanged resume to claim an invalidation must fail.
  replace("resume-after.json", afterRaw);
  const beforeRaw = readFileSync(join(copy, "resume-before.json"), "utf8");
  const badBefore = JSON.parse(beforeRaw);
  badBefore.executionBoundary.invalidated = ["assumption assumption:anchor-current invalidated: fake"];
  replace("resume-before.json", JSON.stringify(badBefore) + "\n");
  assert.throws(() => readHandoffChange(copy, intrusion), /zero invalidations/);

  // 4. Restoring resume-before and forging porch-import.txt source digest must fail.
  replace("resume-before.json", beforeRaw);
  const porchRaw = readFileSync(join(copy, "porch-import.txt"), "utf8");
  const badPorch = porchRaw.replace(/verified_source_sha256=sha256:[0-9a-f]{64}/, "verified_source_sha256=sha256:" + "0".repeat(64));
  replace("porch-import.txt", badPorch);
  assert.throws(() => readHandoffChange(copy, intrusion), /porch-import verified_source_sha256/);
});

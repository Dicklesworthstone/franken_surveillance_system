import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readPrivateExport } from "../lib/watch/private-export.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const exportDir = join(web, "public/watch/private-export");
const dropoutDir = join(web, "public/watch/delivery-dropout");
const intrusionDir = join(web, "public/watch/intrusion");
const sha = (buf) => createHash("sha256").update(buf).digest("hex");

function withCopy(fn) {
  const dir = mkdtempSync(join(tmpdir(), "fss-private-export-"));
  try {
    cpSync(exportDir, dir, { recursive: true });
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("private-export verifies derivative lineage, zero disallowed pixels, zero leaked handles, and raw refusal", () => {
  const replay = readPrivateExport(exportDir, dropoutDir, intrusionDir);
  assert.equal(replay.pixelAudit.maskedNonFillInMask, 0);
  assert.equal(replay.pixelAudit.outsideMaskPixelDiffs, 0);
  assert.equal(replay.pixelAudit.embeddedSourceHandlesFound, 0);
  assert.equal(replay.refusal.refusalId, "ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001");
  assert.notEqual(replay.original.lineageDigest, replay.masked.lineageDigest);
  assert.ok(replay.agentPermissions.redactedDomains.includes("media-payloads"));
  assert.ok(!replay.agentPermissions.effectiveCapabilities.includes("CAP-READ-MEDIA-001"));
});

test("private-export verifier rejects tampered pixel inside masked-20.pgm via digest pin", () => {
  withCopy((dir) => {
    const pgmPath = join(dir, "masked-20.pgm");
    const raw = readFileSync(pgmPath);
    const headerEnd = raw.indexOf(Buffer.from("255\n")) + 4;
    raw[headerEnd + 50 * 640 + 500] = 200;
    writeFileSync(pgmPath, raw);
    assert.throws(() => readPrivateExport(dir, dropoutDir, intrusionDir), /masked-20\.pgm digest mismatch/);
  });
});

test("private-export verifier rejects disallowed pixel inside mask even when receipt and manifest hashes are forged", () => {
  withCopy((dir) => {
    const pgmPath = join(dir, "masked-20.pgm");
    const receiptPath = join(dir, "masked-20-pgm.txt");
    const manifestPath = join(dir, "replay.json");
    const raw = readFileSync(pgmPath);
    const headerEnd = raw.indexOf(Buffer.from("255\n")) + 4;
    raw[headerEnd + 50 * 640 + 500] = 200;
    writeFileSync(pgmPath, raw);
    const forgedPgmSha = sha(raw);
    const receipt = readFileSync(receiptPath, "utf8").replace(
      /^pgm_sha256=sha256:[0-9a-f]{64}$/m,
      `pgm_sha256=sha256:${forgedPgmSha}`,
    );
    writeFileSync(receiptPath, receipt);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["masked-20.pgm"] = forgedPgmSha;
    manifest.files["masked-20-pgm.txt"] = sha(Buffer.from(receipt, "utf8"));
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    assert.throws(
      () => readPrivateExport(dir, dropoutDir, intrusionDir),
      /disallowed non-fill pixels inside mask rectangle/,
    );
  });
});

test("private-export verifier rejects unauthorized source handle embedded in downloaded export even with forged hashes", () => {
  withCopy((dir) => {
    const jpgPath = join(dir, "masked-20.jpg");
    const receiptPath = join(dir, "masked-20-jpg.txt");
    const manifestPath = join(dir, "replay.json");
    const injected = Buffer.concat([readFileSync(jpgPath), Buffer.from("fss://proof/leaked")]);
    writeFileSync(jpgPath, injected);
    const forgedJpgSha = sha(injected);
    const receipt = readFileSync(receiptPath, "utf8")
      .replace(/^mjpeg_sha256=sha256:[0-9a-f]{64}$/m, `mjpeg_sha256=sha256:${forgedJpgSha}`)
      .replace(/^mjpeg_bytes=\d+$/m, `mjpeg_bytes=${injected.length}`);
    writeFileSync(receiptPath, receipt);
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["masked-20.jpg"] = forgedJpgSha;
    manifest.files["masked-20-jpg.txt"] = sha(Buffer.from(receipt, "utf8"));
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2));
    assert.throws(
      () => readPrivateExport(dir, dropoutDir, intrusionDir),
      /contains unauthorized source handle/,
    );
  });
});

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  readContactSheet,
  verifyMomentConsistency,
} from "../lib/watch/contact-sheet.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const dir = join(web, "public/watch/contact-sheet");
const evidenceDir = join(web, "public/evidence");
const filmsDir = join(web, "public/films");

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function withTempCopy(fn) {
  const scratch = mkdtempSync(join(tmpdir(), "fss-contact-sheet-test-"));
  try {
    cpSync(dir, scratch, { recursive: true });
    return fn(scratch);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

test("contact-sheet verifies all 4 moments, 12 camera plates, fss-file extract receipts, and source MJPEG/MP4 digests", () => {
  const sheet = readContactSheet(dir, evidenceDir, filmsDir);
  assert.equal(sheet.site, "site:juniper-demo");
  assert.equal(sheet.moments.length, 4);
  for (const m of sheet.moments) {
    assert.equal(m.cameras.length, 3);
    assert.equal(m.filmFrame, m.nativeSegment * 3);
    for (const c of m.cameras) {
      assert.ok(c.sourceCheckLumaMae < 3.0, `unexpected high MAE ${c.sourceCheckLumaMae}`);
      assert.match(c.importIdentity, /^sha256:[a-f0-9]{64}$/);
      assert.match(c.mjpegSha256, /^[a-f0-9]{64}$/);
      assert.match(c.filmSha256, /^[a-f0-9]{64}$/);
    }
  }
});

test("contact-sheet verifier rejects a swapped camera thumbnail even when manifest hashes are forged", () => {
  withTempCopy((root) => {
    // Replace Porch's native JPEG with Garden's native JPEG and forge manifest hashes!
    const porchName = "delivery-porch-porch-native.jpg";
    const gardenBuf = readFileSync(join(root, "delivery-porch-garden-native.jpg"));
    writeFileSync(join(root, porchName), gardenBuf);

    const manifestPath = join(root, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files[porchName] = { sha256: sha256Hex(gardenBuf), bytes: gardenBuf.length };
    manifest.moments[0].cameras[0].nativeSha256 = sha256Hex(gardenBuf);
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(
      () => readContactSheet(root),
      /duplicate native thumbnail digest/,
    );
  });
});

test("contact-sheet verifier rejects a modified native JPEG whose extract receipt disagrees, even with forged manifest", () => {
  withTempCopy((root) => {
    const name = "wildlife-bins-garden-native.jpg";
    const raw = Buffer.from(readFileSync(join(root, name)));
    raw[raw.length - 6] ^= 0xaa;
    writeFileSync(join(root, name), raw);

    const manifestPath = join(root, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files[name] = { sha256: sha256Hex(raw), bytes: raw.length };
    manifest.moments[2].cameras[1].nativeSha256 = sha256Hex(raw);
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(
      () => readContactSheet(root),
      /extracted_sha256 disagrees with wildlife-bins-garden-native\.jpg/,
    );
  });
});

test("verifyMomentConsistency refuses frame-number ratio mismatch or out-of-bounds source MAE", () => {
  const sheet = readContactSheet(dir);
  const badRatio = structuredClone(sheet.moments[0]);
  badRatio.filmFrame = badRatio.nativeSegment * 2;
  assert.throws(() => verifyMomentConsistency(badRatio), /film\/native frame ratio mismatch/);

  const badMae = structuredClone(sheet.moments[0]);
  badMae.cameras[0].sourceCheckLumaMae = 19.5;
  assert.throws(() => verifyMomentConsistency(badMae), /luma MAE out of bounds/);
});

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const HOST_PATH_RE = /\/(?:data|home|tmp|Users)\//;
const EXPECTED_CAMERA_IDS = ["porch", "garden", "drive"];

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function parseKv(text) {
  const out = {};
  for (const line of text.split(/\r?\n/)) {
    const idx = line.indexOf("=");
    if (idx > 0) out[line.slice(0, idx)] = line.slice(idx + 1);
  }
  return out;
}

function splitMjpegFrames(buf) {
  const frames = [];
  let pos = 0;
  while (pos < buf.length) {
    const start = buf.indexOf(Buffer.from([0xff, 0xd8]), pos);
    if (start < 0) break;
    const end = buf.indexOf(Buffer.from([0xff, 0xd9]), start + 2);
    if (end < 0) break;
    frames.push(buf.subarray(start, end + 2));
    pos = end + 2;
  }
  return frames;
}

/**
 * Pure consistency check on a moment's three camera plates:
 * enforces frame-number arithmetic (filmFrame === nativeSegment * 3), distinct camera plates,
 * source-check MAE bounds, and complete SHA-256 source digests.
 */
export function verifyMomentConsistency(moment) {
  assert.equal(moment.cameras.length, 3, `moment ${moment.id} must have exactly 3 cameras`);
  const camIds = moment.cameras.map((c) => c.cameraId);
  assert.deepEqual(camIds, EXPECTED_CAMERA_IDS, `moment ${moment.id} camera ordering mismatch`);
  assert.equal(moment.filmFrame, moment.nativeSegment * 3, `moment ${moment.id} film/native frame ratio mismatch`);

  const seenNative = new Set();
  const seenPrint = new Set();
  for (const cam of moment.cameras) {
    assert.equal(cam.nativeSegment, moment.nativeSegment, `${moment.id}/${cam.cameraId} segment mismatch`);
    assert.equal(cam.filmFrame, moment.filmFrame, `${moment.id}/${cam.cameraId} film frame mismatch`);
    assert.match(cam.mjpegSha256, /^[a-f0-9]{64}$/, `${moment.id}/${cam.cameraId} invalid mjpegSha256`);
    assert.match(cam.filmSha256, /^[a-f0-9]{64}$/, `${moment.id}/${cam.cameraId} invalid filmSha256`);
    assert.match(cam.nativeSha256, /^[a-f0-9]{64}$/, `${moment.id}/${cam.cameraId} invalid nativeSha256`);
    assert.match(cam.printSha256, /^[a-f0-9]{64}$/, `${moment.id}/${cam.cameraId} invalid printSha256`);
    assert.ok(
      typeof cam.sourceCheckLumaMae === "number" && cam.sourceCheckLumaMae >= 0 && cam.sourceCheckLumaMae <= 8.0,
      `${moment.id}/${cam.cameraId} print-vs-native luma MAE out of bounds: ${cam.sourceCheckLumaMae}`,
    );
    assert.ok(!seenNative.has(cam.nativeSha256), `duplicate native thumbnail digest in ${moment.id}`);
    assert.ok(!seenPrint.has(cam.printSha256), `duplicate print thumbnail digest in ${moment.id}`);
    seenNative.add(cam.nativeSha256);
    seenPrint.add(cam.printSha256);
  }
}

/**
 * Load and cryptographically verify the Juniper House printable contact-sheet bundle.
 * When `evidenceDir` and `filmsDir` are provided (at build/test time), checks every native
 * thumbnail byte-for-byte against its exact frame in `public/evidence/<asset>.mjpeg` and every
 * film SHA-256 against `public/films/<asset>.mp4`.
 */
export function readContactSheet(dir, evidenceDir = null, filmsDir = null) {
  const manifestBuf = readFileSync(join(dir, "replay.json"));
  const manifestText = manifestBuf.toString("utf8");
  assert.ok(!HOST_PATH_RE.test(manifestText), "replay.json must not contain host paths");
  assert.ok(!/\balder\b/i.test(manifestText), "replay.json must not contain retired estate name");

  const manifest = JSON.parse(manifestText);
  assert.equal(manifest.schema, "fss.juniper_contact_sheet.v1", "unexpected contact-sheet schema");
  assert.equal(manifest.site, "site:juniper-demo", "unexpected deployment site");
  assert.equal(manifest.nativeFps, 4, "expected 4 fps native rate");
  assert.equal(manifest.filmFps, 12, "expected 12 fps film rate");
  assert.ok(Array.isArray(manifest.moments) && manifest.moments.length >= 3, "expected at least 3 selectable moments");

  const expectedFiles = new Set();
  for (const m of manifest.moments) {
    verifyMomentConsistency(m);
    for (const cam of m.cameras) {
      expectedFiles.add(cam.nativeFile);
      expectedFiles.add(cam.printFile);
      expectedFiles.add(cam.extractReceipt);
    }
  }

  const actualFiles = Object.keys(manifest.files ?? {}).sort();
  assert.deepEqual(actualFiles, [...expectedFiles].sort(), "manifest file inventory mismatch");

  const blobs = new Map();
  for (const name of actualFiles) {
    const buf = readFileSync(join(dir, name));
    const meta = manifest.files[name];
    assert.equal(buf.length, meta.bytes, `${name} byte length mismatch`);
    assert.equal(sha256Hex(buf), meta.sha256, `${name} SHA-256 mismatch`);
    if (name.endsWith(".txt") || name.endsWith(".json")) {
      const txt = buf.toString("utf8");
      assert.ok(!HOST_PATH_RE.test(txt), `${name} must not contain host paths`);
      assert.ok(!/\balder\b/i.test(txt), `${name} must not contain retired estate name`);
    }
    blobs.set(name, buf);
  }

  let evIndex = null;
  const mjpegCache = new Map();
  const filmHashCache = new Map();
  if (evidenceDir) {
    const idxBuf = readFileSync(join(evidenceDir, "index.json"));
    assert.equal(sha256Hex(idxBuf), manifest.sourceReferences.evidenceIndexSha256, "evidence/index.json digest drift");
    evIndex = JSON.parse(idxBuf.toString("utf8"));
  }
  if (filmsDir) {
    const rigBuf = readFileSync(join(filmsDir, "rig.json"));
    assert.equal(sha256Hex(rigBuf), manifest.sourceReferences.rigSha256, "films/rig.json digest drift");
  }

  const moments = manifest.moments.map((m) => ({
    ...m,
    cameras: m.cameras.map((cam) => {
      const nativeBuf = blobs.get(cam.nativeFile);
      const printBuf = blobs.get(cam.printFile);
      const receiptText = blobs.get(cam.extractReceipt).toString("utf8");
      const kv = parseKv(receiptText);

      // Verify JPEG headers (SOI + EOI) and native fss-file extract receipt bindings.
      assert.equal(nativeBuf[0], 0xff, `${cam.nativeFile} missing JPEG SOI`);
      assert.equal(nativeBuf[1], 0xd8, `${cam.nativeFile} missing JPEG SOI`);
      assert.equal(printBuf[0], 0xff, `${cam.printFile} missing JPEG SOI`);
      assert.equal(printBuf[1], 0xd8, `${cam.printFile} missing JPEG SOI`);

      assert.equal(kv.operation, "extract", `${cam.extractReceipt} unexpected operation`);
      assert.equal(kv.import_identity, cam.importIdentity, `${cam.extractReceipt} import_identity mismatch`);
      assert.equal(kv.import_root, cam.importRoot, `${cam.extractReceipt} import_root mismatch`);
      assert.equal(kv.input_sha256, `sha256:${cam.mjpegSha256}`, `${cam.extractReceipt} input_sha256 mismatch`);
      assert.equal(Number(kv.extracted_segment), cam.nativeSegment, `${cam.extractReceipt} extracted_segment mismatch`);
      assert.equal(
        kv.extracted_sha256,
        `sha256:${sha256Hex(nativeBuf)}`,
        `${cam.extractReceipt} extracted_sha256 disagrees with ${cam.nativeFile}`,
      );
      assert.equal(cam.nativeSha256, sha256Hex(nativeBuf), `${cam.nativeFile} manifest digest mismatch`);
      assert.equal(cam.printSha256, sha256Hex(printBuf), `${cam.printFile} manifest digest mismatch`);
      assert.equal(kv.deployment_mutated, "false", `${cam.extractReceipt} must be read-only`);

      // Verify directly against source MJPEG and MP4 files when available!
      if (evidenceDir) {
        const idxView = evIndex[m.caseId].views[cam.cameraId];
        assert.equal(cam.importIdentity, idxView.importId, `${m.id}/${cam.cameraId} importId drift vs evidence/index.json`);
        if (!mjpegCache.has(cam.asset)) {
          const srcBuf = readFileSync(join(evidenceDir, `${cam.asset}.mjpeg`));
          mjpegCache.set(cam.asset, {
            sha256: sha256Hex(srcBuf),
            frames: splitMjpegFrames(srcBuf),
          });
        }
        const cached = mjpegCache.get(cam.asset);
        assert.equal(cam.mjpegSha256, cached.sha256, `${cam.asset}.mjpeg digest mismatch`);
        assert.ok(
          nativeBuf.equals(cached.frames[cam.nativeSegment]),
          `${cam.nativeFile} does not match exact frame ${cam.nativeSegment} in ${cam.asset}.mjpeg`,
        );
      }

      if (filmsDir) {
        if (!filmHashCache.has(cam.asset)) {
          filmHashCache.set(cam.asset, sha256Hex(readFileSync(join(filmsDir, `${cam.asset}.mp4`))));
        }
        assert.equal(
          cam.filmSha256,
          filmHashCache.get(cam.asset),
          `${cam.asset}.mp4 digest mismatch vs films directory`,
        );
      }

      return {
        ...cam,
        printUrl: `/watch/contact-sheet/${cam.printFile}`,
        nativeUrl: `/watch/contact-sheet/${cam.nativeFile}`,
        receiptUrl: `/watch/contact-sheet/${cam.extractReceipt}`,
      };
    }),
  }));

  const digest = sha256Hex(manifestBuf).slice(0, 16);

  return {
    digest,
    site: manifest.site,
    nativeFps: manifest.nativeFps,
    filmFps: manifest.filmFps,
    durationSeconds: manifest.durationSeconds,
    sitePlan: manifest.sitePlan,
    cameras: manifest.cameras,
    moments,
    manifestUrl: "/watch/contact-sheet/replay.json",
  };
}

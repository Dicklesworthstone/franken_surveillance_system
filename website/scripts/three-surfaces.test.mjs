import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import {
  readThreeSurfaces,
  verifyThreeSurfacesPhysics,
} from "../lib/watch/three-surfaces.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const dir = join(web, "public/watch/three-surfaces");
const courtDir = join(web, "public/court");

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function withTempCopy(fn) {
  const scratch = mkdtempSync(join(tmpdir(), "fss-three-surfaces-test-"));
  try {
    cpSync(dir, scratch, { recursive: true });
    return fn(scratch);
  } finally {
    rmSync(scratch, { recursive: true, force: true });
  }
}

test("three-surfaces verifies all free-flight contact times, fixed camera/pass invariants, and synchronized strips", () => {
  const replay = readThreeSurfaces(dir, courtDir);
  assert.equal(replay.surfaces.length, 3);
  const [hard, rubber, turf] = replay.surfaces;
  assert.equal(hard.rebound, 0.82);
  assert.equal(rubber.rebound, 0.62);
  assert.equal(turf.rebound, 0.39);
  assert.equal(hard.physics.firstContactSeconds, rubber.physics.firstContactSeconds);
  assert.equal(hard.physics.firstContactSeconds, turf.physics.firstContactSeconds);
  assert.equal(hard.physics.caught, true);
  assert.equal(hard.physics.contactsAtArrival, 1);
  assert.equal(rubber.physics.caught, false);
  assert.equal(turf.physics.caught, false);
  assert.equal(turf.physics.contactsAtArrival, 2);
  assert.ok(hard.synchronizedFilm && turf.synchronizedFilm);
});

test("verifyThreeSurfacesPhysics refuses tampered free-flight contact time or altered fixed speed", () => {
  const manifest = JSON.parse(readFileSync(join(dir, "replay.json"), "utf8"));
  const settingsById = Object.fromEntries(
    manifest.surfaces.map((s) => [s.id, JSON.parse(readFileSync(join(dir, s.settingsFile), "utf8"))]),
  );

  const badContact = structuredClone(settingsById);
  badContact.turf.physics.contactTimesSeconds[1] += 0.08;
  assert.throws(
    () => verifyThreeSurfacesPhysics(manifest, badContact),
    /contact #2.*disagrees with free flight/,
  );

  const badSpeed = structuredClone(settingsById);
  badSpeed.rubber.fixedPassParameters.speedMps = 5.4;
  assert.throws(
    () => verifyThreeSurfacesPhysics(manifest, badSpeed),
    /altered fixed pass parameters/,
  );
});

test("three-surfaces verifier rejects duplicating hard reference plate into turf slot even with forged hashes", () => {
  withTempCopy((root) => {
    const hardBuf = readFileSync(join(root, "surface-hard-ref.jpg"));
    writeFileSync(join(root, "surface-turf-ref.jpg"), hardBuf);

    const setPath = join(root, "surface-turf.json");
    const setObj = JSON.parse(readFileSync(setPath, "utf8"));
    setObj.referenceImage.sha256 = sha256Hex(hardBuf);
    setObj.referenceImage.bytes = hardBuf.length;
    const setBuf = Buffer.from(JSON.stringify(setObj, null, 2) + "\n");
    writeFileSync(setPath, setBuf);

    const manifestPath = join(root, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["surface-turf-ref.jpg"] = { sha256: sha256Hex(hardBuf), bytes: hardBuf.length };
    manifest.files["surface-turf.json"] = { sha256: sha256Hex(setBuf), bytes: setBuf.length };
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(() => readThreeSurfaces(root), /duplicate surface reference image/);
  });
});

test("three-surfaces verifier rejects forged surface-turf.json claiming caught=true", () => {
  withTempCopy((root) => {
    const setPath = join(root, "surface-turf.json");
    const setObj = JSON.parse(readFileSync(setPath, "utf8"));
    setObj.physics.caught = true;
    const setBuf = Buffer.from(JSON.stringify(setObj, null, 2) + "\n");
    writeFileSync(setPath, setBuf);

    const manifestPath = join(root, "replay.json");
    const manifest = JSON.parse(readFileSync(manifestPath, "utf8"));
    manifest.files["surface-turf.json"] = { sha256: sha256Hex(setBuf), bytes: setBuf.length };
    writeFileSync(manifestPath, JSON.stringify(manifest, null, 2) + "\n");

    assert.throws(() => readThreeSurfaces(root), /caught outcome disagrees with passAt/);
  });
});

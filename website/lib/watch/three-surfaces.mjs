import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { G } from "../motion.js";
import { flight, passAt, radius, release } from "../pass.js";

const HOST_PATH_RE = /\/(?:data|home|tmp|Users)\//;
const EXPECTED_SURFACE_IDS = ["hard", "rubber", "turf"];

function sha256Hex(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

/**
 * Pure analytical free-flight verifier: confirms all stored contact times, arrival height,
 * and cue positions agree with exact free-flight + restitution kinematics (`lib/pass.js`)
 * while holding release, speed, spacing, and height fixed across all three surfaces.
 */
export function verifyThreeSurfacesPhysics(manifest, settingsById) {
  const fixed = manifest.fixedPassParameters;
  assert.equal(fixed.releaseSeconds, release, "fixed release time mismatch");
  assert.equal(fixed.style, "bounce", "expected bounce pass style");
  assert.equal(fixed.speedMps, 4.8, "fixed speed mismatch");
  assert.equal(fixed.spacingM, 4.2, "fixed spacing mismatch");
  assert.equal(fixed.passerHeightM, 1.8, "fixed passer height mismatch");

  const firstContacts = new Set();
  const seenCoefficients = new Set();

  for (const sid of EXPECTED_SURFACE_IDS) {
    const s = settingsById[sid];
    assert.ok(s, `missing settings file for surface ${sid}`);
    assert.equal(s.schema, "fss.juniper_surface_reference.v1", `${sid} schema mismatch`);
    assert.deepEqual(s.fixedPassParameters, fixed, `${sid} altered fixed pass parameters`);
    assert.deepEqual(s.camera, manifest.camera, `${sid} altered locked camera geometry`);
    assert.ok(!seenCoefficients.has(s.authoredRestitution), `duplicate restitution coefficient on ${sid}`);
    seenCoefficients.add(s.authoredRestitution);

    const params = {
      name: s.name,
      style: fixed.style,
      spacing: fixed.spacingM,
      speed: fixed.speedMps,
      rebound: s.authoredRestitution,
      height: fixed.passerHeightM,
    };
    const f = flight(params);
    const expectedFirst = release + f.first;
    const expectedArrival = release + f.travel;
    assert.ok(
      Math.abs(s.physics.firstContactSeconds - expectedFirst) < 1e-4,
      `${sid} first contact ${s.physics.firstContactSeconds} disagrees with free flight ${expectedFirst}`,
    );
    assert.ok(
      Math.abs(s.physics.arrivalSeconds - expectedArrival) < 1e-4,
      `${sid} arrival ${s.physics.arrivalSeconds} disagrees with drag travel ${expectedArrival}`,
    );
    firstContacts.add(s.physics.firstContactSeconds.toFixed(4));

    // Verify subsequent rebound contact times against exact free-flight series t_{k+1} = t_k + 2*v_up/G!
    let tExpected = expectedFirst;
    let up = f.impactSpeed * s.authoredRestitution;
    for (let k = 0; k < s.physics.contactTimesSeconds.length; k++) {
      assert.ok(
        Math.abs(s.physics.contactTimesSeconds[k] - tExpected) < 2e-4,
        `${sid} contact #${k + 1} (${s.physics.contactTimesSeconds[k]}) disagrees with free flight (${tExpected})`,
      );
      tExpected += (2 * up) / G;
      up *= s.authoredRestitution;
    }

    const qArr = passAt(params, expectedArrival);
    assert.equal(s.physics.caught, qArr.caught, `${sid} caught outcome disagrees with passAt`);
    assert.ok(
      Math.abs(s.physics.arrivalHeightM - qArr.crossing.y) < 1e-3,
      `${sid} arrivalHeightM disagrees with passAt`,
    );

    // Verify every cue coordinate against passAt(params, cue.timeSeconds).
    assert.equal(s.cues.length, manifest.cues.length, `${sid} cue count mismatch`);
    for (const cue of s.cues) {
      const q = passAt(params, cue.timeSeconds);
      assert.ok(Math.abs(cue.ballX - q.ball.x) < 1e-3, `${sid}/${cue.cueId} ballX mismatch`);
      assert.ok(Math.abs(cue.ballY - q.ball.y) < 1e-3, `${sid}/${cue.cueId} ballY mismatch`);
      assert.ok(cue.ballY >= radius - 1e-4, `${sid}/${cue.cueId} ball below floor`);
      assert.equal(cue.contacts, q.ball.contacts, `${sid}/${cue.cueId} contact count mismatch`);
      assert.equal(cue.phase, q.phase, `${sid}/${cue.cueId} phase mismatch`);
    }
  }

  // All three surfaces MUST share the exact same first free-flight contact time!
  assert.equal(firstContacts.size, 1, "all three surfaces must share identical first free-flight contact time");
  assert.equal(settingsById.hard.physics.caught, true, "hard court (e=0.82) must produce a caught one-contact pass");
  assert.equal(settingsById.hard.physics.contactsAtArrival, 1, "hard court must have 1 contact at catch plane");
  assert.equal(settingsById.turf.physics.caught, false, "soft turf (e=0.39) must produce a missed catch");
  assert.ok(settingsById.turf.physics.contactsAtArrival >= 2, "soft turf must have >= 2 contacts before arrival");
}

/**
 * Load and cryptographically verify the Juniper House three-surfaces exhibit.
 */
export function readThreeSurfaces(dir, courtDir = null) {
  const manifestBuf = readFileSync(join(dir, "replay.json"));
  const manifestText = manifestBuf.toString("utf8");
  assert.ok(!HOST_PATH_RE.test(manifestText), "replay.json must not contain host paths");
  assert.ok(!/\balder\b/i.test(manifestText), "replay.json must not contain retired estate name");

  const manifest = JSON.parse(manifestText);
  assert.equal(manifest.schema, "fss.juniper_three_surfaces.v1", "unexpected three-surfaces schema");
  assert.deepEqual(
    manifest.surfaces.map((s) => s.id),
    EXPECTED_SURFACE_IDS,
    "expected hard, rubber, and turf surfaces",
  );

  const blobs = new Map();
  for (const [name, meta] of Object.entries(manifest.files ?? {})) {
    const buf = readFileSync(join(dir, name));
    assert.equal(buf.length, meta.bytes, `${name} byte length mismatch`);
    assert.equal(sha256Hex(buf), meta.sha256, `${name} SHA-256 mismatch`);
    if (name.endsWith(".json")) {
      const txt = buf.toString("utf8");
      assert.ok(!HOST_PATH_RE.test(txt), `${name} must not contain host paths`);
      assert.ok(!/\balder\b/i.test(txt), `${name} must not contain retired estate name`);
    }
    blobs.set(name, buf);
  }

  if (courtDir) {
    for (const [asset, expectedSha] of Object.entries(manifest.rigAssetSha256 ?? {})) {
      const actual = sha256Hex(readFileSync(join(courtDir, asset)));
      assert.equal(actual, expectedSha, `court rig asset ${asset} SHA-256 drift`);
    }
  }

  const settingsById = {};
  const seenRefHashes = new Set();
  const surfaces = manifest.surfaces.map((s) => {
    const settingsObj = JSON.parse(blobs.get(s.settingsFile).toString("utf8"));
    const refBuf = blobs.get(s.referenceFile);
    assert.ok(refBuf && refBuf[0] === 0xff && refBuf[1] === 0xd8, `${s.referenceFile} missing JPEG header`);
    assert.equal(settingsObj.referenceImage.file, s.referenceFile, `${s.id} referenceFile mismatch`);
    assert.equal(settingsObj.referenceImage.sha256, sha256Hex(refBuf), `${s.id} referenceImage sha256 mismatch`);
    assert.ok(!seenRefHashes.has(settingsObj.referenceImage.sha256), `duplicate surface reference image on ${s.id}`);
    seenRefHashes.add(settingsObj.referenceImage.sha256);

    for (const cue of settingsObj.cues) {
      const cb = blobs.get(cue.imageFile);
      assert.ok(cb && cb[0] === 0xff && cb[1] === 0xd8, `${cue.imageFile} missing JPEG header`);
      assert.equal(cue.imageSha256, sha256Hex(cb), `${cue.imageFile} sha256 mismatch`);
    }

    let film = null;
    if (settingsObj.synchronizedFilm) {
      const mp4Buf = blobs.get(settingsObj.synchronizedFilm.file);
      assert.ok(mp4Buf && mp4Buf.length > 2000, `${settingsObj.synchronizedFilm.file} invalid MP4`);
      assert.equal(settingsObj.synchronizedFilm.sha256, sha256Hex(mp4Buf), `${settingsObj.synchronizedFilm.file} sha256 mismatch`);
      film = {
        ...settingsObj.synchronizedFilm,
        url: `/watch/three-surfaces/${settingsObj.synchronizedFilm.file}`,
      };
    }

    settingsById[s.id] = settingsObj;
    return {
      ...s,
      settingsUrl: `/watch/three-surfaces/${s.settingsFile}`,
      referenceUrl: `/watch/three-surfaces/${s.referenceFile}`,
      referenceSha256: settingsObj.referenceImage.sha256,
      synchronizedFilm: film,
      cues: settingsObj.cues.map((c) => ({
        ...c,
        imageUrl: `/watch/three-surfaces/${c.imageFile}`,
      })),
    };
  });

  verifyThreeSurfacesPhysics(manifest, settingsById);

  return {
    digest: sha256Hex(manifestBuf).slice(0, 16),
    site: manifest.site,
    camera: manifest.camera,
    fixedPassParameters: manifest.fixedPassParameters,
    cues: manifest.cues,
    surfaces,
    manifestUrl: "/watch/three-surfaces/replay.json",
  };
}

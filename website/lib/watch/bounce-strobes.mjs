import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";
import { conditions, frameRate, passAt } from "../pass.js";
import { project as projectStereo } from "../stereo.js";

const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");
const sha256Pin = (buf) => "sha256:" + sha256Hex(buf);

/**
 * Cryptographically verify and load the Juniper House 'Freeze a bounce into a sequence of poses'
 * chronophotograph bundle (`public/watch/bounce-strobes/`, fss-juniper-strobes-jz7aw).
 */
export function readBounceStrobes(directory) {
  const read = (name) => readFileSync(join(directory, name));
  const manifestBytes = read("replay.json");
  const manifest = JSON.parse(manifestBytes);

  assert.equal(manifest.schema, "fss.website.bounce_strobes.v1");
  assert.equal(manifest.fps, frameRate);
  assert.deepEqual(manifest.plateSize, [1280, 720]);
  assert.equal(manifest.exposures.length, 6, "Must contain exactly six exposures from release to capture");

  const checked = (name) => {
    const data = read(name);
    assert.ok(Object.hasOwn(manifest.files, name), `Manifest missing SHA-256 for ${name}`);
    assert.equal(sha256Pin(data), manifest.files[name], `${name} SHA-256 mismatch`);
    return data;
  };

  checked(manifest.assets.chronophotograph);
  checked(manifest.assets.staticFloorPlate);

  // Verify mathematical proof that the static floor was composited ONCE (0 channel drift on floor controls).
  const fp = manifest.floorSingleCompositeProof;
  assert.equal(fp.floorCompositeCount, 1, "Static floor must be composited exactly once");
  assert.equal(fp.maxAbsChannelDiffAcrossControls, 0, "Static floor control patches must have 0 RGB drift");
  assert.ok(fp.controlPatches.length >= 3, "At least 3 static floor control patches required");
  for (const patch of fp.controlPatches) {
    assert.equal(patch.changedPixels, 0, `Static floor patch ${patch.id} was modified`);
    assert.equal(patch.maxAbsChannelDiff, 0, `Static floor patch ${patch.id} drifted`);
    assert.ok(patch.pixelCount > 1000, `Static floor patch ${patch.id} too small`);
  }
  assert.ok(fp.foregroundPixelsComposited > 20_000, "Foreground actor+ball silhouettes must be non-empty");
  assert.ok(fp.untouchedFraction > 0.5, "Static floor and garden background must remain untouched");

  // Cross-check every exposure timestamp, position, phase, and camera-pair projection against pass.js + stereo.js.
  const passParams = conditions[0];
  const baseState = passAt(passParams, 0);
  assert.ok(
    Math.abs(manifest.physicsTimeline.releaseSeconds - baseState.release) < 1e-5,
    "Release timestamp drift vs pass.js",
  );
  assert.ok(
    Math.abs(manifest.physicsTimeline.firstContactSeconds - baseState.contact) < 1e-5,
    "Floor contact timestamp drift vs pass.js",
  );
  assert.ok(
    Math.abs(manifest.physicsTimeline.arrivalSeconds - baseState.arrival) < 1e-5,
    "Catch arrival timestamp drift vs pass.js",
  );

  let prevFrame = -1;
  for (const exp of manifest.exposures) {
    assert.ok(exp.frame > prevFrame, `Exposure frames must be strictly increasing (${exp.frame} <= ${prevFrame})`);
    prevFrame = exp.frame;

    const expectedTime = exp.frame / frameRate;
    assert.ok(
      Math.abs(exp.timeSeconds - expectedTime) < 1e-5,
      `Exposure ${exp.id} time ${exp.timeSeconds} != frame/24 (${expectedTime})`,
    );

    const q = passAt(passParams, expectedTime);
    assert.equal(exp.phase, q.phase, `Exposure ${exp.id} phase mismatch vs pass.js`);
    assert.equal(exp.contacts, q.ball.contacts, `Exposure ${exp.id} contact count mismatch vs pass.js`);
    assert.ok(
      Math.hypot(exp.ballMetres[0] - q.ball.x, exp.ballMetres[1] - q.ball.y) < 1e-3,
      `Exposure ${exp.id} ball metres mismatch vs pass.js`,
    );

    for (const cam of ["garden", "patio"]) {
      const view = exp.pair[cam];
      checked(view.image);
      assert.ok(
        Math.abs(view.filmPtsSeconds - expectedTime) < 1e-3,
        `Exposure ${exp.id} ${cam} film PTS ${view.filmPtsSeconds} disagrees with ${expectedTime}`,
      );
      const [pu, pv] = projectStereo(cam, [q.ball.x, q.ball.y, 0]);
      assert.ok(
        Math.hypot(view.projectedBallPx[0] - pu, view.projectedBallPx[1] - pv) < 0.25,
        `Exposure ${exp.id} ${cam} projected pixel drift`,
      );
    }
    assert.ok(
      Math.abs(exp.pair.garden.filmPtsSeconds - exp.pair.patio.filmPtsSeconds) < 1e-4,
      `Exposure ${exp.id} Garden and Patio film PTS disagree`,
    );
  }

  // Must span from before/at release through floor contact to caught capture.
  assert.equal(manifest.exposures[0].contacts, 0, "First exposure must precede floor contact");
  assert.equal(manifest.exposures.at(-1).phase, "Caught", "Final exposure must show captured pose");
  assert.ok(
    manifest.exposures.some((e) => e.contacts === 0 && Math.abs(e.timeSeconds - baseState.contact) < 0.025),
    "One exposure must capture the floor contact instant",
  );

  return {
    ...manifest,
    digest: sha256Hex(manifestBytes),
  };
}

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const sha256Hex = (bytes) => createHash("sha256").update(bytes).digest("hex");
const sha256Pin = (bytes) => "sha256:" + sha256Hex(bytes);

const parseKv = (text) =>
  Object.fromEntries(
    text
      .trim()
      .split("\n")
      .filter((line) => line.includes("="))
      .map((line) => {
        const at = line.indexOf("=");
        return [line.slice(0, at), line.slice(at + 1)];
      }),
  );

/**
 * Cryptographically verify and read the Juniper House 'Two clocks at the doorstep'
 * exhibit bundle (`public/watch/doorstep-clocks/`, fss-juniper-clock-4l5oi).
 */
export function readDoorstepClocks(directory) {
  const read = (name) => readFileSync(join(directory, name));
  const manifestBytes = read("replay.json");
  const manifest = JSON.parse(manifestBytes);
  assert.equal(manifest.schema, "fss.website.doorstep_clocks.v1");
  assert.equal(manifest.timeGateNs, 500_000_000);
  assert.equal(manifest.distanceGateMetres, 1);
  assert.equal(manifest.captureUncertaintyNs, 1_000_000);

  const checked = (name) => {
    const data = read(name);
    assert.ok(Object.hasOwn(manifest.files, name), `Manifest missing digest for ${name}`);
    assert.equal(sha256Pin(data), manifest.files[name], `${name} SHA-256 mismatch`);
    return data;
  };

  checked(manifest.sources.drive.still);
  checked(manifest.sources.porch.still);

  const porchKv = parseKv(checked("porch-import.txt").toString("utf8"));
  assert.equal(porchKv.verified_source_sha256, manifest.sources.porch.sha256);
  assert.equal(porchKv.media_format, "mjpeg");
  assert.equal(porchKv.capture_time_class, "operator_assumption");

  const baseNs = BigInt(manifest.baseCaptureNs);
  const seenDriveImports = new Set();
  let insideCount = 0;
  let outsideCount = 0;
  let sharedGroundDistance = null;

  const steps = manifest.steps.map((step) => {
    const driveKv = parseKv(checked(step.driveImportFile).toString("utf8"));
    assert.equal(driveKv.verified_source_sha256, manifest.sources.drive.sha256, "Pixels must never change");
    assert.equal(driveKv.import_identity, step.driveImportIdentity);
    assert.equal(driveKv.import_root, step.driveImportRoot);
    assert.equal(porchKv.import_identity, step.porchImportIdentity);
    assert.equal(porchKv.import_root, step.porchImportRoot);
    assert.ok(!seenDriveImports.has(driveKv.import_identity), `Duplicate drive import generation at ${step.id}`);
    seenDriveImports.add(driveKv.import_identity);

    const pairText = checked(step.pairReportFile).toString("utf8");
    const pair = JSON.parse(pairText);
    assert.equal(pair.format, "fss.recorded_corroboration_report.v1");
    assert.equal(pair.time_gate_ns, manifest.timeGateNs);
    assert.equal(pair.distance_gate, manifest.distanceGateMetres);
    assert.equal(pair.policy_digest, manifest.policyDigest, "Live policy must not change across clock steps");

    const driveCam = pair.cameras.find((c) => c.camera === "drive");
    const porchCam = pair.cameras.find((c) => c.camera === "porch");
    assert.equal(driveCam.import_identity, driveKv.import_identity);
    assert.equal(driveCam.import_root, driveKv.import_root);
    assert.equal(porchCam.import_identity, porchKv.import_identity);
    assert.equal(porchCam.import_root, porchKv.import_root);
    assert.equal(driveCam.frames_decoded, 48);
    assert.equal(porchCam.frames_decoded, 48);

    const driveIdx = pair.entries.findIndex((e) => e.camera === "drive" && e.segment === 23);
    const porchIdx = pair.entries.findIndex((e) => e.camera === "porch" && e.segment === 22);
    assert.ok(driveIdx >= 0 && porchIdx >= 0, `Missing doorstep arrival entries at step ${step.id}`);
    const driveEntry = pair.entries[driveIdx];
    const porchEntry = pair.entries[porchIdx];

    // Verify exact 64-bit nanosecond intervals verbatim against raw JSON text (avoiding IEEE-754 float rounding).
    assert.ok(
      pairText.includes(`[${step.driveEntryCaptureNs[0]},${step.driveEntryCaptureNs[1]}]`),
      `Drive capture interval missing from raw pair report at ${step.id}`,
    );
    assert.ok(
      pairText.includes(`[${step.porchEntryCaptureNs[0]},${step.porchEntryCaptureNs[1]}]`),
      `Porch capture interval missing from raw pair report at ${step.id}`,
    );
    const dLo = BigInt(step.driveEntryCaptureNs[0]);
    const dHi = BigInt(step.driveEntryCaptureNs[1]);
    const pLo = BigInt(step.porchEntryCaptureNs[0]);
    const pHi = BigInt(step.porchEntryCaptureNs[1]);
    const worstSepNs = Number(
      dHi - pLo > pHi - dLo ? dHi - pLo : pHi - dLo,
    );
    const groundDist = Math.hypot(
      driveEntry.ground[0] - porchEntry.ground[0],
      driveEntry.ground[1] - porchEntry.ground[1],
    );
    if (sharedGroundDistance === null) {
      sharedGroundDistance = groundDist;
    } else {
      assert.ok(Math.abs(groundDist - sharedGroundDistance) < 1e-9, "Ground position changed despite identical pixels");
    }

    const arrivalCandidate = pair.candidates.find(
      (c) => Array.isArray(c.entries) && c.entries.includes(driveIdx) && c.entries.includes(porchIdx),
    );
    const insideGate = worstSepNs <= manifest.timeGateNs;
    if (insideGate) {
      assert.ok(arrivalCandidate, `Expected arrival pair candidate inside gate at ${step.id}`);
      assert.equal(arrivalCandidate.worst_case_separation_ns, worstSepNs);
      insideCount += 1;
    } else {
      assert.equal(arrivalCandidate, undefined, `Arrival pair must not corroborate outside gate at ${step.id}`);
      outsideCount += 1;
    }

    return {
      id: step.id,
      label: step.label,
      offsetMs: step.offsetMs,
      insideGate,
      verdict: insideGate ? "corroborated_inside_gate" : "uncorroborated_outside_gate",
      policyAction: arrivalCandidate ? arrivalCandidate.policy_action : "none",
      eventId: arrivalCandidate ? arrivalCandidate.event_id : null,
      candidateCount: pair.candidate_count,
      arrivalMatched: Boolean(arrivalCandidate),
      worstCaseSeparationMs: Number((worstSepNs / 1e6).toFixed(3)),
      worstCaseSeparationNs: worstSepNs,
      groundDistanceMetres: Number(groundDist.toFixed(3)),
      driveImportIdentity: driveKv.import_identity,
      driveImportRoot: driveKv.import_root,
      porchImportIdentity: porchKv.import_identity,
      porchImportRoot: porchKv.import_root,
      driveSourceSha256: driveKv.verified_source_sha256,
      porchSourceSha256: porchKv.verified_source_sha256,
      driveIntervalRelSec: [
        Number((Number(dLo - baseNs) / 1e9).toFixed(3)),
        Number((Number(dHi - baseNs) / 1e9).toFixed(3)),
      ],
      porchIntervalRelSec: [
        Number((Number(pLo - baseNs) / 1e9).toFixed(3)),
        Number((Number(pHi - baseNs) / 1e9).toFixed(3)),
      ],
      driveDisposition: driveEntry.disposition,
      porchDisposition: porchEntry.disposition,
      driveImportFile: step.driveImportFile,
      porchImportFile: step.porchImportFile,
      pairReportFile: step.pairReportFile,
      planDigest: pair.plan_digest,
      policyDigest: pair.policy_digest,
    };
  });

  assert.ok(insideCount >= 2 && outsideCount >= 2, "Must cover steps on both sides of the 500 ms gate");

  return {
    schema: manifest.schema,
    digest: sha256Hex(manifestBytes),
    siteId: manifest.siteId,
    timeGateMs: manifest.timeGateNs / 1e6,
    timeGateNs: manifest.timeGateNs,
    distanceGateMetres: manifest.distanceGateMetres,
    captureUncertaintyMs: manifest.captureUncertaintyNs / 1e6,
    policyDigest: manifest.policyDigest,
    groundDistanceMetres: Number(sharedGroundDistance.toFixed(3)),
    sources: manifest.sources,
    steps,
    insideCount,
    outsideCount,
  };
}

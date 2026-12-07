// Replay check for 'Two clocks at the doorstep' (fss-juniper-clock-4l5oi).
import { fileURLToPath } from "node:url";
import { readDoorstepClocks } from "../lib/watch/doorstep-clocks.mjs";

const dir =
  process.argv[2] ||
  fileURLToPath(new URL("../public/watch/doorstep-clocks", import.meta.url));
const data = readDoorstepClocks(dir);

console.log(
  JSON.stringify(
    {
      schema: "fss.website.doorstep_clocks_replay_check.v1",
      manifestDigest: data.digest,
      policyDigest: data.policyDigest,
      timeGateMs: data.timeGateMs,
      distanceGateMetres: data.distanceGateMetres,
      unchangedDriveSourceSha256: data.sources.drive.sha256,
      unchangedPorchSourceSha256: data.sources.porch.sha256,
      unchangedGroundDistanceMetres: data.groundDistanceMetres,
      insideGateSteps: data.insideCount,
      outsideGateSteps: data.outsideCount,
      steps: data.steps.map((s) => ({
        id: s.id,
        offsetMs: s.offsetMs,
        driveImportIdentity: s.driveImportIdentity,
        porchImportIdentity: s.porchImportIdentity,
        driveIntervalRelSec: s.driveIntervalRelSec,
        porchIntervalRelSec: s.porchIntervalRelSec,
        worstCaseSeparationMs: s.worstCaseSeparationMs,
        candidateCount: s.candidateCount,
        verdict: s.verdict,
        driveDisposition: s.driveDisposition,
      })),
    },
    null,
    2,
  ),
);

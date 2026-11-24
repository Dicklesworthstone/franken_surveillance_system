import { readHandoffChange } from "../lib/watch/handoff-change.mjs";

const [directory, intrusionDirectory] = process.argv.slice(2);
if (!directory || !intrusionDirectory) {
  throw Error("Usage: node scripts/check-handoff-change.mjs <handoff-dir> <intrusion-dir>");
}
const replay = readHandoffChange(directory, intrusionDirectory);
console.log(
  `Verified handoff-change exhibit (${replay.handoffId}): anchor ${replay.anchorBefore.sequence} -> ${replay.anchorAfter.sequence}, ${replay.changedFields.length} changed fields, ${replay.invalidations.length} native invalidations, digest ${replay.digest.slice(0, 16)}.`,
);

import { readEvidenceRead } from "../lib/watch/evidence-read.mjs";

const [directory, dropoutDirectory, intrusionDirectory] = process.argv.slice(2);
if (!directory || !dropoutDirectory || !intrusionDirectory) {
  throw new Error(
    "Usage: node scripts/check-evidence-read.mjs <evidence-read-dir> <delivery-dropout-dir> <intrusion-dir>",
  );
}
const replay = readEvidenceRead(directory, dropoutDirectory, intrusionDirectory);
console.log(
  `Verified evidence-read exhibit (${replay.eventId}): H0=${replay.reads.summary.deliveredObjectBytes}B, ` +
    `frame=${replay.reads.frame.deliveredObjectBytes}B (${replay.reads.frame.measuredReadBytes}B read), ` +
    `H1=${replay.reads.receipt.deliveredObjectBytes}B, digest=${replay.digest.slice(0, 16)}`,
);

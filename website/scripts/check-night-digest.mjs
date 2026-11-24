import { readNightDigest } from "../lib/watch/night-digest.mjs";

const [directory, dropoutDirectory, intrusionDirectory] = process.argv.slice(2);
if (!directory || !dropoutDirectory || !intrusionDirectory) {
  throw new Error(
    "Usage: node scripts/check-night-digest.mjs <night-digest-dir> <delivery-dropout-dir> <intrusion-dir>",
  );
}
const replay = readNightDigest(directory, dropoutDirectory, intrusionDirectory);
console.log(
  `Verified night-digest exhibit (anchor ${replay.morningAnchor.sequence}): ` +
    `digest+stills=${replay.reviewBytes.digestWithStillsBytes}B vs raw=${replay.reviewBytes.rawThreeEncountersVideoBytes}B ` +
    `(${replay.reviewBytes.compressionRatio}x), digest=${replay.digest.slice(0, 16)}`,
);

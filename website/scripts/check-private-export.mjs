import { readPrivateExport } from "../lib/watch/private-export.mjs";

const [directory, dropoutDirectory, intrusionDirectory] = process.argv.slice(2);
if (!directory || !dropoutDirectory || !intrusionDirectory) {
  throw new Error(
    "Usage: node scripts/check-private-export.mjs <private-export-dir> <delivery-dropout-dir> <intrusion-dir>",
  );
}
const replay = readPrivateExport(directory, dropoutDirectory, intrusionDirectory);
console.log(
  `Verified private-export exhibit (${replay.sensorId}): ` +
    `masked_pgm=${replay.masked.pgmBytes}B (0 disallowed pixels in ${replay.pixelAudit.maskedAreaPixels}px rect), ` +
    `raw_extract=${replay.refusal.refusalId}, digest=${replay.digest.slice(0, 16)}`,
);

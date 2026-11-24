import { fileURLToPath } from "node:url";
import { readResolutionGrid } from "../lib/watch/resolution-grid.mjs";

const dir =
  process.argv[2] ??
  fileURLToPath(new URL("../public/watch/resolution-grid", import.meta.url));
const replay = readResolutionGrid(dir);

const counts = replay.grids.map((g) => `${g.id}:${g.detectionCount}`).join(", ");
console.log(
  `ok  resolution-grid verified (${counts}; ` +
    `refusals=${replay.unsupportedSizeRefusals.length} ERR-DECODE-001; ` +
    `model=${replay.modelPackage.modelId})`,
);

import { fileURLToPath } from "node:url";
import { readBounceStrobes } from "../lib/watch/bounce-strobes.mjs";

const dir =
  process.argv[2] ||
  fileURLToPath(new URL("../public/watch/bounce-strobes", import.meta.url));
const data = readBounceStrobes(dir);
console.log(
  `ok  bounce-strobes: ${data.exposures.length} exposures (${data.exposures.map((e) => `f${e.frame}`).join(", ")}), floorCompositeCount=${data.floorSingleCompositeProof.floorCompositeCount}, maxFloorDiff=${data.floorSingleCompositeProof.maxAbsChannelDiffAcrossControls}, digest=${data.digest.slice(0, 16)}`,
);

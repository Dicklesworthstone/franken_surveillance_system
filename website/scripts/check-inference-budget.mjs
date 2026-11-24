import { readInferenceBudget } from "../lib/watch/inference-budget.mjs";

const [directory, dropoutDirectory, intrusionDirectory] = process.argv.slice(2);
if (!directory || !dropoutDirectory || !intrusionDirectory) {
  throw new Error(
    "Usage: node scripts/check-inference-budget.mjs <inference-budget-dir> <delivery-dropout-dir> <intrusion-dir>",
  );
}
const replay = readInferenceBudget(directory, dropoutDirectory, intrusionDirectory);
console.log(
  `Verified inference-budget exhibit (${replay.detector.modelId}): ` +
    `budget1=${replay.budget1.totalExecutedMacs} MACs (segs ${replay.budget1.inferredSegments.join(",")}), ` +
    `budget2=${replay.budget2.totalExecutedMacs} MACs (newly evaluated: ${replay.delta.newlyEvaluatedSegments.join(",")}, ` +
    `+${replay.delta.additionalExecutedMacs} MACs), digest=${replay.digest.slice(0, 16)}`,
);

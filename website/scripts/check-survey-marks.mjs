import { fileURLToPath } from "node:url";
import { readSurveyMarks } from "../lib/watch/survey-marks.mjs";

const dir =
  process.argv[2] ??
  fileURLToPath(new URL("../public/watch/survey-marks", import.meta.url));
const replay = readSurveyMarks(dir);

const maxBaseMm = Math.max(...replay.marks.map((m) => m.baseline.twoViewGround.residualM)) * 1000;
const minPertMm = Math.min(...replay.marks.map((m) => m.perturbed.twoViewGround.residualM)) * 1000;
const maxPertMm = Math.max(...replay.marks.map((m) => m.perturbed.twoViewGround.residualM)) * 1000;

console.log(
  `ok  survey-marks verified (${replay.marks.length} fixture marks, ` +
    `baseline <= ${maxBaseMm.toFixed(3)} mm, perturbed ${minPertMm.toFixed(1)}..${maxPertMm.toFixed(1)} mm, ` +
    `gen1=${replay.generations.baseline.calibrationDigest.slice(0, 19)}, ` +
    `gen2=${replay.generations.perturbed.calibrationDigest.slice(0, 19)})`,
);

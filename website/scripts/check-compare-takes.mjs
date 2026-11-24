#!/usr/bin/env node
import { join } from "node:path";
import { readCompareTakes } from "../lib/watch/compare-takes.mjs";

const dir = process.argv[2] ?? join(process.cwd(), "public/watch/compare-takes");
const courtDir = process.argv[3] ?? join(process.cwd(), "public/court");

const replay = readCompareTakes(dir, courtDir);
const e7 = replay.takes.earlier.comparisons["7"].motionDetections.map((d) => `${d.label}@${d.score}`).join(", ");
const c4 = replay.takes.current.comparisons["4"].requestedDetections.map((d) => `${d.label}@${d.score}`).join(", ");
const c7 = replay.takes.current.comparisons["7"].requestedDetections.map((d) => `${d.label}@${d.score}`).join(", ");

console.log(
  `Verified compare-takes exhibit (${replay.detectorPackage.modelId}): ` +
    `earlier[seg7]=[${e7}] (seg4 skipped), ` +
    `current[seg4 req]=[${c4}] current[seg7 ext]=[${c7}] (watch skipped both), ` +
    `digest=${replay.digest}`,
);

#!/usr/bin/env node
import { join } from "node:path";
import { readShutterBlur } from "../lib/watch/shutter-blur.mjs";

const dir = process.argv[2] ?? join(process.cwd(), "public/watch/shutter-blur");
const courtDir = process.argv[3] ?? join(process.cwd(), "public/court");

const replay = readShutterBlur(dir, courtDir);
const summary = replay.windows
  .map(
    (w) =>
      `${w.label}(meas=${w.measuredBlur.centroidShiftBlurExtentPx}px/pred=${w.physicalPath.predictedBlurExtentPx}px dir=${w.measuredBlur.measuredBlurDirectionDeg}deg/pred=${w.physicalPath.predictedAngleDeg}deg staticShift=${w.stationaryTestPoint.footprintShiftPx}px)`,
  )
  .join(" | ");

console.log(`Verified shutter-blur exhibit (${replay.sampleCountPerWindow} linear samples/window): ${summary}, digest=${replay.digest}`);

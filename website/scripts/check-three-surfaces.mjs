#!/usr/bin/env node
import { join } from "node:path";
import { readThreeSurfaces } from "../lib/watch/three-surfaces.mjs";

const dir = process.argv[2] ?? join(process.cwd(), "public/watch/three-surfaces");
const courtDir = process.argv[3] ?? join(process.cwd(), "public/court");

const replay = readThreeSurfaces(dir, courtDir);
const summary = replay.surfaces
  .map(
    (s) =>
      `${s.name}(e=${s.rebound}, 1st=${s.physics.firstContactSeconds.toFixed(3)}s, 2nd=${s.physics.contactTimesSeconds[1].toFixed(3)}s, arrY=${s.physics.arrivalHeightM.toFixed(3)}m, caught=${s.physics.caught})`,
  )
  .join(" | ");

console.log(`Verified three-surfaces exhibit (${replay.cues.length} cues): ${summary}, digest=${replay.digest}`);

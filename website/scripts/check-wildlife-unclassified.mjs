#!/usr/bin/env node
import { join } from "node:path";
import { readWildlifeUnclassified } from "../lib/watch/wildlife-unclassified.mjs";

const dir = process.argv[2] ?? join(process.cwd(), "public/watch/wildlife-unclassified");
const evidenceDir = process.argv[3] ?? join(process.cwd(), "public/evidence");

const replay = readWildlifeUnclassified(dir, evidenceDir);
const { canonical, peakProbe, approachProbe } = replay.summary;

console.log(
  `Verified wildlife-unclassified exhibit (${replay.detectorPackage.modelId}): ` +
    `canonical(fg=${canonical.foregroundBoxes}, tracks=${canonical.confirmedTracks}, cands=${canonical.candidateCount}, inf=${canonical.inferenceCount}), ` +
    `peak(seg=29, fg=${peakProbe.foregroundBoxes}, dets=${peakProbe.detectionsCount}), ` +
    `approach(segs=14..15, fg=${approachProbe.foregroundBoxes}, seg14=${approachProbe.segment14Detections[0]?.label}@${approachProbe.segment14Detections[0]?.score} no_association), ` +
    `digest=${replay.digest}`,
);

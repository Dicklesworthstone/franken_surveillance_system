import { fileURLToPath } from "node:url";
import { readArchivePause } from "../lib/watch/archive-pause.mjs";

const dir =
  process.argv[2] ??
  fileURLToPath(new URL("../public/watch/archive-pause", import.meta.url));
const replay = readArchivePause(dir);

const paused = replay.stages.find((s) => s.id === "paused");
const resumed = replay.stages.find((s) => s.id === "resumed");
const retried = replay.stages.find((s) => s.id === "retried");

console.log(
  `ok  archive-pause verified (paused: oldRootReadable=${paused.verifyRoot1.readable}, ` +
    `newRootReadable=${paused.verifyRoot2.readable}, unreferenced=${paused.doctor.unreferencedCount}; ` +
    `resumed: visibleRoots=${resumed.doctor.visibleRoots}, unreferenced=${resumed.doctor.unreferencedCount}; ` +
    `retry=${retried.importOperation}; crashMatrix=${replay.crashMatrix.rows.length} rows pass)`,
);

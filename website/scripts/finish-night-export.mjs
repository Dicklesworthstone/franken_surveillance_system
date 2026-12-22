// Next copies the entire historical public fixture archive. Only the media the home page plays belongs in the deployed site.
import { copyFile, mkdir, mkdtemp, readFile, readdir, rename, stat } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { counts, graphStatus } from "../lib/capability-counts.mjs";
import { fileURLToPath } from "node:url";
import { verifyWatchTake } from "./verify-watch-evidence.mjs";
import { verifyRenderedTake } from "../lib/watch/retained.mjs";
import { readArchivePause } from "../lib/watch/archive-pause.mjs";
import { readBounceStrobes } from "../lib/watch/bounce-strobes.mjs";
import { readCompareTakes } from "../lib/watch/compare-takes.mjs";
import { readContactSheet } from "../lib/watch/contact-sheet.mjs";
import { readDeliveryDropout } from "../lib/watch/delivery-dropout.mjs";
import { readDoorstepClocks } from "../lib/watch/doorstep-clocks.mjs";
import { readEvidenceRead } from "../lib/watch/evidence-read.mjs";
import { readHandoffChange } from "../lib/watch/handoff-change.mjs";
import { readInferenceBudget } from "../lib/watch/inference-budget.mjs";
import { readNightDigest } from "../lib/watch/night-digest.mjs";
import { readPrivateExport } from "../lib/watch/private-export.mjs";
import { readResolutionGrid } from "../lib/watch/resolution-grid.mjs";
import { readShutterBlur } from "../lib/watch/shutter-blur.mjs";
import { readStereoEllipse } from "../lib/watch/stereo-ellipse.mjs";
import { readSurveyMarks } from "../lib/watch/survey-marks.mjs";
import { readThreeSurfaces } from "../lib/watch/three-surfaces.mjs";
import { readWildlifeUnclassified } from "../lib/watch/wildlife-unclassified.mjs";
import assert from "node:assert/strict";
const web = fileURLToPath(new URL("../", import.meta.url));
const live = new Set(["watch", "_headers", "capabilities.json"]);
const out = join(web, "out");
const take = join(out, "watch", "intrusion");
const verified = verifyWatchTake(take);
const html = await readFile(join(out, "index.html"), "utf8");
const snapshot = JSON.parse(await readFile(join(out, "capabilities.json"), "utf8"));
const registry = JSON.parse(await readFile(join(web, "../architecture/graph_algorithms.json"), "utf8"));
for (const source of ["crates/fss-cli/src/unified/domains.rs", "architecture/graph_algorithms.json"]) {
  const bytes = await readFile(join(web, "..", source));
  assert.equal(snapshot.catalog_sources_sha256?.[source], "sha256:" + createHash("sha256").update(bytes).digest("hex"),
    "Refresh the capability inventory after changing " + source);
}
assert.equal(snapshot.capabilities_sha256,
  "sha256:" + createHash("sha256").update(JSON.stringify(snapshot.capabilities)).digest("hex"),
  "The exported inventory must retain the CLI output digest");
assert.equal(new Set(registry.algorithms.map((row) => row.id)).size, registry.algorithms.length);
assert.equal(counts.registered, registry.algorithms.length);
assert.equal(counts.implemented, registry.algorithms.filter((row) => row.status === "implemented").length);
assert.ok(registry.algorithms.every((row) => row.qualification.startsWith("not_qualified:")),
  "Review the release qualification statement against the registry");
assert.ok(html.includes('id="status"') && html.includes(graphStatus), "Missing current graph inventory");
assert.ok(!html.includes("/incidents/after-hours/"), "Retired incident route in export");
verifyRenderedTake(html, verified.renderDigest);
const dropout = readDeliveryDropout(join(out, "watch/delivery-dropout"), join(take, "scene.json"));
const panels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="delivery-dropout"'));
assert.ok(panels.length === 1 && panels[0].includes(` data-dropout-digest="${dropout.digest}"`),
  "Rendered delivery replay and exported recording belong to different generations");
const handoff = readHandoffChange(join(out, "watch/handoff-change"), take);
const handoffPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="handoff-change"'));
assert.ok(handoffPanels.length === 1 && handoffPanels[0].includes(` data-handoff-digest="${handoff.digest}"`),
  "Rendered handoff exhibit and exported native receipts belong to different generations");
const evidenceRead = readEvidenceRead(join(out, "watch/evidence-read"), join(out, "watch/delivery-dropout"), take);
const evidencePanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="evidence-read"'));
assert.ok(evidencePanels.length === 1 && evidencePanels[0].includes(` data-evidence-read-digest="${evidenceRead.digest}"`),
  "Rendered evidence-read exhibit and exported native receipts belong to different generations");
const nightDigest = readNightDigest(join(out, "watch/night-digest"), join(out, "watch/delivery-dropout"), take);
const digestPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="night-digest"'));
assert.ok(digestPanels.length === 1 && digestPanels[0].includes(` data-night-digest="${nightDigest.digest}"`),
  "Rendered night-digest exhibit and exported native receipts belong to different generations");
const privateExport = readPrivateExport(join(out, "watch/private-export"), join(out, "watch/delivery-dropout"), take);
const privatePanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="private-export"'));
assert.ok(privatePanels.length === 1 && privatePanels[0].includes(` data-private-export-digest="${privateExport.digest}"`),
  "Rendered private-export exhibit and exported native receipts belong to different generations");
const inferenceBudget = readInferenceBudget(join(out, "watch/inference-budget"), join(out, "watch/delivery-dropout"), take);
const budgetPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="inference-budget"'));
assert.ok(budgetPanels.length === 1 && budgetPanels[0].includes(` data-inference-budget-digest="${inferenceBudget.digest}"`),
  "Rendered inference-budget exhibit and exported native receipts belong to different generations");
const wildlifeUnclassified = readWildlifeUnclassified(join(out, "watch/wildlife-unclassified"), join(out, "evidence"));
const wildlifePanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="wildlife-unclassified"'));
assert.ok(wildlifePanels.length === 1 && wildlifePanels[0].includes(` data-wildlife-unclassified-digest="${wildlifeUnclassified.digest}"`),
  "Rendered wildlife-unclassified exhibit and exported native wildlife receipts belong to different generations");
const contactSheet = readContactSheet(join(out, "watch/contact-sheet"), join(out, "evidence"), join(out, "films"));
const contactPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="contact-sheet"'));
assert.ok(contactPanels.length === 1 && contactPanels[0].includes(` data-contact-sheet-digest="${contactSheet.digest}"`),
  "Rendered contact-sheet exhibit and exported native contact-sheet receipts belong to different generations");
const compareTakes = readCompareTakes(join(out, "watch/compare-takes"), join(out, "court"));
const comparePanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="compare-takes"'));
assert.ok(comparePanels.length === 1 && comparePanels[0].includes(` data-compare-takes-digest="${compareTakes.digest}"`),
  "Rendered compare-takes exhibit and exported native court-take receipts belong to different generations");
const shutterBlur = readShutterBlur(join(out, "watch/shutter-blur"), join(out, "court"));
const shutterPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="shutter-blur"'));
assert.ok(shutterPanels.length === 1 && shutterPanels[0].includes(` data-shutter-blur-digest="${shutterBlur.digest}"`),
  "Rendered shutter-blur exhibit and exported linear-light shutter receipts belong to different generations");
const threeSurfaces = readThreeSurfaces(join(out, "watch/three-surfaces"), join(out, "court"));
const surfacePanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="three-surfaces"'));
assert.ok(surfacePanels.length === 1 && surfacePanels[0].includes(` data-three-surfaces-digest="${threeSurfaces.digest}"`),
  "Rendered three-surfaces exhibit and exported surface-physics receipts belong to different generations");
const stereoEllipse = readStereoEllipse(join(out, "watch/stereo-ellipse"));
const stereoPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="stereo-ellipse"'));
assert.ok(stereoPanels.length === 1 && stereoPanels[0].includes(` data-stereo-ellipse-digest="${stereoEllipse.digest}"`),
  "Rendered stereo-ellipse exhibit and exported native covariance reports belong to different generations");
const bounceStrobes = readBounceStrobes(join(out, "watch/bounce-strobes"));
const strobePanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="bounce-strobes"'));
assert.ok(strobePanels.length === 1 && strobePanels[0].includes(` data-bounce-strobes-digest="${bounceStrobes.digest}"`),
  "Rendered bounce-strobes chronophotograph and exported film pairs belong to different generations");
const doorstepClocks = readDoorstepClocks(join(out, "watch/doorstep-clocks"));
const clockPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="doorstep-clocks"'));
assert.ok(clockPanels.length === 1 && clockPanels[0].includes(` data-doorstep-clocks-digest="${doorstepClocks.digest}"`),
  "Rendered doorstep-clocks exhibit and exported native corroboration reports belong to different generations");
const surveyMarks = readSurveyMarks(join(out, "watch/survey-marks"));
const surveyPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="survey-marks"'));
assert.ok(surveyPanels.length === 1 && surveyPanels[0].includes(` data-survey-marks-digest="${surveyMarks.digest}"`),
  "Rendered survey-marks exhibit and exported native FSSCAL01 calibration generations belong to different generations");
const archivePause = readArchivePause(join(out, "watch/archive-pause"));
const archivePanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="archive-pause"'));
assert.ok(archivePanels.length === 1 && archivePanels[0].includes(` data-archive-pause-digest="${archivePause.digest}"`),
  "Rendered archive-pause exhibit and exported native disposable archive receipts belong to different generations");
const resolutionGrid = readResolutionGrid(join(out, "watch/resolution-grid"));
const resolutionPanels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="resolution-grid"'));
assert.ok(resolutionPanels.length === 1 && resolutionPanels[0].includes(` data-resolution-grid-digest="${resolutionGrid.digest}"`),
  "Rendered resolution-grid exhibit and exported native YOLOX-Nano scale reports belong to different generations");
console.log("Verified", verified.cameras, "replay cameras and", verified.frames, "native frames in the export.");
const retired = (await readdir(join(web, "public"))).filter(
  (name) => !live.has(name),
);
await mkdir(join(web, ".next", "retired"), { recursive: true });
const archive = await mkdtemp(join(web, ".next", "retired", "export-"));
if (verified.retainedObjects) {
  const objects = join(take, "native", "objects");
  for (const name of await readdir(objects))
    if (!verified.retainedObjects.has("native/objects/" + name))
      await rename(join(objects, name), join(archive, name));
}
if (verified.detectorBoxes)
  await copyFile(join(take, verified.detectorBoxes), join(take, "native-boxes.json"));
for (const name of await readdir(take))
  if (name.startsWith(".native-publish-")) await rename(join(take, name), join(archive, name));
for (const name of retired) await rename(join(out, name), join(archive, name));
async function check(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) await check(path);
    else if ((await stat(path)).size > 25 * 1024 * 1024)
      throw Error("Cloudflare static asset exceeds 25 MiB: " + path);
  }
}
await check(out);

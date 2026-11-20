import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { cp, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { verifyWatchTake } from "./verify-watch-evidence.mjs";

test("export binds camera footage, raw imports, detector samples and browser boxes", async (t) => {
  const folder = await mkdtemp(join(tmpdir(), "fss-export-"));
  t.after(() => rm(folder, { recursive: true, force: true }));
  const take = join(folder, "intrusion");
  await cp(new URL("../public/watch/intrusion/", import.meta.url), take, { recursive: true });
  const nativePath = join(take, "native.json");
  const boxesPath = join(take, "native-boxes.json");
  const source = await readFile(nativePath);
  const compact = await readFile(boxesPath);
  const cameras = Object.values(JSON.parse(source).cameras);
  const frames = cameras.reduce((sum, c) => sum + c.detections.frames.length, 0);
  const baseline = verifyWatchTake(take);
  assert.ok(frames > 0);
  assert.equal(baseline.cameras, cameras.length);
  assert.equal(baseline.frames, frames);

  const excerptFile = join(take, "fusion-replay.json");
  const excerptBytes = await readFile(excerptFile);
  const excerpt = JSON.parse(excerptBytes);
  excerpt.cameras[0].source_frame += 1;
  await writeFile(excerptFile, JSON.stringify(excerpt));
  assert.throws(() => verifyWatchTake(take), /differs from qualified output/);
  await writeFile(excerptFile, excerptBytes);
  const report = join(take, excerpt.report.path);
  const reportBytes = await readFile(report);
  await writeFile(report, "{}");
  assert.throws(() => verifyWatchTake(take), /Native fusion report differs/);
  await writeFile(report, reportBytes);

  async function refuseSwap(swap, error) {
    const native = JSON.parse(source);
    swap(native.cameras.gate, native.cameras.porch);
    await writeFile(nativePath, JSON.stringify(native));
    assert.throws(() => verifyWatchTake(take), error);
  }
  await refuseSwap((gate, porch) => { gate.custody.receipt = porch.custody.receipt; }, assert.AssertionError);
  await refuseSwap((gate, porch) => { gate.detections.reports[0] = porch.detections.reports[0]; }, /detector source/);
  await writeFile(nativePath, source);
  const wrong = JSON.parse(compact);
  const [firstDetection] = Object.values(wrong.cameras.gate.person);
  firstDetection[0][0] += 0.1;
  await writeFile(boxesPath, JSON.stringify(wrong));
  assert.throws(() => verifyWatchTake(take), /Browser box/);
  const missingCamera = JSON.parse(compact);
  missingCamera.cameras.gate = null;
  await writeFile(boxesPath, JSON.stringify(missingCamera));
  assert.throws(() => verifyWatchTake(take), /Invalid detector overlay for gate/);

  // In a new generation, the immutable object wins over an out-of-date compatibility alias.
  const native = JSON.parse(source);
  const digest = createHash("sha256").update(compact).digest("hex");
  native.detector_boxes = `native/objects/${digest}.json`;
  await writeFile(join(take, native.detector_boxes), compact);
  await writeFile(nativePath, JSON.stringify(native));
  assert.equal(verifyWatchTake(take).frames, frames);
  await writeFile(join(take, native.detector_boxes), JSON.stringify(wrong));
  assert.throws(() => verifyWatchTake(take), /Evidence object digest/);
});

// Cryptographic & contract verifier/loader for the Juniper House resolution-grid detector exhibit.
// Verifies every pinned JPEG grid, nearest-neighbor crop, native `fss-event watch` report
// (`MOD-YOLOXNANO-001`), exact `bounds_subpixel / 256` boxes, zero-proposal handling, and all
// retained unsupported-size refusals (`ERR-DECODE-001`).

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const sha256Pin = (bytes) => "sha256:" + createHash("sha256").update(bytes).digest("hex");
const HOST_PATH_RE = /(\/data\/|\/home\/|\/tmp\/|\/Users\/)/;

export function readResolutionGrid(dir) {
  const manifestPath = join(dir, "replay.json");
  const manifestRaw = readFileSync(manifestPath);
  const manifestText = manifestRaw.toString("utf8");
  assert.doesNotMatch(manifestText, HOST_PATH_RE, "replay.json must not leak host filesystem paths");
  const manifest = JSON.parse(manifestText);

  assert.equal(manifest.schema, "fss.website.resolution_grid.v1", "resolution-grid manifest schema");
  assert.ok(Array.isArray(manifest.gridIds) && manifest.gridIds.length === 4, "expected 4 grids (1 original + 3 downsampled)");
  assert.ok(Array.isArray(manifest.refusalIds) && manifest.refusalIds.length === 3, "expected 3 unsupported-size refusals");

  const fileBytes = {};
  for (const [name, expectedSha] of Object.entries(manifest.files)) {
    assert.match(expectedSha, /^sha256:[0-9a-f]{64}$/, `invalid digest syntax for ${name}`);
    const bytes = readFileSync(join(dir, name));
    assert.equal(sha256Pin(bytes), expectedSha, `SHA-256 mismatch for ${name}`);
    if (name.endsWith(".json") || name.endsWith(".txt")) {
      assert.doesNotMatch(bytes.toString("utf8"), HOST_PATH_RE, `${name} must not leak host filesystem paths`);
    }
    fileBytes[name] = bytes;
  }

  const summary = JSON.parse(fileBytes["summary.json"].toString("utf8"));
  assert.equal(summary.schema, "fss.website.resolution_grid_summary.v1");
  assert.equal(summary.sourceFrame.sha256, manifest.sourceFrameSha256);
  assert.equal(manifest.files["original-896x504.png"], manifest.sourceFrameSha256, "pinned original PNG sha");
  assert.equal(summary.modelPackage.packageSha256, manifest.modelPackageSha256);
  assert.equal(summary.modelPackage.modelId, "MOD-YOLOXNANO-001");

  const downsampled = summary.grids.filter((g) => g.role === "downsampled");
  assert.equal(downsampled.length, 3, "must have 3 documented downsampled grids");

  // Verify every supported grid's native watch report matches exact box coordinates & model pins.
  const verifiedGrids = summary.grids.map((grid) => {
    assert.equal(manifest.files[grid.gridJpgFile], grid.gridJpgSha256, `${grid.id} jpg sha`);
    assert.equal(manifest.files[grid.cropPngFile], grid.cropPngSha256, `${grid.id} crop sha`);
    assert.equal(manifest.files[grid.watchReportFile], grid.watchReportSha256, `${grid.id} report sha`);

    const report = JSON.parse(fileBytes[grid.watchReportFile].toString("utf8"));
    assert.equal(report.format, "fss.recorded_watch_report.v1");
    assert.equal(report.width, grid.width, `${grid.id} report width`);
    assert.equal(report.height, grid.height, `${grid.id} report height`);
    assert.equal(report.event_kind, "unclassified");
    assert.equal(report.corroborated, false);
    assert.equal(report.alert_authorized, false);

    const dc = report.detector_cascade;
    assert.equal(dc.model_id, "MOD-YOLOXNANO-001");
    assert.equal(dc.package_digest, manifest.modelPackageSha256);
    const inferredFrames = dc.frames.filter((f) => f.status === "inferred");
    assert.equal(inferredFrames.length, 1, `${grid.id} must have 1 inferred frame`);
    const inf = inferredFrames[0];
    assert.equal(inf.executed_macs, grid.executedMacs);
    assert.ok(inf.executed_macs > 0, `${grid.id} executed_macs > 0`);
    assert.equal(inf.detections.length, grid.detectionCount, `${grid.id} detection count`);

    // Independently check every box in bounds_subpixel / 256 matches summary.json verbatim.
    const verifiedDetections = inf.detections.map((d, idx) => {
      const s = grid.detections[idx];
      assert.equal(d.label, s.label);
      assert.deepEqual(d.bounds_subpixel, s.boundsSubpixel);
      const px = d.bounds_subpixel.map((v) => v / 256);
      assert.ok(
        px[0] >= -1 && px[1] >= -1 && px[2] <= grid.width + 1 && px[3] <= grid.height + 1 && px[2] > px[0] && px[3] > px[1],
        `${grid.id} detection ${idx} bounds out of range: ${px}`,
      );
      return {
        row: d.row,
        classIndex: d.class_index,
        label: d.label,
        score: d.score,
        boundsSubpixel: d.bounds_subpixel,
        boundsPx: px,
        widthPx: px[2] - px[0],
        heightPx: px[3] - px[1],
      };
    });

    return {
      ...grid,
      minimumScorePpm: dc.minimum_score_ppm,
      detections: verifiedDetections,
    };
  });

  // Verify the documented progression: 896x504 sees sports ball + players; 192x108 drops sports ball;
  // 32x18 explicitly produces 0 proposals even after executing full inference.
  const g896 = verifiedGrids.find((g) => g.id === "896x504");
  const g192 = verifiedGrids.find((g) => g.id === "192x108");
  const g32 = verifiedGrids.find((g) => g.id === "32x18");
  assert.ok(g896.detections.some((d) => d.label === "sports ball"), "896x504 must propose sports ball");
  assert.ok(g896.detections.filter((d) => d.label === "person").length === 2, "896x504 must propose 2 persons");
  assert.ok(!g192.detections.some((d) => d.label === "sports ball"), "192x108 must drop sports ball");
  assert.equal(g32.detections.length, 0, "32x18 must show explicit zero-proposal inference result");

  // Verify every retained unsupported-size refusal failed closed with ERR-DECODE-001.
  const verifiedRefusals = summary.unsupportedSizeRefusals.map((ref) => {
    const doc = JSON.parse(fileBytes[ref.receiptFile].toString("utf8"));
    assert.equal(doc.schema, "fss.website.unsupported_size_refusal.v1");
    assert.notEqual(doc.exitCode, 0, `refusal ${ref.id} must exit non-zero`);
    assert.equal(doc.refusalId, "ERR-DECODE-001", `refusal ${ref.id} must carry ERR-DECODE-001`);
    assert.match(doc.stderr, /JPEG resource or numeric bound exceeded/, `refusal ${ref.id} stderr`);
    return {
      ...ref,
      stderrFirstLine: doc.stderr.split("\n")[0],
    };
  });

  return {
    digest: sha256Pin(manifestRaw),
    site: summary.site,
    sourceFrame: summary.sourceFrame,
    resamplingRecipe: summary.resamplingRecipe,
    modelPackage: summary.modelPackage,
    sceneObjects: summary.sceneObjects,
    grids: verifiedGrids,
    unsupportedSizeRefusals: verifiedRefusals,
    files: manifest.files,
  };
}

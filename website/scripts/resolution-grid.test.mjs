import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readResolutionGrid } from "../lib/watch/resolution-grid.mjs";

const BUNDLE_DIR = fileURLToPath(new URL("../public/watch/resolution-grid", import.meta.url));

test("resolution-grid bundle verifies all 4 scales, exact boxes, empty 32x18 result, and 3 refusals", () => {
  const replay = readResolutionGrid(BUNDLE_DIR);
  assert.match(replay.digest, /^sha256:[0-9a-f]{64}$/);
  assert.equal(replay.grids.length, 4);
  assert.equal(replay.unsupportedSizeRefusals.length, 3);

  const byId = Object.fromEntries(replay.grids.map((g) => [g.id, g]));
  assert.equal(byId["896x504"].detections.length, 4);
  assert.equal(byId["192x108"].detections.length, 2);
  assert.equal(byId["48x27"].detections.length, 1);
  assert.equal(byId["32x18"].detections.length, 0);

  // Confirm sports ball box at 896x504 lands right over the authored ball mark (~413.5, 247.3).
  const ball = byId["896x504"].detections.find((d) => d.label === "sports ball");
  assert.ok(ball, "expected sports ball detection at 896x504");
  const cx = 0.5 * (ball.boundsPx[0] + ball.boundsPx[2]);
  const cy = 0.5 * (ball.boundsPx[1] + ball.boundsPx[3]);
  assert.ok(Math.hypot(cx - 413.5, cy - 247.3) < 4.0, "sports ball box aligns with authored ball mark");
});

test("1-byte tampering on any grid JPEG, watch report, or size refusal fails SHA-256 verification", () => {
  const targets = [
    "grid-896x504.jpg",
    "grid-192x108.jpg",
    "grid-32x18.jpg",
    "watch-896x504.json",
    "watch-32x18.json",
    "crop-192x108.png",
    "refusal-axis-4160x64.json",
    "refusal-pixels-2560x1680.json",
    "refusal-narrowed-maxdim-512.json",
  ];
  for (const name of targets) {
    const dir = mkdtempSync(join(tmpdir(), "fss-resolution-grid-tamper-"));
    try {
      cpSync(BUNDLE_DIR, dir, { recursive: true });
      const target = join(dir, name);
      const buf = Buffer.from(readFileSync(target));
      buf[buf.length - 1] ^= 0x01;
      writeFileSync(target, buf);
      assert.throws(() => readResolutionGrid(dir), /SHA-256 mismatch/, `tampered ${name} must fail`);
    } finally {
      rmSync(dir, { recursive: true, force: true });
    }
  }
});

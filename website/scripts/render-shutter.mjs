/**
 * Render the Juniper House shutter-exposure exhibit (`fss-juniper-shutter-aa6ei`)
 * directly from the skinned Three.js courtyard rig (`lib/court-stage.js` + `lib/pass.js`).
 *
 * Freezes the synthetic bounce pass at the exact release instant (`t0 = 0.800 s`),
 * renders N = 17 temporal sub-samples across each shutter window (1/30 s, 1/120 s, 1/480 s)
 * at identical camera framing (`wide`, 960x540), converts every WebGL sample from sRGB to
 * IEC 61966-2-1 linear scene light, integrates with explicit stored weights (box shutter
 * w_i = 1/N), encodes back to sRGB, and measures:
 *   1. Stationary courtyard test-point footprint & pixel stability across all three windows.
 *   2. Moving ball blur direction (deg) and extent (px) compared against the exact projected
 *      physical flight trajectory from `passAt(conditions[0], t)`.
 *
 * Run from website/:
 *   node scripts/render-shutter.mjs public/watch/shutter-blur
 */

import { build } from "esbuild";
import { chromium } from "playwright-core";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { createReadStream } from "node:fs";
import { mkdir, readFile, rm, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { spawnSync } from "node:child_process";
import { conditions, passAt, radius, release } from "../lib/pass.js";

const WIDTH = 960;
const HEIGHT = 540;
const SAMPLES = 17;
const RELEASE_T = release; // 0.800 s exact release instant
const PASS = conditions[0]; // Bounce pass (spacing 4.2 m, speed 4.8 m/s, rebound 0.82, height 1.8 m)

// Locked `wide` camera from lib/court-stage.js (aspect = 960/540 = 1.7778 > 1.53 => scale = 1).
const CAMERA = {
  view: "wide",
  position: [1.35, 1.72, 6.28],
  target: [0, 1.04, 0],
  fovDegrees: 33,
  width: WIDTH,
  height: HEIGHT,
};

// Stationary high-contrast architectural test point on the rear courtyard wall / lintel (far from actors).
const STATIONARY_WORLD_PT = [0.0, 2.35, -4.5];

const WINDOWS = [
  { id: "1-30", label: "1/30 s", denominator: 30, durationSeconds: 1 / 30, relativeExposure: 16, evDelta: 4.0 },
  { id: "1-120", label: "1/120 s", denominator: 120, durationSeconds: 1 / 120, relativeExposure: 4, evDelta: 2.0 },
  { id: "1-480", label: "1/480 s", denominator: 480, durationSeconds: 1 / 480, relativeExposure: 1, evDelta: 0.0 },
];

function sha256Buf(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

// Exact perspective camera projection matching Three.js PerspectiveCamera(fov=33, aspect=16/9).
function projectWide(pt) {
  const pos = CAMERA.position;
  const tgt = CAMERA.target;
  const sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
  const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const cross = (a, b) => [
    a[1] * b[2] - a[2] * b[1],
    a[2] * b[0] - a[0] * b[2],
    a[0] * b[1] - a[1] * b[0],
  ];
  const norm = (a) => {
    const l = Math.hypot(a[0], a[1], a[2]);
    return [a[0] / l, a[1] / l, a[2] / l];
  };
  const forward = norm(sub(tgt, pos));
  const right = norm(cross(forward, [0, 1, 0]));
  const up = cross(right, forward);
  const focal = HEIGHT / (2 * Math.tan((CAMERA.fovDegrees * Math.PI) / 360));
  const d = sub(pt, pos);
  const depth = dot(d, forward);
  const k = focal / depth;
  return {
    x: WIDTH / 2 + k * dot(d, right),
    y: HEIGHT / 2 - k * dot(d, up),
    depth,
    pxPerMetre: k,
  };
}

function encodeRgbToJpeg(rgbBuf, width, height, outPath) {
  const res = spawnSync(
    "ffmpeg",
    [
      "-v",
      "error",
      "-y",
      "-f",
      "rawvideo",
      "-pix_fmt",
      "rgb24",
      "-s",
      `${width}x${height}`,
      "-i",
      "pipe:0",
      "-q:v",
      "2",
      outPath,
    ],
    { input: rgbBuf, stdio: ["pipe", "pipe", "pipe"] },
  );
  if (res.status !== 0) {
    throw new Error(`ffmpeg JPEG encode failed: ${res.stderr.toString()}`);
  }
}

async function main() {
  const outArg = process.argv[2];
  if (!outArg) {
    console.error("Usage: node scripts/render-shutter.mjs <new-output-dir>");
    process.exit(1);
  }
  const outDir = resolve(outArg);
  await mkdir(outDir, { recursive: true });

  // Build tiny browser harness that loads the real skinned Three.js court rig and integrates
  // multiple temporal samples in IEC 61966-2-1 linear light inside Float32 buffers!
  const bundle = await build({
    stdin: {
      contents: `
import { createCourtStage } from "./lib/court-stage.js";
import { conditions } from "./lib/pass.js";

const canvas = document.querySelector("canvas");
const srgbToLinear = new Float32Array(256);
for (let i = 0; i < 256; i++) {
  const c = i / 255;
  srgbToLinear[i] = c <= 0.04045 ? c / 12.92 : Math.pow((c + 0.055) / 1.055, 2.4);
}
function linearToSrgbByte(l) {
  const clamped = Math.max(0, Math.min(1, l));
  const s = clamped <= 0.0031308 ? 12.92 * clamped : 1.055 * Math.pow(clamped, 1 / 2.4) - 0.055;
  return Math.max(0, Math.min(255, Math.round(s * 255)));
}

async function boot() {
  const stage = await createCourtStage(canvas, false);
  const w = ${WIDTH};
  const h = ${HEIGHT};
  stage.resize(w, h);
  const readCanvas = document.createElement("canvas");
  readCanvas.width = w;
  readCanvas.height = h;
  const ctx2d = readCanvas.getContext("2d", { willReadFrequently: true });

  function renderSampleRgba(t) {
    stage.draw(conditions[0], t, "wide", false, null);
    ctx2d.drawImage(canvas, 0, 0, w, h);
    return ctx2d.getImageData(0, 0, w, h).data;
  }

  window.renderIntegrated = (times, weights, roiBall, roiStatic) => {
    const nPix = w * h;
    const acc = new Float32Array(nPix * 3);
    for (let k = 0; k < times.length; k++) {
      const rgba = renderSampleRgba(times[k]);
      const wt = weights[k];
      for (let i = 0, j = 0; i < nPix * 4; i += 4, j += 3) {
        acc[j] += wt * srgbToLinear[rgba[i]];
        acc[j + 1] += wt * srgbToLinear[rgba[i + 1]];
        acc[j + 2] += wt * srgbToLinear[rgba[i + 2]];
      }
    }
    const rgb = new Uint8Array(nPix * 3);
    for (let j = 0; j < nPix * 3; j++) {
      rgb[j] = linearToSrgbByte(acc[j]);
    }
    // Extract compact linear patches for ball ROI and stationary test-point ROI for exact analysis in Node.
    const extractPatch = (roi) => {
      const out = new Float32Array(roi.w * roi.h * 3);
      for (let dy = 0; dy < roi.h; dy++) {
        for (let dx = 0; dx < roi.w; dx++) {
          const srcIdx = ((roi.y + dy) * w + (roi.x + dx)) * 3;
          const dstIdx = (dy * roi.w + dx) * 3;
          out[dstIdx] = acc[srcIdx];
          out[dstIdx + 1] = acc[srcIdx + 1];
          out[dstIdx + 2] = acc[srcIdx + 2];
        }
      }
      return Array.from(out);
    };
    return {
      rgbBase64: (() => {
        let bin = "";
        const chunk = 0x8000;
        for (let i = 0; i < rgb.length; i += chunk) {
          bin += String.fromCharCode(...rgb.subarray(i, i + chunk));
        }
        return btoa(bin);
      })(),
      ballLinear: extractPatch(roiBall),
      staticLinear: extractPatch(roiStatic),
    };
  };

  window.ready = true;
}
boot().catch((e) => {
  console.error(e);
  window.bootError = String(e);
});
      `,
      resolveDir: process.cwd(),
    },
    bundle: true,
    write: false,
    minify: true,
  });

  const server = createServer((req, res) => {
    if (req.url === "/bundle.js") {
      res.setHeader("Content-Type", "text/javascript");
      res.end(bundle.outputFiles[0].contents);
    } else if (
      ["/court/passer.glb", "/court/receiver.glb", "/court/garden.hdr", "/court/garden.webp"].includes(req.url)
    ) {
      createReadStream(join(process.cwd(), "public", req.url)).pipe(res);
    } else {
      res.setHeader("Content-Type", "text/html");
      res.end('<!doctype html><canvas></canvas><script src="/bundle.js"></script>');
    }
  });
  server.listen(0, "127.0.0.1");
  await once(server, "listening");

  const browser = await chromium.launch({
    executablePath: process.env.CHROME_BIN || "/usr/bin/google-chrome",
    args: [
      "--no-sandbox",
      "--enable-unsafe-swiftshader",
      "--use-angle=swiftshader",
      "--disable-dev-shm-usage",
    ],
  });

  try {
    const page = await browser.newPage();
    page.on("pageerror", (e) => console.error("PAGEERROR:", e.message));
    await page.goto(`http://127.0.0.1:${server.address().port}`);
    await page.waitForFunction(() => window.ready || window.bootError, null, { timeout: 60000 });
    const bootErr = await page.evaluate(() => window.bootError);
    if (bootErr) throw new Error(bootErr);

    // Project ball start (t = release) and end of widest window (t = release + 1/30) to set exact ROIs.
    const startBall3 = passAt(PASS, RELEASE_T).ball;
    const end30Ball3 = passAt(PASS, RELEASE_T + 1 / 30).ball;
    const pStart = projectWide([startBall3.x, startBall3.y, 0]);
    const pEnd30 = projectWide([end30Ball3.x, end30Ball3.y, 0]);
    const pStatic = projectWide(STATIONARY_WORLD_PT);

    const ballRoi = {
      x: Math.max(0, Math.floor(Math.min(pStart.x, pEnd30.x) - 36)),
      y: Math.max(0, Math.floor(Math.min(pStart.y, pEnd30.y) - 36)),
      w: 112,
      h: 96,
    };
    const staticRoi = {
      x: Math.max(0, Math.min(WIDTH - 64, Math.round(pStatic.x - 32))),
      y: Math.max(0, Math.min(HEIGHT - 64, Math.round(pStatic.y - 32))),
      w: 64,
      h: 64,
    };

    // Render an empty-flight reference at t = 2.50 s (ball caught at far right, passer settled)
    // and an exact t0 = RELEASE_T instantaneous reference to measure pure shutter-blur direction & extent!
    const bgRef = await page.evaluate(
      (args) => window.renderIntegrated(...args),
      [[2.5], [1.0], ballRoi, staticRoi],
    );
    const t0Ref = await page.evaluate(
      (args) => window.renderIntegrated(...args),
      [[RELEASE_T], [1.0], ballRoi, staticRoi],
    );

    // Measure stationary test-point high-contrast edge footprint at t0 (bright arch wall vs dark courtyard gap).
    function measureStaticFootprint(linearBuf) {
      const { w: sw, h: sh } = staticRoi;
      const lumas = new Float32Array(sw * sh);
      let minL = Infinity, maxL = -Infinity;
      for (let i = 0; i < sw * sh; i++) {
        const l = 0.2126 * linearBuf[i * 3] + 0.7152 * linearBuf[i * 3 + 1] + 0.0722 * linearBuf[i * 3 + 2];
        lumas[i] = l;
        if (l < minL) minL = l;
        if (l > maxL) maxL = l;
      }
      const mid = (minL + maxL) * 0.5;
      let brightCount = 0;
      let sumX = 0, sumY = 0;
      for (let y = 0; y < sh; y++) {
        for (let x = 0; x < sw; x++) {
          if (lumas[y * sw + x] >= mid) {
            brightCount++;
            sumX += x;
            sumY += y;
          }
        }
      }
      return {
        brightPixelCount: brightCount,
        centroid: [Number((sumX / Math.max(1, brightCount)).toFixed(3)), Number((sumY / Math.max(1, brightCount)).toFixed(3))],
      };
    }
    const baseStaticFootprint = measureStaticFootprint(t0Ref.staticLinear);

    // Extract instantaneous t0 ball centroid in linear orange chroma vs empty background.
    function extractBallStats(linearBuf, prStart, extentPredPx, ux, uy) {
      const ballPts = [];
      const { w: rw, h: rh } = ballRoi;
      const ballRadPx = radius * prStart.pxPerMetre;
      for (let dy = 0; dy < rh; dy++) {
        for (let dx = 0; dx < rw; dx++) {
          const idx = (dy * rw + dx) * 3;
          const r = linearBuf[idx];
          const g = linearBuf[idx + 1];
          const b = linearBuf[idx + 2];
          const br = bgRef.ballLinear[idx];
          const bg = bgRef.ballLinear[idx + 1];
          const bb = bgRef.ballLinear[idx + 2];
          const delta = Math.abs(r - br) + Math.abs(g - bg) + Math.abs(b - bb);
          const warmExcess = (r - b) - (br - bb);
          if (delta > 0.055 && warmExcess > 0.015) {
            const gx = ballRoi.x + dx;
            const gy = ballRoi.y + dy;
            const relX = gx - prStart.x;
            const relY = gy - prStart.y;
            const along = relX * ux + relY * uy;
            const perp = Math.abs(-relX * uy + relY * ux);
            if (along >= -ballRadPx - 3 && along <= extentPredPx + ballRadPx + 3 && perp <= ballRadPx + 3) {
              ballPts.push({ x: gx, y: gy, along, perp, weight: warmExcess });
            }
          }
        }
      }
      const totalW = ballPts.reduce((s, p) => s + p.weight, 0);
      const meanX = ballPts.reduce((s, p) => s + p.x * p.weight, 0) / Math.max(1e-9, totalW);
      const meanY = ballPts.reduce((s, p) => s + p.y * p.weight, 0) / Math.max(1e-9, totalW);
      const alongVals = ballPts.map((p) => p.along);
      const perpVals = ballPts.map((p) => p.perp);
      return {
        count: ballPts.length,
        meanX,
        meanY,
        footprintAlongPx: alongVals.length ? Math.max(...alongVals) - Math.min(...alongVals) : 0,
        footprintAcrossPx: perpVals.length ? 2 * Math.max(...perpVals) : 0,
      };
    }

    const baseVecDx = pEnd30.x - pStart.x;
    const baseVecDy = pEnd30.y - pStart.y;
    const baseVecLen = Math.hypot(baseVecDx, baseVecDy);
    const t0Ball = extractBallStats(t0Ref.ballLinear, pStart, 0, baseVecDx / baseVecLen, baseVecDy / baseVecLen);

    // Hash the exact 3D court source assets used by the skinned rig.
    const rigAssets = {};
    for (const asset of ["passer.glb", "receiver.glb", "garden.hdr", "garden.webp"]) {
      rigAssets[asset] = sha256Buf(await readFile(join(process.cwd(), "public/court", asset)));
    }

    const windowReceipts = {};
    const staticPatches = {};
    const renderedOutputs = {};

    for (const win of WINDOWS) {
      // Midpoint quadrature across [RELEASE_T, RELEASE_T + duration] with equal box-shutter weights 1/N.
      const times = [];
      const weights = [];
      for (let k = 0; k < SAMPLES; k++) {
        const u = (k + 0.5) / SAMPLES;
        times.push(Number((RELEASE_T + u * win.durationSeconds).toFixed(7)));
        weights.push(Number((1 / SAMPLES).toFixed(8)));
      }
      // Adjust middle sample slightly so weights sum strictly to 1.0 in IEEE-754 representation.
      const sumOther = weights.slice(0, -1).reduce((a, b) => a + b, 0);
      weights[weights.length - 1] = Number((1 - sumOther).toFixed(8));

      const result = await page.evaluate(
        (args) => window.renderIntegrated(...args),
        [times, weights, ballRoi, staticRoi],
      );
      const rgbBuf = Buffer.from(result.rgbBase64, "base64");
      const jpgName = `shutter-${win.id}.jpg`;
      const jpgPath = join(outDir, jpgName);
      encodeRgbToJpeg(rgbBuf, WIDTH, HEIGHT, jpgPath);

      // Compute exact physical projected path for this shutter window.
      const b0 = passAt(PASS, RELEASE_T).ball;
      const b1 = passAt(PASS, RELEASE_T + win.durationSeconds).ball;
      const pr0 = projectWide([b0.x, b0.y, 0]);
      const pr1 = projectWide([b1.x, b1.y, 0]);
      const dxPred = pr1.x - pr0.x;
      const dyPred = pr1.y - pr0.y;
      const extentPredPx = Math.hypot(dxPred, dyPred);
      const anglePredDeg = (Math.atan2(dyPred, dxPred) * 180) / Math.PI;
      const ux = extentPredPx > 1e-9 ? dxPred / extentPredPx : 1;
      const uy = extentPredPx > 1e-9 ? dyPred / extentPredPx : 0;

      // Measure actual ball streak footprint & motion-blur direction in linear light:
      // 1) Along-track extent via orange-chroma excess vs empty court.
      // 2) Blur direction via the pure motion-shift vector: 2 * (centroid(window) - centroid(t0))
      //    eliminates sphere shading bias and static background interference!
      const stats = extractBallStats(result.ballLinear, pr0, extentPredPx, ux, uy);
      const shiftX = stats.meanX - t0Ball.meanX;
      const shiftY = stats.meanY - t0Ball.meanY;
      const blurDirDeg = (Math.atan2(shiftY, shiftX) * 180) / Math.PI;
      const centroidBlurExtentPx = 2 * Math.hypot(shiftX, shiftY);
      const stFootprint = measureStaticFootprint(result.staticLinear);
      staticPatches[win.id] = { linear: result.staticLinear, footprint: stFootprint };

      renderedOutputs[win.id] = {
        win,
        times,
        weights,
        jpgName,
        jpgSha256: sha256Buf(await readFile(jpgPath)),
        jpgBytes: (await readFile(jpgPath)).length,
        pr0,
        pr1,
        b0,
        b1,
        extentPredPx,
        anglePredDeg,
        blurDirDeg,
        centroidBlurExtentPx,
        footprintAlongPx: stats.footprintAlongPx,
        footprintAcrossPx: stats.footprintAcrossPx,
        ballPixelCount: stats.count,
        centroidPx: [Number(stats.meanX.toFixed(2)), Number(stats.meanY.toFixed(2))],
        ballDiameterPredPx: 2 * radius * pr0.pxPerMetre,
      };
    }

    // Compare stationary test point across all 3 windows against the sharpest (1/480 s) reference!
    const refStatic = staticPatches["1-480"].linear;

    for (const win of WINDOWS) {
      const rec = renderedOutputs[win.id];
      const patch = staticPatches[win.id].linear;
      const fp = staticPatches[win.id].footprint;
      let maxDiff = 0;
      let sumDiff = 0;
      for (let i = 0; i < patch.length; i++) {
        const d = Math.abs(patch[i] - refStatic[i]);
        if (d > maxDiff) maxDiff = d;
        sumDiff += d;
      }
      const staticMae = sumDiff / patch.length;
      const footprintShiftPx = Math.hypot(
        fp.centroid[0] - baseStaticFootprint.centroid[0],
        fp.centroid[1] - baseStaticFootprint.centroid[1],
      );
      const measuredBlurPx = Math.max(0, rec.footprintAlongPx - t0Ball.footprintAlongPx);
      const angleErrorDeg = Math.abs(rec.blurDirDeg - rec.anglePredDeg);

      const receipt = {
        schema: "fss.juniper_shutter_window.v1",
        windowId: win.id,
        label: win.label,
        shutterDenominator: win.denominator,
        durationSeconds: Number(win.durationSeconds.toFixed(7)),
        durationMs: Number((win.durationSeconds * 1000).toFixed(3)),
        releaseInstantSeconds: RELEASE_T,
        windowEndSeconds: Number((RELEASE_T + win.durationSeconds).toFixed(7)),
        integrationSpace: "IEC 61966-2-1 linear RGB (sRGB decoded -> weighted sum -> sRGB encoded)",
        exposureNormalization: "unit_weight_sum_for_motion_comparison",
        relativeLinearExposure: win.relativeExposure,
        evDeltaVs1_480: win.evDelta,
        sampleCount: SAMPLES,
        sampleTimesSeconds: rec.times,
        sampleWeights: rec.weights,
        weightSum: Number(rec.weights.reduce((a, b) => a + b, 0).toFixed(8)),
        camera: CAMERA,
        passParameters: PASS,
        plateFile: rec.jpgName,
        plateSha256: rec.jpgSha256,
        plateBytes: rec.jpgBytes,
        rigAssetSha256: rigAssets,
        physicalPath: {
          startWorldM: [Number(rec.b0.x.toFixed(4)), Number(rec.b0.y.toFixed(4)), 0],
          endWorldM: [Number(rec.b1.x.toFixed(4)), Number(rec.b1.y.toFixed(4)), 0],
          startPixel: [Number(rec.pr0.x.toFixed(2)), Number(rec.pr0.y.toFixed(2))],
          endPixel: [Number(rec.pr1.x.toFixed(2)), Number(rec.pr1.y.toFixed(2))],
          displacement3DM: Number(Math.hypot(rec.b1.x - rec.b0.x, rec.b1.y - rec.b0.y).toFixed(4)),
          predictedBlurExtentPx: Number(rec.extentPredPx.toFixed(2)),
          predictedAngleDeg: Number(rec.anglePredDeg.toFixed(2)),
          ballDiameterPx: Number(rec.ballDiameterPredPx.toFixed(2)),
        },
        measuredBlur: {
          roi: ballRoi,
          pixelCount: rec.ballPixelCount,
          centroidPx: rec.centroidPx,
          footprintAlongPathPx: Number(rec.footprintAlongPx.toFixed(2)),
          footprintAcrossPathPx: Number(rec.footprintAcrossPx.toFixed(2)),
          measuredBlurExtentPx: Number(measuredBlurPx.toFixed(2)),
          centroidShiftBlurExtentPx: Number(rec.centroidBlurExtentPx.toFixed(2)),
          extentDifferencePx: Number(Math.abs(rec.centroidBlurExtentPx - rec.extentPredPx).toFixed(2)),
          measuredBlurDirectionDeg: Number(rec.blurDirDeg.toFixed(2)),
          directionErrorDeg: Number(angleErrorDeg.toFixed(2)),
        },
        stationaryTestPoint: {
          label: "Rear courtyard architectural arch lintel",
          worldM: STATIONARY_WORLD_PT,
          pixel: [Number(pStatic.x.toFixed(2)), Number(pStatic.y.toFixed(2))],
          roi: staticRoi,
          brightPixelCount: fp.brightPixelCount,
          brightPixelDeltaVsT0: fp.brightPixelCount - baseStaticFootprint.brightPixelCount,
          linearMaxDiffVs1_480: Number(maxDiff.toFixed(6)),
          linearMaeVs1_480: Number(staticMae.toFixed(6)),
          footprintShiftPx: Number(footprintShiftPx.toFixed(4)),
        },
      };

      const receiptName = `shutter-${win.id}.json`;
      await writeFile(join(outDir, receiptName), JSON.stringify(receipt, null, 2) + "\n");
      windowReceipts[win.id] = {
        receiptFile: receiptName,
        plateFile: rec.jpgName,
        receipt,
      };

      console.log(
        `Window ${win.label}: predBlur=${receipt.physicalPath.predictedBlurExtentPx}px ` +
          `centroidBlur=${receipt.measuredBlur.centroidShiftBlurExtentPx}px ` +
          `spanBlur=${receipt.measuredBlur.measuredBlurExtentPx}px ` +
          `predAngle=${receipt.physicalPath.predictedAngleDeg}° measDir=${receipt.measuredBlur.measuredBlurDirectionDeg}° ` +
          `(err=${receipt.measuredBlur.directionErrorDeg}°), ` +
          `staticShift=${receipt.stationaryTestPoint.footprintShiftPx}px staticMaxDiff=${receipt.stationaryTestPoint.linearMaxDiffVs1_480}`,
      );
    }

    // Seal replay.json over all generated plates and per-window receipts.
    const files = {};
    for (const win of WINDOWS) {
      for (const name of [`shutter-${win.id}.jpg`, `shutter-${win.id}.json`]) {
        const buf = await readFile(join(outDir, name));
        files[name] = { sha256: sha256Buf(buf), bytes: buf.length };
      }
    }

    const manifest = {
      schema: "fss.juniper_shutter_blur.v1",
      site: "site:juniper-demo",
      camera: CAMERA,
      releaseInstantSeconds: RELEASE_T,
      sampleCountPerWindow: SAMPLES,
      passParameters: PASS,
      rigAssetSha256: rigAssets,
      stationaryTestPoint: {
        label: "Rear courtyard architectural corner",
        worldM: STATIONARY_WORLD_PT,
        pixel: [Number(pStatic.x.toFixed(2)), Number(pStatic.y.toFixed(2))],
        roi: staticRoi,
      },
      ballRoi,
      windows: WINDOWS.map((w) => ({
        id: w.id,
        label: w.label,
        denominator: w.denominator,
        plateFile: `shutter-${w.id}.jpg`,
        receiptFile: `shutter-${w.id}.json`,
      })),
      files,
    };

    await writeFile(join(outDir, "replay.json"), JSON.stringify(manifest, null, 2) + "\n");
    console.log(`Generated shutter-blur exhibit in ${outDir}: ${Object.keys(files).length + 1} files`);
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

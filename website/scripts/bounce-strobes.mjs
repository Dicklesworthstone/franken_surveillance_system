/**
 * Generate the Juniper House 'Freeze a bounce into a sequence of poses' chronophotograph
 * exhibit under `public/watch/bounce-strobes/` (fss-juniper-strobes-jz7aw).
 *
 * 1. Renders ONE clean static courtyard floor/background plate (`plate-floor.png`) from the
 *    locked `wide` camera with players and ball hidden so the floor is NEVER composited twice.
 * 2. Renders six transparent-background RGBA foreground layers of the articulated skinned
 *    courtyard players and basketball at exact 24 fps film frames spanning release to capture.
 * 3. Composites ONLY foreground pixels (alpha > 0) over the single static floor plate in linear
 *    light via Python PIL, mathematically asserting maxAbsChannelDiff === 0 on static floor patches.
 * 4. Extracts the exact original Garden & Patio camera frames from `public/court/{garden,patio}.mp4`,
 *    verifies each film PTS via `ffprobe` and physics via `lib/pass.js`, and seals `replay.json`.
 */

import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { createReadStream, existsSync, readFileSync } from "node:fs";
import { mkdir, mkdtemp, readdir, readFile, rename, rm, writeFile } from "node:fs/promises";
import { createServer } from "node:http";
import { once } from "node:events";
import { join, resolve } from "node:path";
import { fileURLToPath } from "node:url";
import { build } from "esbuild";
import { chromium } from "playwright-core";
import { conditions, frameRate, passAt } from "../lib/pass.js";
import { cameraRig, imageSize as pairImageSize, project as projectStereo } from "../lib/stereo.js";

const WEB = fileURLToPath(new URL("../", import.meta.url));
const COURT_DIR = join(WEB, "public/court");
const WIDTH = 1280;
const HEIGHT = 720;

// Six exact 24 fps film frames spanning release (0.800 s), floor contact (1.131 s), and capture (1.552 s).
const EXPOSURE_SPEC = [
  {
    id: "pose-1-release",
    index: 1,
    frame: 19,
    shortLabel: "Release",
    cue: "Passer extends at release",
    playerAlpha: 0.34,
    ballAlpha: 0.78,
  },
  {
    id: "pose-2-descent",
    index: 2,
    frame: 23,
    shortLabel: "Early descent",
    cue: "Descending toward floor",
    playerAlpha: 0.44,
    ballAlpha: 0.84,
  },
  {
    id: "pose-3-contact",
    index: 3,
    frame: 27,
    shortLabel: "Floor contact",
    cue: "28 mm above court surface",
    playerAlpha: 0.56,
    ballAlpha: 0.92,
  },
  {
    id: "pose-4-rebound",
    index: 4,
    frame: 30,
    shortLabel: "Rebound rise",
    cue: "Rising after first bounce",
    playerAlpha: 0.70,
    ballAlpha: 0.94,
  },
  {
    id: "pose-5-approach",
    index: 5,
    frame: 34,
    shortLabel: "Approach",
    cue: "Receiver reaches to meet ball",
    playerAlpha: 0.84,
    ballAlpha: 0.97,
  },
  {
    id: "pose-6-capture",
    index: 6,
    frame: 38,
    shortLabel: "Capture",
    cue: "Ball secured in hands",
    playerAlpha: 1.0,
    ballAlpha: 1.0,
  },
];

// Static floor / architecture test patches guaranteed clear of players and ball across all 6 exposures.
const FLOOR_CONTROL_PATCHES = [
  { id: "front-left-apron", rect: [40, 620, 260, 700] },
  { id: "bottom-center-slab", rect: [500, 645, 780, 708] },
  { id: "front-right-apron", rect: [1020, 620, 1240, 700] },
];

const sha256Hex = (buf) => createHash("sha256").update(buf).digest("hex");
const sha256Pin = (buf) => "sha256:" + sha256Hex(buf);

function probeFilmPts(filmPath) {
  const raw = execFileSync(
    "ffprobe",
    [
      "-v",
      "error",
      "-select_streams",
      "v:0",
      "-show_entries",
      "frame=pts_time,best_effort_timestamp_time",
      "-of",
      "json",
      filmPath,
    ],
    { encoding: "utf8" },
  );
  const parsed = JSON.parse(raw);
  return parsed.frames.map((f) => Number(f.best_effort_timestamp_time ?? f.pts_time));
}

function projectWideCamera(point, width, height) {
  const aspect = width / height;
  const scale = Math.max(1, 1.53 / aspect);
  const pos = [1.35 * scale, 1.72 * scale, 6.28 * scale];
  const target = [0, 1.04, 0];
  const fov = 33;

  const sub = (a, b) => [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
  const dot = (a, b) => a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
  const cross = (a, b) => [
    a[1] * b[2] - a[2] * b[1],
    a[2] * b[0] - a[0] * b[2],
    a[0] * b[1] - a[1] * b[0],
  ];
  const unit = (a) => {
    const n = Math.hypot(a[0], a[1], a[2]);
    return [a[0] / n, a[1] / n, a[2] / n];
  };

  const forward = unit(sub(target, pos));
  const right = unit(cross(forward, [0, 1, 0]));
  const up = cross(right, forward);
  const focal = height / (2 * Math.tan((fov * Math.PI) / 360));
  const d = sub(point, pos);
  const z = dot(d, forward);
  const k = focal / z;
  return [width / 2 + k * dot(d, right), height / 2 - k * dot(d, up)];
}

async function renderRigLayers(stageDir) {
  const bundle = await build({
    stdin: {
      contents: `
import * as T from "three";
import { GLTFLoader } from "three/addons/loaders/GLTFLoader.js";
import { HDRLoader } from "three/addons/loaders/HDRLoader.js";
import { player } from "./lib/pass-actor.js";
import { basketball, courtyard } from "./lib/court-yard.js";
import { conditions, passAt } from "./lib/pass.js";

const canvas = document.querySelector("canvas");
async function boot() {
  const renderer = new T.WebGLRenderer({
    canvas,
    antialias: true,
    alpha: true,
    preserveDrawingBuffer: true,
    powerPreference: "high-performance",
  });
  renderer.setPixelRatio(1);
  renderer.outputColorSpace = T.SRGBColorSpace;
  renderer.toneMapping = T.ACESFilmicToneMapping;
  renderer.toneMappingExposure = 1.11;
  renderer.shadowMap.enabled = true;
  renderer.shadowMap.type = T.PCFSoftShadowMap;

  const scene = new T.Scene();
  const loader = new GLTFLoader();
  const [first, second, sky, foliage] = await Promise.all([
    loader.loadAsync("/court/passer.glb"),
    loader.loadAsync("/court/receiver.glb"),
    new HDRLoader().loadAsync("/court/garden.hdr"),
    new T.TextureLoader().loadAsync("/court/garden.webp"),
  ]);

  sky.mapping = T.EquirectangularReflectionMapping;
  scene.environment = sky;
  scene.background = sky;
  scene.environmentIntensity = 0.52;
  scene.backgroundIntensity = 0.7;
  scene.backgroundBlurriness = 0.055;
  scene.environmentRotation.y = scene.backgroundRotation.y = 2.1;

  const court = courtyard();
  scene.add(court);

  foliage.colorSpace = T.SRGBColorSpace;
  const matte = new T.Mesh(
    new T.PlaneGeometry(34, 11.3),
    new T.MeshBasicMaterial({ map: foliage, toneMapped: false }),
  );
  matte.position.set(0, 5.08, -8.15);
  scene.add(matte);

  const ambient = new T.HemisphereLight("#fff3dc", "#b9876c", 0.85);
  scene.add(ambient);
  const sun = new T.DirectionalLight("#fff1d7", 3.15);
  sun.position.set(-5.3, 7, 3.1);
  sun.castShadow = true;
  Object.assign(sun.shadow.camera, {
    left: -8, right: 8, bottom: -6, top: 6, near: 0.1, far: 26,
  });
  sun.shadow.mapSize.set(2048, 2048);
  sun.shadow.normalBias = 0.013;
  sun.shadow.bias = -0.0003;
  scene.add(sun);

  const people = [player(first, true), player(second, false)];
  scene.add(...people.map((p) => p.group));
  const ball = basketball();
  ball.castShadow = true;
  scene.add(ball);

  const camera = new T.PerspectiveCamera(33, ${WIDTH} / ${HEIGHT}, 0.05, 100);
  const scale = Math.max(1, 1.53 / (${WIDTH} / ${HEIGHT}));
  camera.position.set(1.35 * scale, 1.72 * scale, 6.28 * scale);
  camera.lookAt(0, 1.04, 0);
  renderer.setSize(${WIDTH}, ${HEIGHT}, false);

  const poseAt = (t) => {
    const p = conditions[0];
    const q = passAt(p, t);
    people.forEach((person) => person.pose(p, q, t));
    ball.position.set(q.ball.x, q.ball.y, 0);
    ball.rotation.z = -Math.max(0, Math.min(t - q.release, q.caught ? q.flight.travel : 4)) * p.speed * 3.1;
  };

  window.renderMode = (mode, t) => {
    if (mode === "floor") {
      scene.background = sky;
      court.visible = true;
      matte.visible = true;
      people.forEach((p) => { p.group.visible = false; });
      ball.visible = false;
      renderer.setClearColor(0x000000, 1);
      renderer.clear();
      renderer.render(scene, camera);
    } else if (mode === "players") {
      poseAt(t);
      scene.background = null;
      court.visible = false;
      matte.visible = false;
      people.forEach((p) => { p.group.visible = true; });
      ball.visible = false;
      renderer.setClearColor(0x000000, 0);
      renderer.clear();
      renderer.render(scene, camera);
    } else if (mode === "ball") {
      poseAt(t);
      scene.background = null;
      court.visible = false;
      matte.visible = false;
      people.forEach((p) => { p.group.visible = false; });
      ball.visible = true;
      renderer.setClearColor(0x000000, 0);
      renderer.clear();
      renderer.render(scene, camera);
    }
    return canvas.toDataURL("image/png").split(",")[1];
  };
}
boot().catch((e) => { console.error(e); window.bootError = String(e); });
      `,
      resolveDir: WEB,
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
      ["/court/passer.glb", "/court/receiver.glb", "/court/garden.hdr", "/court/garden.webp"].includes(
        req.url,
      )
    ) {
      createReadStream(join(WEB, "public", req.url)).pipe(res);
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
    page.on("pageerror", (e) => console.error(e.message));
    await page.goto("http://127.0.0.1:" + server.address().port);
    await page.waitForFunction(() => typeof window.renderMode === "function" || window.bootError);
    const bootError = await page.evaluate(() => window.bootError);
    if (bootError) throw new Error(bootError);

    // 1. Render static floor plate ONCE (no actors, no ball).
    const floorB64 = await page.evaluate(() => window.renderMode("floor", 0));
    await writeFile(join(stageDir, "plate-floor.png"), Buffer.from(floorB64, "base64"));

    // 2. Render foreground-only RGBA layers (players + ball) for each of the 6 exposures.
    for (const exp of EXPOSURE_SPEC) {
      const t = exp.frame / frameRate;
      const playersB64 = await page.evaluate(([m, time]) => window.renderMode(m, time), ["players", t]);
      const ballB64 = await page.evaluate(([m, time]) => window.renderMode(m, time), ["ball", t]);
      await writeFile(join(stageDir, `fg-players-${exp.frame}.png`), Buffer.from(playersB64, "base64"));
      await writeFile(join(stageDir, `fg-ball-${exp.frame}.png`), Buffer.from(ballB64, "base64"));
    }
  } finally {
    await browser.close();
    server.close();
  }
}

async function main() {
  const positional = process.argv.slice(2).filter((arg) => !arg.startsWith("-"));
  const dest = resolve(positional[0] || join(WEB, "public/watch/bounce-strobes"));
  const overwrite = process.argv.includes("--overwrite");
  if (existsSync(dest) && !overwrite) {
    throw new Error("Destination exists; pass --overwrite to replace cleanly.");
  }

  // Verify original court films match public/court/capture.json before extracting pairs.
  const courtCapture = JSON.parse(readFileSync(join(COURT_DIR, "capture.json"), "utf8"));
  const filmDigests = {};
  const filmPts = {};
  for (const cam of ["garden", "patio"]) {
    const filmPath = join(COURT_DIR, `${cam}.mp4`);
    const hex = sha256Hex(await readFile(filmPath));
    assert.equal(hex, courtCapture.files[`${cam}.mp4`], `${cam}.mp4 digest mismatch vs court/capture.json`);
    filmDigests[cam] = "sha256:" + hex;
    filmPts[cam] = probeFilmPts(filmPath);
    assert.equal(filmPts[cam].length, 96, `${cam}.mp4 must have 96 frames at 24 fps`);
  }

  await mkdir(join(dest, ".."), { recursive: true });
  const tmpRoot = await mkdtemp(join(dest, "..", ".strobes-stage-"));
  const layersDir = join(tmpRoot, "layers");
  const outDir = join(tmpRoot, "out");
  await mkdir(layersDir);
  await mkdir(outDir);

  try {
    // Render static floor plate + 6 RGBA foreground exposures from the live skinned rig.
    await renderRigLayers(layersDir);

    // Copy static floor plate into final bundle and composite ONLY foreground RGBA layers in linear light.
    const specPath = join(tmpRoot, "composite-spec.json");
    await writeFile(
      specPath,
      JSON.stringify({
        layersDir,
        outDir,
        exposures: EXPOSURE_SPEC,
        floorControlPatches: FLOOR_CONTROL_PATCHES,
      }),
    );

    const compositeOut = execFileSync(
      "python3",
      [join(WEB, "scripts/composite-bounce-strobes.py"), specPath],
      { encoding: "utf8" },
    );
    const floorProof = JSON.parse(compositeOut);
    assert.equal(floorProof.floorCompositeCount, 1, "Floor must be composited exactly once");
    assert.equal(floorProof.maxAbsChannelDiffAcrossControls, 0, "Static floor pixels drifted");

    // Extract original Garden & Patio camera frames from the verified films and compute physics metadata.
    const passParams = conditions[0];
    const baseState = passAt(passParams, 0);
    const exposures = [];

    for (const exp of EXPOSURE_SPEC) {
      const timeSeconds = exp.frame / frameRate;
      const q = passAt(passParams, timeSeconds);
      const ball3d = [q.ball.x, q.ball.y, 0];
      const widePx = projectWideCamera(ball3d, WIDTH, HEIGHT);

      const pair = {};
      for (const cam of ["garden", "patio"]) {
        const pts = filmPts[cam][exp.frame];
        assert.ok(
          Math.abs(pts - timeSeconds) < 1e-3,
          `${cam} frame ${exp.frame} film PTS ${pts} disagrees with ${timeSeconds}`,
        );
        const filename = `${cam}-${exp.frame}.jpg`;
        execFileSync("ffmpeg", [
          "-nostdin",
          "-v",
          "error",
          "-y",
          "-i",
          join(COURT_DIR, `${cam}.mp4`),
          "-vf",
          `select=eq(n\\,${exp.frame})`,
          "-frames:v",
          "1",
          "-q:v",
          "3",
          "-threads",
          "1",
          join(outDir, filename),
        ]);
        const [u, v] = projectStereo(cam, ball3d);
        pair[cam] = {
          image: filename,
          filmPtsSeconds: Number(pts.toFixed(6)),
          projectedBallPx: [Number(u.toFixed(2)), Number(v.toFixed(2))],
        };
      }

      exposures.push({
        id: exp.id,
        index: exp.index,
        frame: exp.frame,
        shortLabel: exp.shortLabel,
        cue: exp.cue,
        timeSeconds: Number(timeSeconds.toFixed(6)),
        sinceReleaseSeconds: Number((timeSeconds - baseState.release).toFixed(6)),
        playerAlpha: exp.playerAlpha,
        ballAlpha: exp.ballAlpha,
        phase: q.phase,
        contacts: q.ball.contacts,
        ballMetres: [Number(q.ball.x.toFixed(4)), Number(q.ball.y.toFixed(4)), 0],
        wideBallPx: [Number(widePx[0].toFixed(2)), Number(widePx[1].toFixed(2))],
        pair,
      });
    }

    // Also compute continuous 48-sample projected physics trajectory curve for SVG overlay.
    const arcSamples = [];
    for (let i = 0; i <= 48; i++) {
      const t = baseState.release + (baseState.arrival - baseState.release) * (i / 48);
      const q = passAt(passParams, t);
      const [u, v] = projectWideCamera([q.ball.x, q.ball.y, 0], WIDTH, HEIGHT);
      arcSamples.push([Number(u.toFixed(1)), Number(v.toFixed(1))]);
    }
    const contactPos = passAt(passParams, baseState.contact).ball;
    const contactWidePx = projectWideCamera([contactPos.x, contactPos.y, 0], WIDTH, HEIGHT);

    const files = {};
    for (const name of (await readdir(outDir)).sort()) {
      if (name === "replay.json") continue;
      files[name] = sha256Pin(await readFile(join(outDir, name)));
    }

    const manifest = {
      schema: "fss.website.bounce_strobes.v1",
      fps: frameRate,
      plateSize: [WIDTH, HEIGHT],
      pairImageSize,
      lockedCamera: {
        id: "wide",
        label: "Locked court elevation (wide)",
        position: [1.35, 1.72, 6.28],
        target: [0, 1.04, 0],
        fovDeg: 33,
      },
      passParameters: passParams,
      physicsTimeline: {
        releaseSeconds: Number(baseState.release.toFixed(6)),
        firstContactSeconds: Number(baseState.contact.toFixed(6)),
        arrivalSeconds: Number(baseState.arrival.toFixed(6)),
        caught: baseState.caught,
        crossingHeightMetres: Number(baseState.crossing.y.toFixed(4)),
        contactsAtArrival: baseState.crossing.contacts,
        contactBallMetres: [Number(contactPos.x.toFixed(4)), Number(contactPos.y.toFixed(4)), 0],
        contactWidePx: [Number(contactWidePx[0].toFixed(2)), Number(contactWidePx[1].toFixed(2))],
      },
      sourceFilms: {
        garden: { file: "/court/garden.mp4", sha256: filmDigests.garden, camera: cameraRig.garden },
        patio: { file: "/court/patio.mp4", sha256: filmDigests.patio, camera: cameraRig.patio },
      },
      assets: {
        chronophotograph: "chronophotograph.png",
        staticFloorPlate: "plate-floor.png",
      },
      floorSingleCompositeProof: floorProof,
      arcWidePx: arcSamples,
      exposures,
      files,
    };

    await writeFile(join(outDir, "replay.json"), JSON.stringify(manifest, null, 2) + "\n");

    // Validate before atomic swap into destination.
    execFileSync("node", [join(WEB, "scripts/check-bounce-strobes.mjs"), outDir], { stdio: "inherit" });

    if (existsSync(dest)) await rm(dest, { recursive: true, force: true });
    await rename(outDir, dest);
    console.log("Published bounce-strobes chronophotograph to", dest);
  } finally {
    await rm(tmpRoot, { recursive: true, force: true });
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

/**
 * Render the Juniper House 'One pass on three surfaces' exhibit (`fss-juniper-surfaces-bu5lh`)
 * directly from the skinned Three.js courtyard rig (`lib/court-stage.js` + `lib/pass.js`).
 *
 * Holds release (0.800 s), horizontal speed (4.8 m/s), player spacing (4.2 m), passer height
 * (1.8 m), and camera geometry (`wide`) strictly constant while varying only the authored floor
 * restitution coefficient `rebound`:
 *   - Hard court    (e = 0.82): 1 contact -> Caught at 1.5516 s (y = 0.888 m)
 *   - Damped rubber (e = 0.62): 1 contact -> Missed low at 1.5516 s (y = 0.489 m; 2nd bounce 1.7308 s)
 *   - Soft turf     (e = 0.39): 2 contacts before catch plane (2nd bounce 1.5082 s -> Missed at y = 0.141 m)
 *
 * Outputs:
 *   - 3 full 960x540 reference plates (with showPath=true trajectory arc) + 3 individual settings JSONs
 *   - 6 synchronized cue frames (640x360) for each surface (18 frames total)
 *   - 2 synchronized 24 fps MP4 film strips (`hard-catch.mp4` for one contact + catch, `turf-miss.mp4` for miss)
 *   - `replay.json` sealing all files, free-flight contact times, analytical trajectories, and rig asset digests
 *
 * Run from website/:
 *   node scripts/render-surfaces.mjs public/watch/three-surfaces
 */

import { build } from "esbuild";
import { chromium } from "playwright-core";
import { createServer } from "node:http";
import { createHash } from "node:crypto";
import { once } from "node:events";
import { createReadStream } from "node:fs";
import { mkdir, readFile, writeFile } from "node:fs/promises";
import { join, resolve } from "node:path";
import { encodeFilm } from "./render-motion.mjs";
import { G } from "../lib/motion.js";
import { drag, flight, freeBall, passAt, radius, release } from "../lib/pass.js";

const BASE = { style: "bounce", spacing: 4.2, speed: 4.8, height: 1.8 };
const CAMERA = {
  view: "wide",
  position: [1.35, 1.72, 6.28],
  target: [0, 1.04, 0],
  fovDegrees: 33,
  refWidth: 960,
  refHeight: 540,
  stripWidth: 640,
  stripHeight: 360,
};

const SURFACES = [
  { id: "hard", name: "Hard court", rebound: 0.82, color: "#d8f47b", note: "Crisp single rebound into receiver catch envelope (0.57 to 1.56 m)." },
  { id: "rubber", name: "Damped rubber", rebound: 0.62, color: "#a4d7d4", note: "Single bounce falls 8 cm short of catch reach; second contact at 1.731 s." },
  { id: "turf", name: "Soft turf", rebound: 0.39, color: "#ffbc86", note: "Second floor contact at 1.508 s occurs before the catch plane; missed catch." },
];

function sha256Buf(buf) {
  return createHash("sha256").update(buf).digest("hex");
}

function contactTimes(params) {
  const f = flight(params);
  const times = [];
  let t = release + f.first;
  let up = f.impactSpeed * params.rebound;
  times.push(Number(t.toFixed(6)));
  for (let k = 0; k < 4 && up > 0.025; k++) {
    t += (2 * up) / G;
    times.push(Number(t.toFixed(6)));
    up *= params.rebound;
  }
  return {
    firstContactSeconds: Number((release + f.first).toFixed(6)),
    arrivalSeconds: Number((release + f.travel).toFixed(6)),
    contactTimesSeconds: times,
  };
}

async function main() {
  const outArg = process.argv[2];
  if (!outArg) {
    console.error("Usage: node scripts/render-surfaces.mjs <new-output-dir>");
    process.exit(1);
  }
  const outDir = resolve(outArg);
  await mkdir(outDir, { recursive: true });

  // Compute exact analytical physics cues shared identically across all three surfaces!
  const pHard = { ...BASE, name: "Hard court", rebound: 0.82 };
  const pRubber = { ...BASE, name: "Damped rubber", rebound: 0.62 };
  const pTurf = { ...BASE, name: "Soft turf", rebound: 0.39 };
  const cHard = contactTimes(pHard);
  const cRubber = contactTimes(pRubber);
  const cTurf = contactTimes(pTurf);

  const CUES = [
    { id: "release", label: "Release", time: release, note: "Identical launch position and velocity across all three surfaces." },
    { id: "contact-1", label: "First contact", time: cHard.firstContactSeconds, note: "Identical free-flight first bounce (1.131 s) regardless of restitution." },
    { id: "rebound", label: "Mid-rebound", time: Number(((cHard.firstContactSeconds + cHard.arrivalSeconds) / 2).toFixed(6)), note: "Trajectories split sharply by floor restitution e." },
    { id: "turf-2nd", label: "Turf 2nd contact", time: cTurf.contactTimesSeconds[1], note: "Soft turf (e=0.39) hits the floor a second time before the catch plane." },
    { id: "arrival", label: "Catch plane", time: cHard.arrivalSeconds, note: "Hard court is caught at 0.888 m; rubber (0.489 m) and turf (0.141 m) miss." },
    { id: "rubber-2nd", label: "Follow-through", time: cRubber.contactTimesSeconds[1], note: "Hard court tucked in hands; rubber hits its second floor contact (1.731 s)." },
  ];

  // Build headless Three.js browser harness taking arbitrary pass parameters `p`!
  const bundle = await build({
    stdin: {
      contents: `
import { createCourtStage } from "./lib/court-stage.js";

const canvas = document.querySelector("canvas");
async function boot() {
  const stage = await createCourtStage(canvas, false);
  window.renderFrame = (params, t, showPath, w, h, q = 0.90) => {
    if (canvas.width !== w || canvas.height !== h) stage.resize(w, h);
    stage.draw(params, t, "wide", showPath, null);
    return canvas.toDataURL("image/jpeg", q).split(",")[1];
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

    const rigAssets = {};
    for (const asset of ["passer.glb", "receiver.glb", "garden.hdr", "garden.webp"]) {
      rigAssets[asset] = sha256Buf(await readFile(join(process.cwd(), "public/court", asset)));
    }

    const surfaceRecords = [];
    const generatedFiles = [];

    // Film strip synchronization window: t in [0.80 s, 2.00 s] at 24 fps -> 29 frames!
    const STRIP_FPS = 24;
    const STRIP_START_S = 0.8;
    const STRIP_FRAMES = 29; // 0.80 s .. 1.967 s

    for (const surf of SURFACES) {
      const params = { ...BASE, name: surf.name, rebound: surf.rebound };
      const contacts = contactTimes(params);
      const qArr = passAt(params, contacts.arrivalSeconds);

      // 1. Render full 960x540 reference plate with visible yellow trajectory arc at arrival instant!
      const refB64 = await page.evaluate(
        (args) => window.renderFrame(...args),
        [params, contacts.arrivalSeconds, true, CAMERA.refWidth, CAMERA.refHeight, 0.91],
      );
      const refName = `surface-${surf.id}-ref.jpg`;
      const refBuf = Buffer.from(refB64, "base64");
      await writeFile(join(outDir, refName), refBuf);
      generatedFiles.push(refName);

      // 2. Render all 6 synchronized cue frames (640x360) for this surface!
      const cueEntries = [];
      for (const cue of CUES) {
        const b64 = await page.evaluate(
          (args) => window.renderFrame(...args),
          [params, cue.time, true, CAMERA.stripWidth, CAMERA.stripHeight, 0.88],
        );
        const cueFile = `surface-${surf.id}-${cue.id}.jpg`;
        const cueBuf = Buffer.from(b64, "base64");
        await writeFile(join(outDir, cueFile), cueBuf);
        generatedFiles.push(cueFile);

        const q = passAt(params, cue.time);
        cueEntries.push({
          cueId: cue.id,
          timeSeconds: cue.time,
          imageFile: cueFile,
          imageSha256: sha256Buf(cueBuf),
          ballX: Number(q.ball.x.toFixed(4)),
          ballY: Number(q.ball.y.toFixed(4)),
          contacts: q.ball.contacts,
          phase: q.phase,
        });
      }

      // 3. Render synchronized MP4 film strips for the one-contact catch (`hard`) and double-bounce miss (`turf`)!
      let filmInfo = null;
      if (surf.id === "hard" || surf.id === "turf") {
        const mp4Name = surf.id === "hard" ? "strip-hard-catch.mp4" : "strip-turf-miss.mp4";
        async function* genFrames() {
          for (let k = 0; k < STRIP_FRAMES; k++) {
            const t = STRIP_START_S + k / STRIP_FPS;
            const b64 = await page.evaluate(
              (args) => window.renderFrame(...args),
              [params, t, false, 640, 360, 0.88],
            );
            yield Buffer.from(b64, "base64");
          }
        }
        await encodeFilm(join(outDir, mp4Name), STRIP_FPS, genFrames());
        generatedFiles.push(mp4Name);
        const mp4Buf = await readFile(join(outDir, mp4Name));
        filmInfo = {
          file: mp4Name,
          sha256: sha256Buf(mp4Buf),
          bytes: mp4Buf.length,
          fps: STRIP_FPS,
          startSeconds: STRIP_START_S,
          frameCount: STRIP_FRAMES,
          durationSeconds: Number((STRIP_FRAMES / STRIP_FPS).toFixed(4)),
        };
      }

      // 4. Sample dense no-WebGL side-elevation curve from release (0.80 s) to 2.00 s (61 points).
      const curve = [];
      for (let i = 0; i <= 60; i++) {
        const t = release + (i / 60) * 1.2;
        const q = passAt(params, t);
        curve.push([Number(t.toFixed(4)), Number(q.ball.x.toFixed(4)), Number(q.ball.y.toFixed(4))]);
      }

      // 5. Write per-surface reference settings JSON so every reference image carries its own settings!
      const settingsObj = {
        schema: "fss.juniper_surface_reference.v1",
        surfaceId: surf.id,
        name: surf.name,
        authoredRestitution: surf.rebound,
        fixedPassParameters: {
          style: BASE.style,
          releaseSeconds: release,
          speedMps: BASE.speed,
          spacingM: BASE.spacing,
          passerHeightM: BASE.height,
          ballRadiusM: radius,
          dragPerS: drag,
          gravityMps2: G,
        },
        camera: CAMERA,
        physics: {
          firstContactSeconds: contacts.firstContactSeconds,
          arrivalSeconds: contacts.arrivalSeconds,
          contactTimesSeconds: contacts.contactTimesSeconds,
          arrivalHeightM: Number(qArr.crossing.y.toFixed(4)),
          contactsAtArrival: qArr.crossing.contacts,
          catchEnvelopeM: [0.57, 1.56],
          caught: qArr.caught,
          outcome: qArr.caught ? "Caught (one contact)" : qArr.crossing.contacts >= 2 ? "Missed catch (two contacts before catch plane)" : "Missed catch (low rebound below reach)",
        },
        referenceImage: {
          file: refName,
          sha256: sha256Buf(refBuf),
          bytes: refBuf.length,
          cueTimeSeconds: contacts.arrivalSeconds,
        },
        synchronizedFilm: filmInfo,
        rigAssetSha256: rigAssets,
        cues: cueEntries,
      };
      const settingsName = `surface-${surf.id}.json`;
      await writeFile(join(outDir, settingsName), JSON.stringify(settingsObj, null, 2) + "\n");
      generatedFiles.push(settingsName);

      surfaceRecords.push({
        id: surf.id,
        name: surf.name,
        color: surf.color,
        note: surf.note,
        rebound: surf.rebound,
        settingsFile: settingsName,
        referenceFile: refName,
        synchronizedFilm: filmInfo,
        physics: settingsObj.physics,
        cues: cueEntries,
        curve,
      });

      console.log(
        `Rendered ${surf.name} (e=${surf.rebound}): 1st=${contacts.firstContactSeconds}s, ` +
          `arrival=${contacts.arrivalSeconds}s y=${settingsObj.physics.arrivalHeightM}m caught=${qArr.caught}`,
      );
    }

    const files = {};
    for (const name of [...new Set(generatedFiles)].sort()) {
      const buf = await readFile(join(outDir, name));
      files[name] = { sha256: sha256Buf(buf), bytes: buf.length };
    }

    const manifest = {
      schema: "fss.juniper_three_surfaces.v1",
      site: "site:juniper-demo",
      camera: CAMERA,
      fixedPassParameters: {
        style: BASE.style,
        releaseSeconds: release,
        speedMps: BASE.speed,
        spacingM: BASE.spacing,
        passerHeightM: BASE.height,
        ballRadiusM: radius,
        dragPerS: drag,
        gravityMps2: G,
      },
      rigAssetSha256: rigAssets,
      cues: CUES,
      surfaces: surfaceRecords,
      files,
    };

    await writeFile(join(outDir, "replay.json"), JSON.stringify(manifest, null, 2) + "\n");
    console.log(`Generated three-surfaces exhibit in ${outDir}: ${Object.keys(files).length + 1} files`);
  } finally {
    await browser.close();
    server.close();
  }
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

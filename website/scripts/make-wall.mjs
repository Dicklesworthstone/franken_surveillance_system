// Makes the five small screens beside the hero film: the hero's ten seconds cut out of each camera's
// recording, laid side by side in one silent film, and one still of each camera for the instant of the
// hero still. No picture is drawn or retouched; each is a crop and a resize of a recording already in
// public/watch/intrusion. wall.json records the SHA-256 of every source and every file made.
//
//   node scripts/make-wall.mjs          (needs ffmpeg)
import { execFileSync } from "node:child_process";
import { createHash } from "node:crypto";
import { mkdir, mkdtemp, readFile, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import sharp from "sharp";
import { heroTruth, SECONDS, STILL_FRAME, wallStart } from "../lib/watch/hero.js";
import { adapt } from "../lib/watch/take.js";
import { CROPS, TILE } from "../lib/watch/wall.js";

const root = fileURLToPath(new URL("../public/watch/", import.meta.url));
const take = adapt(JSON.parse(await readFile(join(root, "intrusion/scene.json"), "utf8")));
const truth = heroTruth(take);
const first = wallStart(truth.start, take);
const frames = SECONDS * take.fps;
const still = Math.floor((STILL_FRAME / truth.fps) * take.fps + 1e-6);
const sha256 = (bytes) => createHash("sha256").update(bytes).digest("hex");
const ffmpeg = (...args) => execFileSync("ffmpeg", ["-v", "error", "-y", ...args], { stdio: ["ignore", "inherit", "inherit"] });

const out = join(root, "wall");
await mkdir(out, { recursive: true });
const temporary = await mkdtemp(join(tmpdir(), "fss-wall-"));
const receipt = {
  schema: "fss.site.wall.v1",
  made_by: "website/scripts/make-wall.mjs",
  first_scene_frame: first,
  frames,
  fps: take.fps,
  sources: {},
  files: {},
};
const recording = (cam) => join(root, "intrusion", cam.id + ".mp4");
for (const cam of take.cameras) {
  const digest = sha256(await readFile(recording(cam)));
  if (digest !== cam.videoDigest) throw Error(`${cam.id}.mp4 is not the recording scene.json describes`);
  receipt.sources[cam.id] = { source: `watch/intrusion/${cam.id}.mp4`, source_sha256: digest, crop: CROPS[cam.id] };
}
const cut = (cam, i) => {
  const [x, y, w, h] = CROPS[cam.id];
  return (
    `[${i}:v]trim=start_frame=${first}:end_frame=${first + frames},setpts=PTS-STARTPTS,` +
    `crop=${w}:${h}:${x}:${y},scale=${TILE.width}:${TILE.height}:flags=lanczos[t${i}]`
  );
};
const tiles = take.cameras.map((_, i) => `[t${i}]`).join("");
const inputs = take.cameras.flatMap((cam) => ["-i", recording(cam)]);
const graph = take.cameras.map(cut).join(";") + `;${tiles}hstack=inputs=${take.cameras.length}`;
ffmpeg(
  ...inputs, "-filter_complex", graph + ",format=yuv420p[v]", "-map", "[v]", "-an", "-r", String(take.fps),
  "-c:v", "libx264", "-preset", "veryslow", "-crf", "28", "-g", String(take.fps * 2),
  "-map_metadata", "-1", "-fflags", "+bitexact", "-movflags", "+faststart", join(out, "wall.mp4"),
);
const sheet = join(temporary, "still.png");
ffmpeg(...inputs, "-filter_complex", graph + `,select='eq(n\\,${still})'[v]`, "-map", "[v]", "-frames:v", "1", sheet);
for (const [i, cam] of take.cameras.entries())
  await sharp(sheet)
    .extract({ left: i * TILE.width, top: 0, ...TILE })
    .webp({ quality: 76, effort: 6 })
    .toFile(join(out, cam.id + ".webp"));
for (const name of ["wall.mp4", ...take.cameras.map((cam) => cam.id + ".webp")]) {
  const bytes = await readFile(join(out, name));
  receipt.files[name] = { sha256: sha256(bytes), bytes: bytes.length };
  console.log(name, bytes.length);
}
await writeFile(join(out, "wall.json"), JSON.stringify(receipt, null, 2) + "\n");

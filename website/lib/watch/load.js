// Server side: reads the published take at build time.
import { createHash } from "node:crypto";
import { existsSync, readdirSync, readFileSync } from "node:fs";
import { join } from "node:path";
import { distill } from "./native.js";
import { readFusionExcerpt } from "./fusion-excerpt.mjs";
import { adapt, frameAt, sightings, stamp } from "./take.js";
import { buildStory } from "./story.js";

const root = join(process.cwd(), "public", "watch");
const json = (path) => JSON.parse(readFileSync(path, "utf8"));
const sha256 = (text) => createHash("sha256").update(text).digest("hex");

/**
 * Compares each measured cross-camera match with where the script put the
 * people at that moment. A match is the tool agreeing that two cameras saw
 * something on the same ground; only this comparison says whether a person was
 * there. The timing of a match can be compared with the scripted floodlights,
 * while its cause remains unknown.
 */
function checkMatches(native, take) {
  const lights = take.effects.find((e) => e.kind === "lights_on" || e.kind === "lights")?.t ?? null;
  // The two cameras of a match observe at slightly different times and a running
  // person covers ground between them, so each person is measured at their
  // farthest from the matched point over that stretch.
  const nearest = (times, ground) => {
    if (!ground) return null;
    const from = frameAt(take, Math.min(...times));
    const to = frameAt(take, Math.max(...times));
    let best = null;
    for (const actor of take.actors) {
      const track = take.tracks[actor.id];
      let distance = null;
      for (let f = from; f <= to; f++) {
        if (track?.x[f] == null || track.z[f] == null) continue;
        distance = Math.max(distance ?? 0, Math.hypot(track.x[f] - ground[0], track.z[f] - ground[1]));
      }
      if (distance != null && (!best || distance < best.distance)) best = { track: actor.track, distance };
    }
    return best;
  };
  const judge = (item) => {
    const near = nearest(item.times ?? [item.t], item.ground);
    const onPerson = !!near && near.distance <= native.gate;
    return {
      ...item,
      clock: stamp(take, item.t),
      near,
      onPerson,
      afterLights: !!near && !onPerson && lights != null && item.t >= lights && item.t - lights < 1.5,
    };
  };
  for (const pair of native.pairs) {
    pair.separate.list = pair.separate.list.map(judge);
    pair.shared.list = pair.shared.list.map(judge);
    if (pair.coarser) pair.coarser.list = pair.coarser.list.map(judge);
  }
  native.events = native.events.map((event) => (event.ground ? judge(event) : event));
  native.lightsClock = lights == null ? null : stamp(take, lights);
  return native;
}

/**
 * Two facts are taken from the tool's own saved reports, not from the driver's
 * summary of them: whether absence is certified inside the coverage records,
 * and where the ledger stood when the run ended. A summary written by a newer
 * driver already carries both and is left alone.
 */
function fromReports(raw, dir) {
  const read = (link) => {
    if (!link) return null;
    const match = /^native\/objects\/([a-f0-9]{64})\.json$/.exec(link);
    if (!match) throw Error("Invalid retained report path");
    const bytes = readFileSync(join(dir, link));
    if (sha256(bytes) !== match[1]) throw Error("Retained report digest mismatch: " + link);
    return JSON.parse(bytes);
  };
  for (const camera of Object.values(raw.cameras)) {
    const coverage = camera.coverage;
    if (!coverage || coverage.absence_certified_for_witness_domains !== undefined) continue;
    const flags = (coverage.reports ?? []).map((link) => read(link)?.coverage?.absence_certified_for_witness_domains);
    // One answer only when every retained report gives the same one.
    coverage.absence_certified_for_witness_domains =
      flags.length > 0 && flags.every((flag) => flag === flags[0]) && typeof flags[0] === "boolean" ? flags[0] : null;
  }
  if (raw.ledger && !raw.ledger.final && raw.ledger.status) {
    const anchor = read(raw.ledger.status)?.anchor;
    if (anchor?.commit_sequence != null) raw.ledger.final = { sequence: anchor.commit_sequence, root: anchor.ledger_root ?? null };
  }
  return raw;
}

export function loadTake() {
  const id = "intrusion";
  const sceneBytes = readFileSync(join(root, id, "scene.json"));
  const take = adapt(JSON.parse(sceneBytes.toString("utf8")));
  // Site views rendered after the scene file was written are listed beside the pictures.
  const views = join(root, id, "twin", "twin.json");
  if (existsSync(views)) take.twin = { ...take.twin, ...json(views) };
  const story = buildStory(take);
  // Each row's digest is the SHA-256 of the row exactly as it is displayed.
  story.ledger = story.ledger.map((row) => ({
    ...row,
    digest: sha256(JSON.stringify([row.seq, row.clock, row.kind, row.subject])),
  }));
  const nativePath = join(root, id, "native.json");
  const nativeReport = existsSync(nativePath) ? json(nativePath) : null;
  // The picture behind the headline: the take's own loop and still when they exist.
  const has = (name) => existsSync(join(root, id, name));
  const stills = has("stills") ? readdirSync(join(root, id, "stills")).filter((n) => n.endsWith(".jpg")).sort() : [];
  const still = stills.includes("floods.jpg") ? "floods.jpg" : stills[0];
  const hero = {
    video: has("hero.mp4") ? `/watch/${id}/hero.mp4` : null,
    // A frame from late in the loop, with the lights on, when the loop has been rendered.
    still: has("hero-still.jpg") ? `/watch/${id}/hero-still.jpg` : still ? `/watch/${id}/stills/${still}` : null,
    staged: Boolean(still),
  };
  const { tracks, boxes, ...summary } = take;
  let boxesFile = "native-boxes.json";
  let boxesDigest = null;
  if (nativeReport && Object.hasOwn(nativeReport, "detector_boxes")) {
    boxesFile = nativeReport.detector_boxes;
    const object = typeof boxesFile === "string" && /^native\/objects\/([a-f0-9]{64})\.json$/.exec(boxesFile);
    if (!object) throw Error("Invalid detector box object path");
    boxesDigest = sha256(readFileSync(join(root, id, boxesFile)));
    if (boxesDigest !== object[1]) throw Error("Detector boxes differ from the object named by the native report");
  } else if (has(boxesFile)) {
    boxesDigest = sha256(readFileSync(join(root, id, boxesFile)));
  }
  const span = (list) => list.reduce((n, [from, to]) => n + to - from + 1, 0);
  return {
    id,
    hero,
    // How much of the films is one held picture: spans the renderer did not re-render because nobody was in view.
    films: {
      frames: take.frames * take.cameras.length,
      held: take.cameras.reduce((n, cam) => n + span(cam.held), 0),
    },
    // A wide still shown between the console and the walk-through.
    plate: has("plates/floods-1280.jpg") ? `/watch/${id}/plates/floods` : null,
    stills: stills.map((name) => `/watch/${id}/stills/${name}`),
    summary,
    story,
    spans: sightings(take),
    native: nativeReport ? {
      ...checkMatches(distill(fromReports(nativeReport, join(root, id))), take),
      fusionReplay: readFusionExcerpt(join(root, id), sceneBytes),
    } : null,
    boxesUrl: boxesDigest ? `/watch/${id}/${boxesFile}` : null,
    boxesDigest: boxesDigest ? "sha256:" + boxesDigest : null,
    sceneUrl: `/watch/${id}/scene.json`,
    sceneDigest: "sha256:" + sha256(sceneBytes),
  };
}

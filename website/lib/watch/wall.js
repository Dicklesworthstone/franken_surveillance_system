// The five small screens beside the film at the top of the page. scripts/make-wall.mjs cuts the same
// ten seconds as that film out of each camera's recording and lays the five side by side in one file,
// so one decoder drives them all. The crops are here, and not in the script, because the outlines drawn
// over the small screens have to be mapped through the same numbers.
import { boxAt } from "./take.js";

/** One small screen's picture, in pixels of the strip. */
export const TILE = { width: 432, height: 324 };

/**
 * The part of each camera's own picture its small screen shows: left, top, width, height, in that
 * picture's pixels. Each is 4:3, clear of the clock the camera prints in its picture, and holds the
 * middle of everyone the script puts in that camera's view during the ten seconds.
 */
export const CROPS = {
  gate: [432, 84, 848, 636],
  driveway: [0, 140, 640, 480],
  doorbell: [0, 180, 960, 720],
  porch: [432, 84, 848, 636],
  entry: [236, 84, 848, 636],
};

const round = (n) => Math.round(n * 1000) / 1000;
const clamp = (n) => Math.min(1, Math.max(0, n));

/**
 * Who each small screen shows, one entry per frame of the strip: [camera, person, left, top, width,
 * height], with the camera and the person as indexes into the take and the box in fractions of the
 * small screen, cut at its edges.
 */
export function wallBoxes(take, first, count) {
  const out = [];
  for (let frame = first; frame < first + count; frame++) {
    const row = [];
    take.cameras.forEach((cam, c) => {
      const [x, y, w, h] = CROPS[cam.id];
      take.actors.forEach((actor, a) => {
        const box = boxAt(take, cam.id, actor.id, frame);
        if (!box) return;
        const left = clamp((box[0] * cam.width - x) / w);
        const right = clamp((box[2] * cam.width - x) / w);
        const top = clamp((box[1] * cam.height - y) / h);
        const bottom = clamp((box[3] * cam.height - y) / h);
        if (right > left && bottom > top) row.push([c, a, ...[left, top, right - left, bottom - top].map(round)]);
      });
    });
    out.push(row);
  }
  return out;
}

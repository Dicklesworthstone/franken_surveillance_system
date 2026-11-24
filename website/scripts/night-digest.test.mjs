import assert from "node:assert/strict";
import { cpSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { readNightDigest } from "../lib/watch/night-digest.mjs";

const web = fileURLToPath(new URL("../", import.meta.url));
const digestDir = join(web, "public/watch/night-digest");
const dropoutDir = join(web, "public/watch/delivery-dropout");
const intrusionDir = join(web, "public/watch/intrusion");

function withCopy(fn) {
  const dir = mkdtempSync(join(tmpdir(), "fss-night-digest-"));
  try {
    cpSync(digestDir, dir, { recursive: true });
    fn(dir);
  } finally {
    rmSync(dir, { recursive: true, force: true });
  }
}

test("night-digest exhibit verifies all three encounters, dropout gap, explicit unknown, and review bytes", () => {
  const replay = readNightDigest(digestDir, dropoutDir, intrusionDir);
  assert.equal(replay.moments.length, 3);
  assert.equal(replay.moments[0].id, "after-hours");
  assert.equal(replay.moments[1].id, "delivery-dropout");
  assert.equal(replay.moments[2].id, "wildlife");
  assert.equal(replay.moments[1].hasGap, true);
  assert.equal(replay.moments[1].gapStartSeconds, 3);
  assert.equal(replay.moments[1].gapEndSeconds, 5);
  assert.equal(replay.explicitUnknown.knowledgeState, "unknown");
  assert.ok(replay.morningAnchor.sequence >= 10);
  assert.ok(replay.reviewBytes.compressionRatio >= 10);
});

test("night-digest verifier rejects tampered verified still image", () => {
  withCopy((dir) => {
    const still = join(dir, "wildlife-still.jpg");
    const raw = readFileSync(still);
    raw[Math.floor(raw.length / 2)] ^= 0xff;
    writeFileSync(still, raw);
    assert.throws(() => readNightDigest(dir, dropoutDir, intrusionDir), /wildlife-still\.jpg digest mismatch/);
  });
});

test("night-digest verifier rejects dropped camera gap from dropout movie receipt", () => {
  withCopy((dir) => {
    const moviePath = join(dir, "delivery-dropout-movie.txt");
    const body = readFileSync(moviePath, "utf8").replace("movie_gap_count=1", "movie_gap_count=0");
    writeFileSync(moviePath, body);
    assert.throws(() => readNightDigest(dir, dropoutDir, intrusionDir), /delivery-dropout-movie\.txt digest mismatch/);
  });
});

// Next copies the entire historical public fixture archive. Only the media the home page plays belongs in the deployed site.
import { copyFile, mkdir, mkdtemp, readFile, readdir, rename, stat } from "node:fs/promises";
import { join } from "node:path";
import { createHash } from "node:crypto";
import { counts, graphStatus } from "../lib/capability-counts.mjs";
import { fileURLToPath } from "node:url";
import { verifyWatchTake } from "./verify-watch-evidence.mjs";
import { verifyRenderedTake } from "../lib/watch/retained.mjs";
import { readDeliveryDropout } from "../lib/watch/delivery-dropout.mjs";
import assert from "node:assert/strict";
const web = fileURLToPath(new URL("../", import.meta.url));
const live = new Set(["watch", "_headers", "capabilities.json"]);
// What the page plays. public/watch also holds recorded exhibits that no page shows; they stay in the repository.
const shown = new Set(["intrusion", "plates", "wall", "delivery-dropout"]);
const out = join(web, "out");
const take = join(out, "watch", "intrusion");
const verified = verifyWatchTake(take);
const html = await readFile(join(out, "index.html"), "utf8");
const snapshot = JSON.parse(await readFile(join(out, "capabilities.json"), "utf8"));
const registry = JSON.parse(await readFile(join(web, "../architecture/graph_algorithms.json"), "utf8"));
for (const source of ["crates/fss-cli/src/unified/domains.rs", "crates/fss-cli/src/fss_cmd.rs",
  "crates/fss-cli/src/capabilities_witness.rs", "architecture/graph_algorithms.json"]) {
  const bytes = await readFile(join(web, "..", source));
  assert.equal(snapshot.catalog_sources_sha256?.[source], "sha256:" + createHash("sha256").update(bytes).digest("hex"),
    "Refresh the capability inventory after changing " + source);
}
assert.equal(snapshot.capabilities_sha256,
  "sha256:" + createHash("sha256").update(JSON.stringify(snapshot.capabilities)).digest("hex"),
  "The exported inventory must retain the CLI output digest");
assert.equal(new Set(registry.algorithms.map((row) => row.id)).size, registry.algorithms.length);
assert.equal(counts.registered, registry.algorithms.length);
assert.equal(counts.implemented, registry.algorithms.filter((row) => row.status === "implemented").length);
assert.ok(registry.algorithms.every((row) => row.qualification.startsWith("not_qualified:")),
  "Review the release qualification statement against the registry");
assert.ok(html.includes('id="status"') && html.includes(graphStatus), "Missing current graph inventory");
assert.ok(!html.includes("/incidents/after-hours/"), "Retired incident route in export");
verifyRenderedTake(html, verified.renderDigest);
const dropout = readDeliveryDropout(join(out, "watch/delivery-dropout"), join(take, "scene.json"));
const panels = (html.match(/<section\b[^>]*>/g) ?? []).filter(tag => tag.includes(' id="delivery-dropout"'));
assert.ok(panels.length === 1 && panels[0].includes(` data-dropout-digest="${dropout.digest}"`),
  "Rendered delivery replay and exported recording belong to different generations");
// The small screens beside the hero film are cut from the same recordings the console plays.
const wall = JSON.parse(await readFile(join(out, "watch/wall/wall.json"), "utf8"));
const digest = async (path) => createHash("sha256").update(await readFile(path)).digest("hex");
for (const { source, source_sha256 } of Object.values(wall.sources))
  assert.equal(await digest(join(out, source)), source_sha256, "Run scripts/make-wall.mjs again: " + source + " has changed");
for (const [name, { sha256 }] of Object.entries(wall.files))
  assert.equal(await digest(join(out, "watch/wall", name)), sha256, "watch/wall/" + name + " is not the file make-wall.mjs wrote");
console.log("Verified", verified.cameras, "replay cameras and", verified.frames, "native frames in the export.");
const retired = (await readdir(join(web, "public"))).filter(
  (name) => !live.has(name),
);
await mkdir(join(web, ".next", "retired"), { recursive: true });
const archive = await mkdtemp(join(web, ".next", "retired", "export-"));
if (verified.retainedObjects) {
  const objects = join(take, "native", "objects");
  for (const name of await readdir(objects))
    if (!verified.retainedObjects.has("native/objects/" + name))
      await rename(join(objects, name), join(archive, name));
}
if (verified.detectorBoxes)
  await copyFile(join(take, verified.detectorBoxes), join(take, "native-boxes.json"));
for (const name of await readdir(take))
  if (name.startsWith(".native-publish-")) await rename(join(take, name), join(archive, name));
for (const name of retired) await rename(join(out, name), join(archive, name));
// Every page, script and stylesheet that will be served, to be sure none of them asks for a folder left behind.
const served = await Promise.all((await readdir(out, { recursive: true }))
  .filter((name) => !name.startsWith("watch/") && /\.(html|js|css|txt)$/.test(name))
  .map(async (name) => [name, await readFile(join(out, name), "utf8")]));
for (const name of await readdir(join(out, "watch"))) {
  if (shown.has(name)) continue;
  const asks = served.find(([, text]) => text.includes(`watch/${name}/`));
  assert.ok(!asks, `${asks?.[0]} names media the site does not publish: ${name}`);
  await rename(join(out, "watch", name), join(archive, "watch-" + name));
}
async function check(dir) {
  for (const entry of await readdir(dir, { withFileTypes: true })) {
    const path = join(dir, entry.name);
    if (entry.isDirectory()) await check(path);
    else if ((await stat(path)).size > 25 * 1024 * 1024)
      throw Error("Cloudflare static asset exceeds 25 MiB: " + path);
  }
}
await check(out);

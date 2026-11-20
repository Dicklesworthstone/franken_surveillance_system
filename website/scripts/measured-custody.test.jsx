import assert from "node:assert/strict";
import { readFileSync } from "node:fs";
import test from "node:test";
import { fileURLToPath } from "node:url";
import { renderToStaticMarkup } from "react-dom/server";
import { CoverageRuns, Custody, MeasuredSummary } from "../components/site/Measured.jsx";
import { distill } from "../lib/watch/native.js";
import { fromReports, objectReader } from "../lib/watch/retained.mjs";

const source = readFileSync(new URL("../public/watch/intrusion/native.json", import.meta.url));

test("coverage links to its native zone-entry predicate", () => {
  const dir = fileURLToPath(new URL("../public/watch/intrusion/", import.meta.url));
  const read = objectReader(dir);
  const raw = fromReports(JSON.parse(source), read);
  const first = raw.cameras.gate.coverage.reports[0];
  const [{ zones }] = JSON.parse(read(first)).coverage.records;
  assert.match(zones[0].witnesses[0].witness.negativePredicate, /no confirmed foreground-track entry/);
  const html = renderToStaticMarkup(<CoverageRuns native={distill(raw)} names={{ gate: "Gate" }} />);
  assert.ok(html.includes("/watch/intrusion/" + first));
  assert.match(html, /no confirmed foreground-track entry/);
  assert.doesNotMatch(html, /Time outside them remains unobserved/);
});

function partialImport(count) {
  const raw = JSON.parse(source);
  const ids = Object.keys(raw.cameras);
  ids.slice(0, count).forEach((id, i) => {
    raw.cameras[id] = { custody: { outcome: i ? "failed" : "refused", reason: "Unable to open recording" } };
  });
  const native = distill(raw);
  const names = Object.fromEntries(ids.map((id) => [id, id]));
  return [Custody, MeasuredSummary, CoverageRuns].map((View) =>
    renderToStaticMarkup(<View native={native} names={names} />));
}

test("one refused film keeps its reason beside the four successful imports", () => {
  const [custody, summary, coverage] = partialImport(1);
  assert.match(custody, /Import refused/);
  assert.match(custody, /Unable to open recording/);
  assert.match(summary, /4 films, 2,928 frames/);
  assert.match(summary, /1 unsuccessful import/);
  assert.match(coverage, /55.2 of 61/);
  assert.doesNotMatch(summary + custody + coverage, /NaN|undefined/);
});

test("an entirely unsuccessful import records neither custody nor detector measurements", () => {
  const [custody, summary, coverage] = partialImport(5);
  assert.match(custody, /Import failed/);
  assert.match(summary, /No film entered SHA-256 custody/);
  assert.match(summary, /No detector run was recorded/);
  assert.doesNotMatch(summary, /person was in view 0 times|NaN/);
  assert.equal(coverage, "");
});

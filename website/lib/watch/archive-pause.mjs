// Cryptographic & semantic verifier/loader for the Juniper House paused archive publication exhibit.
// Verifies every pinned native receipt from `fss-file`, `fss doctor`, `fss query`, and
// `fss-lab crash-matrix` under `public/watch/archive-pause/`.

import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const sha256Pin = (bytes) => "sha256:" + createHash("sha256").update(bytes).digest("hex");
const HOST_PATH_RE = /(\/data\/|\/home\/|\/tmp\/|\/Users\/)/;

function findCheck(doctor, id) {
  const chk = doctor.checks.find((c) => c.id === id);
  assert.ok(chk, `doctor report missing check ${id}`);
  return chk;
}

function summarizeDoctor(doctor) {
  const spool = findCheck(doctor, "objects.spool");
  const roots = findCheck(doctor, "publication.roots");
  const unref = findCheck(doctor, "objects.unreferenced");
  const ledger = findCheck(doctor, "ledger.journal");
  return {
    verdict: doctor.verdict,
    admittedObjects: spool.counts.admitted,
    corruptObjects: spool.counts.corrupt_objects,
    visibleRoots: roots.counts.visible_roots,
    ledgeredRoots: roots.counts.ledgered_roots,
    brokenRoots: roots.counts.broken_roots,
    pendingRoots: roots.counts.pending_roots,
    orphanedRootTemps: roots.counts.orphaned_root_temps,
    unreferencedCount: unref.counts.unreferenced_objects,
    unreferencedDigests: unref.unreferenced_objects ?? [],
    ledgerRecords: ledger.counts.records_count,
    ledgerBytes: ledger.counts.committed_len,
  };
}

export function readArchivePause(dir) {
  const manifestPath = join(dir, "replay.json");
  const manifestRaw = readFileSync(manifestPath);
  const manifestText = manifestRaw.toString("utf8");
  assert.doesNotMatch(manifestText, HOST_PATH_RE, "replay.json must not leak host filesystem paths");
  const manifest = JSON.parse(manifestText);

  assert.equal(manifest.schema, "fss.website.archive_pause.v1", "archive-pause manifest schema");

  const requiredFiles = [
    "summary.json",
    "root1-import.json",
    "root2-import.json",
    "root2-retry.json",
    "stage-1-doctor.json",
    "stage-1-query.json",
    "stage-1-verify-root1.json",
    "stage-2-doctor.json",
    "stage-2-query.json",
    "stage-2-verify-root1.json",
    "stage-2-verify-root2.json",
    "stage-3-doctor.json",
    "stage-3-query.json",
    "stage-3-verify-root1.json",
    "stage-3-verify-root2.json",
    "stage-4-doctor.json",
    "stage-4-query.json",
    "crash-matrix-publish.json",
  ];
  for (const name of requiredFiles) {
    assert.ok(name in manifest.files, `replay.json missing pinned file ${name}`);
  }

  const docs = {};
  for (const [name, expectedSha] of Object.entries(manifest.files)) {
    assert.match(expectedSha, /^sha256:[0-9a-f]{64}$/, `invalid digest syntax for ${name}`);
    const bytes = readFileSync(join(dir, name));
    assert.equal(sha256Pin(bytes), expectedSha, `SHA-256 mismatch for ${name}`);
    const text = bytes.toString("utf8");
    assert.doesNotMatch(text, HOST_PATH_RE, `${name} must not leak host filesystem paths`);
    docs[name] = JSON.parse(text);
  }

  for (const docName of [
    "stage-1-doctor.json",
    "stage-2-doctor.json",
    "stage-3-doctor.json",
    "stage-4-doctor.json",
  ]) {
    assert.equal(
      docs[docName].root,
      "disposable-archive",
      `${docName} must record relative disposable-archive root with no host path`,
    );
  }

  const summary = docs["summary.json"];
  assert.equal(summary.schema, "fss.website.archive_pause_summary.v1");
  assert.equal(summary.disposableArchive, true);
  assert.equal(summary.stages.length, 4);

  const r1Imp = docs["root1-import.json"];
  const r2Imp = docs["root2-import.json"];
  const r2Retry = docs["root2-retry.json"];

  assert.equal(r1Imp.operation, "new");
  assert.equal(r2Imp.operation, "new");
  assert.equal(r2Retry.operation, "idempotent_existing");
  assert.equal(r2Retry.import_root, r2Imp.import_root, "retry must return identical root digest");
  assert.equal(
    r2Retry.authority_sequence,
    r2Imp.authority_sequence,
    "retry must return identical authority sequence",
  );
  assert.equal(r1Imp.import_root, manifest.root1Digest);
  assert.equal(r2Imp.import_root, manifest.root2Digest);
  assert.notEqual(r1Imp.import_root, r2Imp.import_root);

  const d1 = summarizeDoctor(docs["stage-1-doctor.json"]);
  const d2 = summarizeDoctor(docs["stage-2-doctor.json"]);
  const d3 = summarizeDoctor(docs["stage-3-doctor.json"]);
  const d4 = summarizeDoctor(docs["stage-4-doctor.json"]);

  // Stage 1: Healthy archive with Root 1 committed.
  assert.equal(d1.verdict, "healthy");
  assert.equal(d1.visibleRoots, 1);
  assert.equal(d1.ledgeredRoots, 1);
  assert.equal(d1.brokenRoots, 0);
  assert.equal(d1.unreferencedCount, 0);
  assert.equal(docs["stage-1-verify-root1.json"].readable, true);

  // Stage 2: Stopped right after 1st child object of Root 2.
  assert.equal(d2.verdict, "attention_required");
  assert.equal(d2.admittedObjects, d1.admittedObjects + 1, "exactly 1 new child object staged");
  assert.equal(d2.visibleRoots, 1, "incomplete child set must NOT create a visible root");
  assert.equal(d2.ledgeredRoots, 1, "ledgered root count must stay unchanged mid-write");
  assert.equal(d2.brokenRoots, 0, "zero broken roots mid-write");
  assert.equal(d2.unreferencedCount, 1, "exactly 1 unreferenced child object reported");
  assert.deepEqual(d2.unreferencedDigests, [manifest.firstChildDigest]);
  assert.equal(d2.ledgerRecords, d1.ledgerRecords, "ledger must not advance before root rename");
  assert.equal(docs["stage-2-verify-root1.json"].readable, true, "old Root 1 must stay readable mid-write");
  assert.equal(docs["stage-2-verify-root2.json"].readable, false, "incomplete Root 2 must be refused");
  assert.match(
    docs["stage-2-verify-root2.json"].stderr,
    /completed import authority is absent/,
    "incomplete Root 2 must report missing completed import authority",
  );
  assert.deepEqual(
    docs["stage-2-query.json"].payload.evidenceHandles.map((h) => h.objectDigest),
    docs["stage-1-query.json"].payload.evidenceHandles.map((h) => h.objectDigest),
    "visible footage handles must not leak partial objects mid-write",
  );

  // Stage 3: Resumed archive publishes one audited Root 2 cleanly.
  assert.equal(d3.verdict, "healthy");
  assert.equal(d3.visibleRoots, 2);
  assert.equal(d3.ledgeredRoots, 2);
  assert.equal(d3.brokenRoots, 0);
  assert.equal(d3.unreferencedCount, 0, "resuming must adopt the already-staged child object");
  assert.equal(docs["stage-3-verify-root1.json"].readable, true);
  assert.equal(docs["stage-3-verify-root2.json"].readable, true);
  assert.equal(docs["stage-3-query.json"].payload.evidenceHandles.length, 4);

  // Stage 4: Duplicate retry proves single audited root with zero extra ledger growth.
  assert.equal(d4.verdict, "healthy");
  assert.equal(d4.visibleRoots, 2);
  assert.equal(d4.ledgeredRoots, 2);
  assert.equal(d4.unreferencedCount, 0);
  assert.equal(d4.admittedObjects, d3.admittedObjects);
  assert.equal(d4.ledgerRecords, d3.ledgerRecords);
  assert.equal(docs["stage-4-query.json"].payload.evidenceHandles.length, 4);

  // Native crash-matrix cut-point corroboration.
  const cm = docs["crash-matrix-publish.json"];
  assert.equal(cm.schema, "fss.lab.crash_matrix.v1");
  assert.equal(cm.verdict, "pass");
  assert.ok(cm.rows.length >= 4, "expected at least 4 publication cut-point rows");
  for (const row of cm.rows) {
    assert.equal(row.pass, true, `crash-matrix row ${row.fault} must pass`);
    assert.equal(row.broken_roots, 0, `${row.fault} must leave 0 broken roots`);
    assert.equal(row.duplicate_effects, 0, `${row.fault} must leave 0 duplicate effects`);
    assert.equal(row.rerun, "completed", `${row.fault} rerun must complete cleanly`);
  }

  const doctorByStage = {
    baseline: d1,
    paused: d2,
    resumed: d3,
    retried: d4,
  };

  const stages = summary.stages.map((stage) => {
    const queryDoc = docs[stage.queryFile];
    const v1 = docs[stage.verifyRoot1File];
    const v2 = stage.verifyRoot2File ? docs[stage.verifyRoot2File] : null;
    const imp = stage.importFile ? docs[stage.importFile] : null;
    return {
      ...stage,
      doctor: doctorByStage[stage.id],
      queryHandleCount: queryDoc.payload.evidenceHandles.length,
      queryResultAnchor: queryDoc.payload.resultAnchor,
      verifyRoot1: {
        readable: v1.readable,
        exitCode: v1.exitCode,
        rootDigest: v1.fields.import_root ?? summary.roots.root1.rootDigest,
      },
      verifyRoot2: v2
        ? {
            readable: v2.readable,
            exitCode: v2.exitCode,
            rootDigest: v2.fields.import_root ?? null,
            errorLine: v2.stderr ? v2.stderr.split("\n")[0] : null,
          }
        : null,
      importOperation: imp?.operation ?? null,
      authoritySequence: imp ? Number(imp.authority_sequence) : doctorByStage[stage.id].ledgerRecords,
    };
  });

  return {
    digest: sha256Pin(manifestRaw),
    site: summary.site,
    roots: summary.roots,
    stages,
    crashMatrix: {
      scenario: cm.scenario,
      verdict: cm.verdict,
      noClaim: cm.no_claim,
      rows: cm.rows,
    },
    files: manifest.files,
  };
}

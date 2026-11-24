import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import { readFileSync } from "node:fs";
import { join } from "node:path";

const sha = (bytes) => createHash("sha256").update(bytes).digest("hex");

const fieldMap = (lines) =>
  Object.fromEntries(
    lines
      .filter((line) => line.includes("="))
      .map((line) => {
        const at = line.indexOf("=");
        return [line.slice(0, at), line.slice(at + 1)];
      }),
  );

function extractRawPayload(text) {
  const marker = ',"payload":';
  const endMarker = ',"payloadDigest":';
  const start = text.indexOf(marker);
  const end = text.lastIndexOf(endMarker);
  assert.ok(start >= 0 && end > start + marker.length, "Envelope missing verbatim payload slice");
  return text.slice(start + marker.length, end);
}

function verifyEnvelope(bytes, expectedOp, expectedPayloadSchema, expectedOutcome, label) {
  const text = bytes.toString("utf8").trim();
  const env = JSON.parse(text);
  assert.equal(env.schema, "fss.agent_response_envelope.v1", `${label}: envelope schema`);
  assert.equal(env.operationId, expectedOp, `${label}: operationId`);
  assert.equal(env.payloadSchema, expectedPayloadSchema, `${label}: payloadSchema`);
  assert.equal(env.outcome, expectedOutcome, `${label}: outcome`);
  const rawPayload = extractRawPayload(text);
  assert.equal(
    env.payloadDigest,
    "sha256:" + sha(Buffer.from(rawPayload, "utf8")),
    `${label}: payloadDigest must match verbatim payload bytes`,
  );
  return env;
}

export function readNightDigest(directory, dropoutDirectory, intrusionDirectory) {
  const read = (name) => readFileSync(join(directory, name));
  const manifestBytes = read("replay.json");
  const manifest = JSON.parse(manifestBytes);
  assert.equal(manifest.schema, "fss.website.night_digest.v1");

  const checked = (name) => {
    const data = read(name);
    assert.equal(sha(data), manifest.files[name], `${name} digest mismatch`);
    return data;
  };

  // Pin to the published house blend and dropout recording so all exhibits share one estate.
  const sceneBytes = readFileSync(join(intrusionDirectory, "scene.json"));
  const scene = JSON.parse(sceneBytes);
  assert.equal(sha(sceneBytes), manifest.sceneSha256, "scene.json digest mismatch");
  assert.equal(manifest.model, scene.source_blend_sha256, "House blend digest mismatch");
  const dropoutReplayBytes = readFileSync(join(dropoutDirectory, "replay.json"));
  assert.equal(sha(dropoutReplayBytes), manifest.dropoutReplaySha256, "delivery-dropout replay digest mismatch");
  const dropoutMkvBytes = readFileSync(join(dropoutDirectory, "dropout.mkv"));
  const dropoutMkvSha = sha(dropoutMkvBytes);
  assert.equal(dropoutMkvSha, manifest.dropoutMovieSha256, "dropout.mkv digest mismatch");
  assert.equal(dropoutMkvBytes.length, manifest.dropoutMovieBytes, "dropout.mkv length mismatch");

  // 1. After-hours encounter.
  const ahMp4 = checked("after-hours.mp4");
  const ahImp = fieldMap(checked("after-hours-import.txt").toString("utf8").trim().split("\n"));
  assert.equal(ahImp.verified_source_sha256, `sha256:${sha(ahMp4)}`);
  assert.equal(ahImp.import_identity, manifest.encounters.afterHours.importIdentity);
  const ahWatch = JSON.parse(checked("after-hours-watch.json"));
  assert.equal(ahWatch.format, "fss.recorded_watch_report.v1");
  assert.equal(ahWatch.candidates[0].status, "published");
  assert.equal(ahWatch.candidates[0].event_id, manifest.encounters.afterHours.eventId);
  const ahStillBytes = checked("after-hours-still.jpg");
  const ahStillReceipt = fieldMap(checked("after-hours-still.txt").toString("utf8").trim().split("\n"));
  assert.equal(ahStillReceipt.mjpeg_sha256, `sha256:${sha(ahStillBytes)}`);
  assert.equal(Number(ahStillReceipt.mjpeg_bytes), ahStillBytes.length);

  // 2. Delivery dropout encounter (same dropout.mkv as #delivery-dropout!).
  const doImp = fieldMap(checked("delivery-dropout-import.txt").toString("utf8").trim().split("\n"));
  assert.equal(doImp.verified_source_sha256, `sha256:${dropoutMkvSha}`);
  assert.equal(doImp.import_identity, manifest.encounters.deliveryDropout.importIdentity);
  const doMovieLines = checked("delivery-dropout-movie.txt").toString("utf8").trim().split("\n");
  const doMovie = fieldMap(doMovieLines);
  assert.equal(doMovie.import_identity, doImp.import_identity);
  assert.equal(doMovie.movie_gap_count, "1", "Delivery dropout must report exactly 1 unrepresented gap");
  assert.ok(
    doMovieLines.some((l) => l.includes("kind=unrepresented") && l.includes("3000000000") && l.includes("5000000000")),
    "Delivery dropout movie receipt must record the 3.0s..5.0s unrepresented gap",
  );
  const doWatch = JSON.parse(checked("delivery-dropout-watch.json"));
  assert.equal(doWatch.coverage.coverage_status, "retained");
  const gapEntry = doWatch.coverage.records[0].zones[0].uncovered.find(
    (entry) => entry.reason === "presentation_continuity_unproven",
  );
  assert.ok(gapEntry, "Delivery dropout watch must retain presentation_continuity_unproven gap");
  const doStillBytes = checked("delivery-before-gap.jpg");
  const doStillReceipt = fieldMap(checked("delivery-before-gap.txt").toString("utf8").trim().split("\n"));
  assert.equal(doStillReceipt.mjpeg_sha256, `sha256:${sha(doStillBytes)}`);
  assert.equal(Number(doStillReceipt.mjpeg_bytes), doStillBytes.length);

  // 3. Garden wildlife encounter (unclassified / unknown identity).
  const wlMp4 = checked("wildlife.mp4");
  const wlImp = fieldMap(checked("wildlife-import.txt").toString("utf8").trim().split("\n"));
  assert.equal(wlImp.verified_source_sha256, `sha256:${sha(wlMp4)}`);
  assert.equal(wlImp.import_identity, manifest.encounters.wildlife.importIdentity);
  const wlWatch = JSON.parse(checked("wildlife-watch.json"));
  assert.equal(wlWatch.format, "fss.recorded_watch_report.v1");
  assert.equal(wlWatch.candidates[0].status, "published");
  assert.equal(wlWatch.candidates[0].event_id, manifest.encounters.wildlife.eventId);
  assert.equal(wlWatch.candidates[0].event_kind, "unclassified");
  assert.equal(wlWatch.candidates[0].event_state, "indeterminate");
  const wlStillBytes = checked("wildlife-still.jpg");
  const wlStillReceipt = fieldMap(checked("wildlife-still.txt").toString("utf8").trim().split("\n"));
  assert.equal(wlStillReceipt.mjpeg_sha256, `sha256:${sha(wlStillBytes)}`);
  assert.equal(Number(wlStillReceipt.mjpeg_bytes), wlStillBytes.length);

  // Strictly increasing native authority anchors across the three night encounters.
  const seq1 = Number(ahWatch.authority_sequence);
  const seq2 = Number(doWatch.authority_sequence);
  const seq3 = Number(wlWatch.authority_sequence);
  assert.ok(seq1 < seq2 && seq2 < seq3, "Encounter authority sequences must increase monotonically");

  // 4. Unified morning orientation receipts & doctor check.
  const pulseRefused = verifyEnvelope(
    checked("morning-pulse-refused.json"),
    "AOP-003",
    "fss.situation_capsule.v1",
    "refused",
    "morning-pulse-refused",
  );
  assert.equal(pulseRefused.errorId, "ERR-AGENT-CONTEXT-INCOMPLETE-001");
  assert.equal(pulseRefused.payload, null);

  const briefBytes = checked("morning-brief.json");
  const briefEnv = verifyEnvelope(
    briefBytes,
    "AOP-003",
    "fss.situation_capsule.v1",
    "ok",
    "morning-brief",
  );
  const morningAnchor = briefEnv.payload.anchor;
  assert.equal(morningAnchor.capsuleSequence, seq3, "Morning anchor sequence must match final encounter");
  assert.deepEqual(morningAnchor, manifest.morningAnchor);
  assert.ok(
    briefEnv.payload.epistemicDebt.length > 0,
    "Morning brief must preserve explicit epistemic debt / unknowns",
  );

  const doctor = JSON.parse(checked("morning-doctor.json"));
  assert.equal(doctor.schema, "fss.doctor.v1");
  assert.ok(
    doctor.verdict === "healthy" || doctor.verdict === "attention_required",
    `Unexpected doctor verdict: ${doctor.verdict}`,
  );
  for (const check of doctor.checks) {
    if (check.id !== "objects.unreferenced") {
      assert.equal(check.status, "clean", `doctor check ${check.id} must be clean`);
    }
  }

  // Verify review-byte accounting matches real files on disk.
  const rawVideoBytes = ahMp4.length + dropoutMkvBytes.length + wlMp4.length;
  const stillsBytes = ahStillBytes.length + doStillBytes.length + wlStillBytes.length;
  const digestWithStillsBytes = briefBytes.length + stillsBytes;
  assert.equal(rawVideoBytes, manifest.reviewBytes.rawThreeEncountersVideoBytes);
  assert.equal(stillsBytes, manifest.reviewBytes.verifiedStillsBytes);
  assert.equal(digestWithStillsBytes, manifest.reviewBytes.digestWithStillsBytes);
  assert.equal(briefEnv.budgets.consumed.bytes, manifest.reviewBytes.nativeLedgerReadBytes);
  assert.ok(
    rawVideoBytes > digestWithStillsBytes * 10,
    "Morning digest + 3 verified stills must be >10x smaller than raw 3-encounter recordings",
  );

  const compressionRatio = Math.round(rawVideoBytes / digestWithStillsBytes);

  return {
    digest: sha(manifestBytes),
    site: manifest.site,
    morningAnchor: {
      sequence: morningAnchor.capsuleSequence,
      authorityRoot: morningAnchor.authorityRoot,
      stateRoot: morningAnchor.stateRoot,
      consumedTokens: briefEnv.budgets.consumed.tokens,
      consumedBytes: briefEnv.budgets.consumed.bytes,
      epistemicDebtCount: briefEnv.payload.epistemicDebt.length,
      knowledgeCellCount: briefEnv.payload.situationFrame.knowledgeCells.length,
      pulseRefusalErrorId: pulseRefused.errorId,
    },
    reviewBytes: {
      morningBriefBytes: briefBytes.length,
      verifiedStillsBytes: stillsBytes,
      digestWithStillsBytes,
      nativeLedgerReadBytes: briefEnv.budgets.consumed.bytes,
      rawThreeEncountersVideoBytes: rawVideoBytes,
      compressionRatio,
    },
    moments: [
      {
        id: "after-hours",
        clock: "02:14",
        title: "After-hours porch approach",
        camera: "Porch camera",
        knowledgeState: ahWatch.candidates[0].event_state,
        statement:
          "Single-camera porch motion entered zone:porch and committed as an unclassified candidate. No second camera corroborated identity or intent.",
        anchorSequence: seq1,
        anchorDigest: ahImp.import_root,
        eventId: ahWatch.candidates[0].event_id,
        importIdentity: ahImp.import_identity,
        sourceSeconds: manifest.encounters.afterHours.stillSeconds,
        durationSeconds: 8,
        recordingUrl: "/watch/night-digest/after-hours.mp4",
        recordingBytes: ahMp4.length,
        recordingSha256: `sha256:${sha(ahMp4)}`,
        stillUrl: "/watch/night-digest/after-hours-still.jpg",
        stillBytes: ahStillBytes.length,
        stillSha256: ahStillReceipt.mjpeg_sha256,
        stillCaption: `Porch frame at +${manifest.encounters.afterHours.stillSeconds.toFixed(3)} s`,
        importReceipt: "/watch/night-digest/after-hours-import.txt",
        watchReceipt: "/watch/night-digest/after-hours-watch.json",
        stillReceipt: "/watch/night-digest/after-hours-still.txt",
        hasGap: false,
      },
      {
        id: "delivery-dropout",
        clock: "03:42",
        title: "Porch delivery with a 2.0 s camera gap",
        camera: "Porch camera (interrupted)",
        knowledgeState: "not_observable",
        statement:
          "The courier recording lost 16 frames between +3.000 s and +5.000 s. Seven coverage witnesses stop cleanly at the gap and make no absence claim inside it.",
        anchorSequence: seq2,
        anchorDigest: doImp.import_root,
        eventId: null,
        importIdentity: doImp.import_identity,
        sourceSeconds: manifest.encounters.deliveryDropout.stillSeconds,
        durationSeconds: 8,
        gapStartSeconds: manifest.encounters.deliveryDropout.gapStartSeconds,
        gapEndSeconds: manifest.encounters.deliveryDropout.gapEndSeconds,
        missingFrames: 16,
        witnessCount: doWatch.coverage.witness_count,
        recordingUrl: "/watch/delivery-dropout/dropout.mkv",
        recordingBytes: dropoutMkvBytes.length,
        recordingSha256: `sha256:${dropoutMkvSha}`,
        stillUrl: "/watch/night-digest/delivery-before-gap.jpg",
        stillBytes: doStillBytes.length,
        stillSha256: doStillReceipt.mjpeg_sha256,
        stillCaption: `Last verified porch frame before the dropout (+${manifest.encounters.deliveryDropout.stillSeconds.toFixed(3)} s)`,
        importReceipt: "/watch/night-digest/delivery-dropout-import.txt",
        watchReceipt: "/watch/night-digest/delivery-dropout-watch.json",
        movieReceipt: "/watch/night-digest/delivery-dropout-movie.txt",
        stillReceipt: "/watch/night-digest/delivery-before-gap.txt",
        dropoutExhibitHref: "/#delivery-dropout",
        hasGap: true,
      },
      {
        id: "wildlife",
        clock: "04:18",
        title: "Unclassified garden movement",
        camera: "Garden camera",
        knowledgeState: wlWatch.candidates[0].event_state,
        statement:
          "Model-free watch recorded motion in zone:garden and committed an unclassified candidate. Species and physical identity remain unknown without calibrated corroboration.",
        anchorSequence: seq3,
        anchorDigest: wlImp.import_root,
        eventId: wlWatch.candidates[0].event_id,
        importIdentity: wlImp.import_identity,
        sourceSeconds: manifest.encounters.wildlife.stillSeconds,
        durationSeconds: 8,
        recordingUrl: "/watch/night-digest/wildlife.mp4",
        recordingBytes: wlMp4.length,
        recordingSha256: `sha256:${sha(wlMp4)}`,
        stillUrl: "/watch/night-digest/wildlife-still.jpg",
        stillBytes: wlStillBytes.length,
        stillSha256: wlStillReceipt.mjpeg_sha256,
        stillCaption: `Garden frame at +${manifest.encounters.wildlife.stillSeconds.toFixed(3)} s`,
        importReceipt: "/watch/night-digest/wildlife-import.txt",
        watchReceipt: "/watch/night-digest/wildlife-watch.json",
        stillReceipt: "/watch/night-digest/wildlife-still.txt",
        hasGap: false,
      },
    ],
    explicitUnknown: {
      knowledgeState: "unknown",
      title: "Explicit unknowns preserved into morning review",
      anchorSequence: morningAnchor.capsuleSequence,
      authorityRoot: morningAnchor.authorityRoot,
      statement:
        "Two facts remain explicitly unknown at anchor " +
        morningAnchor.capsuleSequence +
        ": what occurred on the porch during the 2.0 s camera dropout (+3.000 s to +5.000 s, not_observable) and the physical identity or species of the single-camera garden motion (unclassified). Neither gap is flattened into a quiet-night claim.",
      recordingUrl: "/watch/delivery-dropout/dropout.mkv",
      proofBriefUrl: "/watch/night-digest/morning-brief.json",
      proofGapUrl: "/watch/night-digest/delivery-dropout-watch.json",
      proofWildlifeUrl: "/watch/night-digest/wildlife-watch.json",
      debtReasons: briefEnv.payload.epistemicDebt.slice(0, 3).map((d) => ({
        kind: d.kind,
        summary: d.summary,
      })),
    },
    receiptFiles: Object.entries(manifest.files).map(([name, digestHex]) => ({
      name,
      sha256: `sha256:${digestHex}`,
      bytes: read(name).length,
    })),
  };
}

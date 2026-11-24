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

export function readEvidenceRead(directory, dropoutDirectory, intrusionDirectory) {
  const read = (name) => readFileSync(join(directory, name));
  const manifestBytes = read("replay.json");
  const manifest = JSON.parse(manifestBytes);
  assert.equal(manifest.schema, "fss.website.evidence_read.v1");

  const checked = (name) => {
    const data = read(name);
    assert.equal(sha(data), manifest.files[name], `${name} digest mismatch`);
    return data;
  };

  // Pin to the published Juniper House scene and porch delivery movie.
  const sceneBytes = readFileSync(join(intrusionDirectory, "scene.json"));
  const scene = JSON.parse(sceneBytes);
  assert.equal(sha(sceneBytes), manifest.sceneSha256, "scene.json digest mismatch");
  assert.equal(manifest.model, scene.source_blend_sha256, "House blend digest mismatch");
  const movieBytes = readFileSync(join(dropoutDirectory, "complete.mkv"));
  const movieSha = sha(movieBytes);
  assert.equal(movieSha, manifest.sourceMovieSha256, "complete.mkv digest mismatch");
  assert.equal(movieBytes.length, manifest.sourceMovieBytes, "complete.mkv size mismatch");

  // 1. Porch import receipt.
  const porchImport = fieldMap(checked("porch-import.txt").toString("utf8").trim().split("\n"));
  assert.equal(porchImport.verified_source_sha256, `sha256:${movieSha}`);
  assert.equal(porchImport.input_sha256, `sha256:${movieSha}`);
  assert.equal(Number(porchImport.input_bytes), movieBytes.length);
  assert.equal(porchImport.media_format, "mkvavc");
  assert.equal(porchImport.absence_certifiable, "false");

  // 2. Published watch receipt.
  const watchPubBytes = checked("watch-publish.json");
  const watchPub = JSON.parse(watchPubBytes);
  assert.equal(watchPub.format, "fss.recorded_watch_report.v1");
  assert.equal(watchPub.import_identity, porchImport.import_identity);
  const candidate = watchPub.candidates[0];
  assert.equal(candidate.status, "published");
  assert.equal(candidate.event_id, manifest.eventId);

  // 3. Query events + explain receipts with native evidence handles.
  const queryEventsBytes = checked("query-events.json");
  const queryEvents = verifyEnvelope(
    queryEventsBytes,
    "AOP-005",
    "fss.agent_cognitive_envelope.v1",
    "ok",
    "query-events",
  );
  const explainBytes = checked("explain-event.json");
  const explainEnv = verifyEnvelope(
    explainBytes,
    "AOP-011",
    "fss.agent_cognitive_envelope.v1",
    "ok",
    "explain-event",
  );
  const revHandle = explainEnv.payload.evidenceHandles.find((h) => h.kind === "event_revision");
  const manHandle = explainEnv.payload.evidenceHandles.find((h) => h.kind === "event_manifest");
  assert.ok(revHandle && manHandle, "explain-event must carry event_revision and event_manifest handles");
  assert.equal(revHandle.objectDigest, manifest.revisionDigest);
  assert.equal(manHandle.objectDigest, manifest.manifestDigest);
  assert.equal(explainEnv.budgets.consumed.bytes, revHandle.estimatedCost.bytes);
  assert.ok(explainEnv.budgets.consumed.bytes > 0, "explain metadata read bytes must be positive");

  // 4. Sufficient budget session (25,000 tokens): H0 summary + H1 full synopsis.
  const openOk = verifyEnvelope(
    checked("open-sufficient.json"),
    "AOP-001",
    "fss.situation_capsule.v1",
    "ok",
    "open-sufficient",
  );
  assert.equal(openOk.sessionId, manifest.sufficientSessionId);

  const h0OkBytes = checked("h0-sufficient.json");
  const h0Ok = verifyEnvelope(
    h0OkBytes,
    "AOP-005",
    "fss.agent_evidence_hydration.v1",
    "ok",
    "h0-sufficient",
  );
  assert.equal(h0Ok.sessionId, manifest.sufficientSessionId);
  assert.equal(h0Ok.payload.anchorToken, manifest.anchorToken);
  assert.equal(h0Ok.payload.descriptor.subjectDigest, manifest.revisionDigest);
  assert.equal(h0Ok.payload.receipt.deliveredLevel, "H0");
  assert.equal(h0Ok.payload.admission.chargedTokens, 5000);
  assert.equal(h0Ok.payload.admission.remainingTokens, manifest.sufficientBudget.tokens - 5000);
  const h0ArtifactBytes = Buffer.from(h0Ok.payload.artifact.payloadBase64, "base64");
  assert.equal(
    "sha256:" + sha(h0ArtifactBytes),
    h0Ok.payload.artifact.payloadDigest,
    "H0 canonical artifact digest mismatch",
  );
  assert.equal(h0ArtifactBytes.length, manifest.measuredObjects.h0CanonicalArtifactBytes);

  const h1OkBytes = checked("h1-sufficient.json");
  const h1Ok = verifyEnvelope(
    h1OkBytes,
    "AOP-005",
    "fss.agent_evidence_hydration.v1",
    "ok",
    "h1-sufficient",
  );
  assert.equal(h1Ok.sessionId, manifest.sufficientSessionId);
  assert.equal(h1Ok.payload.descriptor.descriptorDigest, h0Ok.payload.descriptor.descriptorDigest);
  assert.equal(h1Ok.payload.receipt.deliveredLevel, "H1");
  assert.equal(h1Ok.payload.admission.chargedTokens, 16000);
  assert.equal(
    h1Ok.payload.admission.remainingTokens,
    manifest.sufficientBudget.tokens - 5000 - 16000,
  );
  const h1ArtifactBytes = Buffer.from(h1Ok.payload.artifact.payloadBase64, "base64");
  assert.equal(
    "sha256:" + sha(h1ArtifactBytes),
    h1Ok.payload.artifact.payloadDigest,
    "H1 canonical artifact digest mismatch",
  );
  assert.equal(h1ArtifactBytes.length, manifest.measuredObjects.h1CanonicalArtifactBytes);
  assert.ok(h1ArtifactBytes.length > h0ArtifactBytes.length, "H1 synopsis must exceed H0 identity bytes");

  // 5. Tight / exhausted budget session (10,000 tokens): H0 succeeds, H1 fails closed!
  const openTight = verifyEnvelope(
    checked("open-tight.json"),
    "AOP-001",
    "fss.situation_capsule.v1",
    "ok",
    "open-tight",
  );
  assert.equal(openTight.sessionId, manifest.tightSessionId);

  const h0TightBytes = checked("h0-tight.json");
  const h0Tight = verifyEnvelope(
    h0TightBytes,
    "AOP-005",
    "fss.agent_evidence_hydration.v1",
    "ok",
    "h0-tight",
  );
  assert.equal(h0Tight.sessionId, manifest.tightSessionId);
  assert.equal(h0Tight.payload.admission.chargedTokens, 5000);
  assert.equal(h0Tight.payload.admission.remainingTokens, manifest.tightBudget.tokens - 5000);

  const h1ExhaustedBytes = checked("h1-exhausted.json");
  const h1Exhausted = verifyEnvelope(
    h1ExhaustedBytes,
    "AOP-005",
    "fss.agent_evidence_hydration.v1",
    "refused",
    "h1-exhausted",
  );
  assert.equal(h1Exhausted.sessionId, manifest.tightSessionId);
  assert.equal(h1Exhausted.payload, null, "Refused H1 must deliver null payload");
  assert.equal(h1Exhausted.errorId, "ERR-AUTH-DENIED-001");
  assert.equal(h1Exhausted.budgets.consumed.tokens, 0, "Refused H1 must charge zero tokens");
  assert.equal(h1Exhausted.budgets.requested.tokens, 16000);

  // 6. One verified camera frame (segment 20) + tight byte-budget refusal.
  const frameSelect = fieldMap(checked("frame-20-select.txt").toString("utf8").trim().split("\n"));
  const frameExtract = fieldMap(checked("frame-20-extract.txt").toString("utf8").trim().split("\n"));
  const frameExport = fieldMap(checked("frame-20-export.txt").toString("utf8").trim().split("\n"));
  const frameJpgBytes = checked("frame-20.jpg");
  const frameExhausted = JSON.parse(checked("frame-20-exhausted.json"));

  assert.equal(frameSelect.import_identity, porchImport.import_identity);
  assert.equal(frameExtract.import_identity, porchImport.import_identity);
  assert.equal(frameExport.import_identity, porchImport.import_identity);
  assert.equal(Number(frameExtract.extracted_segment), manifest.frameSegment);
  assert.equal(Number(frameExport.source_segment), manifest.frameSegment);
  assert.equal(frameExport.source_encoded_digest, frameExtract.extracted_sha256);
  assert.equal(frameExport.mjpeg_sha256, "sha256:" + sha(frameJpgBytes));
  assert.equal(Number(frameExport.mjpeg_bytes), frameJpgBytes.length);
  assert.equal(frameJpgBytes.length, manifest.measuredObjects.frameJpegBytes);
  assert.equal(Number(frameExtract.extracted_bytes), manifest.measuredObjects.frameH264Bytes);
  assert.equal(Number(frameExport.movie_cached_luma_bytes), manifest.measuredObjects.frameLumaBytes);
  assert.equal(frameJpgBytes[0], 0xff);
  assert.equal(frameJpgBytes[1], 0xd8);
  assert.equal(frameJpgBytes[frameJpgBytes.length - 2], 0xff);
  assert.equal(frameJpgBytes[frameJpgBytes.length - 1], 0xd9);

  const decodeReadBytes = Number(frameExport.movie_decode_source_bytes_read);
  const extractReadBytes = Number(frameExtract.payload_read_bytes);
  assert.ok(
    decodeReadBytes > frameJpgBytes.length * 100,
    "Custody-verified frame decode read bytes should exceed delivered JPEG bytes by >100x",
  );
  assert.equal(frameExhausted.schema, "fss.website.evidence_read_frame_refusal.v1");
  assert.equal(frameExhausted.maxReadBytes, manifest.tightBudget.readBytes);
  assert.equal(frameExhausted.measuredDecodeSourceBytesRead, decodeReadBytes);
  assert.equal(frameExhausted.deliveredFrameBytes, frameJpgBytes.length);
  assert.ok(frameExhausted.exitCode !== 0, "Tight byte cap must refuse frame export");
  assert.equal(frameExhausted.outputCreated, false);
  assert.equal(frameExhausted.outputBytes, 0);
  assert.match(frameExhausted.stderr, /ERR-CLI-RUNTIME-FAILURE-001/);

  const metadataReadBytes = explainEnv.budgets.consumed.bytes;
  const h0QuoteBytes = h0Ok.payload.receipt.cost.bytes;
  const h1QuoteBytes = h1Ok.payload.receipt.cost.bytes;

  return {
    digest: sha(manifestBytes),
    site: manifest.site,
    principal: manifest.principal,
    eventId: manifest.eventId,
    revisionDigest: manifest.revisionDigest,
    manifestDigest: manifest.manifestDigest,
    anchorToken: manifest.anchorToken,
    importIdentity: porchImport.import_identity,
    sourceMovieBytes: manifest.sourceMovieBytes,
    sourceMovieSha256: `sha256:${movieSha}`,
    windowSegments: manifest.windowSegments,
    frameSegment: manifest.frameSegment,
    frameSeconds: manifest.frameSeconds,
    handleId: h0Ok.payload.descriptor.handleId,
    eventHandle: h0Ok.payload.eventHandle,
    descriptorDigest: h0Ok.payload.descriptor.descriptorDigest,
    sourceCapsuleHandle: `fss://proof/${frameExport.source_capsule_digest}`,
    sourceCapsuleDigest: frameExport.source_capsule_digest,
    budgets: {
      tight: {
        id: "tight",
        label: "Tight budget",
        tokens: manifest.tightBudget.tokens,
        readBytes: manifest.tightBudget.readBytes,
        sessionId: manifest.tightSessionId,
        h0RemainingTokens: h0Tight.payload.admission.remainingTokens,
        summary: "Admits the H0 summary handle, then refuses both the verified frame and the H1 synopsis.",
      },
      sufficient: {
        id: "sufficient",
        label: "Sufficient budget",
        tokens: manifest.sufficientBudget.tokens,
        readBytes: manifest.sufficientBudget.readBytes,
        sessionId: manifest.sufficientSessionId,
        h0RemainingTokens: h0Ok.payload.admission.remainingTokens,
        h1RemainingTokens: h1Ok.payload.admission.remainingTokens,
        summary: "Admits H0 summary, one custody-verified camera frame, and the full H1 synopsis.",
      },
    },
    reads: {
      summary: {
        id: "summary",
        title: "Event summary (H0 handle)",
        level: "H0 · semantic handle",
        shortDesc: "Identity, revision digest, anchor, knowledge state, and quoted escalation prices.",
        handleId: h0Ok.payload.descriptor.handleId,
        chargedTokens: h0Ok.payload.admission.chargedTokens,
        quotedReadCeilingBytes: h0QuoteBytes,
        measuredMetadataReadBytes: metadataReadBytes,
        deliveredObjectBytes: h0ArtifactBytes.length,
        envelopeBytes: h0OkBytes.length,
        eventState: candidate.event_state,
        eventKind: candidate.event_kind,
        artifactDigest: h0Ok.payload.artifact.payloadDigest,
        journalRootSufficient: h0Ok.payload.admission.journalRoot,
        journalRootTight: h0Tight.payload.admission.journalRoot,
        admittedInTight: true,
        admittedInSufficient: true,
        proofFileSufficient: "h0-sufficient.json",
        proofFileTight: "h0-tight.json",
      },
      frame: {
        id: "frame",
        title: "One verified camera frame",
        level: "Segment 20 · +2.5 s",
        shortDesc: "One decoded porch frame (640x360 JPEG) released only after full container custody checks.",
        handleId: `fss://proof/${frameExport.source_capsule_digest}`,
        chargedTokens: 0,
        measuredReadBytes: decodeReadBytes,
        extractReadBytes,
        deliveredObjectBytes: frameJpgBytes.length,
        rawH264Bytes: Number(frameExtract.extracted_bytes),
        decodedLumaBytes: Number(frameExport.movie_cached_luma_bytes),
        width: Number(frameExport.frame_width),
        height: Number(frameExport.frame_height),
        jpegSha256: frameExport.mjpeg_sha256,
        h264Sha256: frameExtract.extracted_sha256,
        lumaSha256: frameExport.frame_luma_sha256,
        sourceOffset: Number(frameSelect.movie_sample?.match(/source_offset=(\d+)/)?.[1] ?? 809330),
        readAmplification: Math.round(decodeReadBytes / frameJpgBytes.length),
        admittedInTight: false,
        admittedInSufficient: true,
        refusalExitCode: frameExhausted.exitCode,
        refusalStderr: frameExhausted.stderr,
        proofFileSufficient: "frame-20-export.txt",
        proofFileExtract: "frame-20-extract.txt",
        proofFileTight: "frame-20-exhausted.json",
        imageFile: "frame-20.jpg",
      },
      receipt: {
        id: "receipt",
        title: "Full receipt & H1 synopsis",
        level: "H1 · progressive cursor",
        shortDesc: "Complete semantic facts, protected alternative worlds, explain handles, and watch proof.",
        handleId: h1Ok.payload.eventHandle,
        chargedTokens: h1Ok.payload.admission.chargedTokens,
        quotedReadCeilingBytes: h1QuoteBytes,
        measuredMetadataReadBytes: metadataReadBytes,
        deliveredObjectBytes: h1ArtifactBytes.length,
        envelopeBytes: h1OkBytes.length,
        explainEnvelopeBytes: explainBytes.length,
        watchReceiptBytes: watchPubBytes.length,
        canonicalEventObjectBytes: manifest.measuredObjects.eventRevisionObjectBytes,
        eventManifestObjectBytes: manifest.measuredObjects.eventManifestObjectBytes,
        artifactDigest: h1Ok.payload.artifact.payloadDigest,
        journalRootSufficient: h1Ok.payload.admission.journalRoot,
        admittedInTight: false,
        admittedInSufficient: true,
        refusalErrorId: h1Exhausted.errorId,
        refusalWarning: h1Exhausted.warnings[0] ?? "",
        refusalEnvelopeBytes: h1ExhaustedBytes.length,
        proofFileSufficient: "h1-sufficient.json",
        proofFileExplain: "explain-event.json",
        proofFileWatch: "watch-publish.json",
        proofFileTight: "h1-exhausted.json",
      },
    },
    receiptFiles: Object.entries(manifest.files).map(([name, digestHex]) => ({
      name,
      sha256: `sha256:${digestHex}`,
      bytes: read(name).length,
    })),
  };
}

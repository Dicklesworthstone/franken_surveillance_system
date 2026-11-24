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

function verifyEnvelope(bytes, expectedOp, expectedPayloadSchema, label) {
  const text = bytes.toString("utf8").trim();
  const env = JSON.parse(text);
  assert.equal(env.schema, "fss.agent_response_envelope.v1", `${label}: envelope schema`);
  assert.equal(env.operationId, expectedOp, `${label}: operationId`);
  assert.equal(env.payloadSchema, expectedPayloadSchema, `${label}: payloadSchema`);
  assert.equal(env.outcome, "ok", `${label}: outcome`);
  const rawPayload = extractRawPayload(text);
  assert.equal(
    env.payloadDigest,
    "sha256:" + sha(Buffer.from(rawPayload, "utf8")),
    `${label}: payloadDigest must match verbatim payload bytes`,
  );
  return env;
}

export function readPrivateExport(directory, dropoutDirectory, intrusionDirectory) {
  const read = (name) => readFileSync(join(directory, name));
  const manifestBytes = read("replay.json");
  const manifest = JSON.parse(manifestBytes);
  assert.equal(manifest.schema, "fss.website.private_export.v1");

  const checked = (name) => {
    const data = read(name);
    assert.equal(sha(data), manifest.files[name], `${name} digest mismatch`);
    return data;
  };

  // Pin to the published house blend and porch delivery recording.
  const sceneBytes = readFileSync(join(intrusionDirectory, "scene.json"));
  const scene = JSON.parse(sceneBytes);
  assert.equal(sha(sceneBytes), manifest.sceneSha256, "scene.json digest mismatch");
  assert.equal(manifest.model, scene.source_blend_sha256, "House blend digest mismatch");
  const movieBytes = readFileSync(join(dropoutDirectory, "complete.mkv"));
  const movieSha = sha(movieBytes);
  assert.equal(movieSha, manifest.sourceMovieSha256, "complete.mkv digest mismatch");

  // 1. Source import receipt.
  const imp = fieldMap(checked("porch-import.txt").toString("utf8").trim().split("\n"));
  assert.equal(imp.verified_source_sha256, `sha256:${movieSha}`);
  assert.equal(imp.import_identity, manifest.importIdentity);

  // 2. Owner privacy mask declaration & show receipts.
  const declareDoc = JSON.parse(checked("privacy-mask-declare.json"));
  const showDoc = JSON.parse(checked("privacy-mask-show.json"));
  assert.equal(declareDoc.format, "fss.privacy_mask_declaration.v1");
  assert.equal(declareDoc.status, "retained");
  assert.equal(declareDoc.policy_digest, manifest.policyDigest);
  assert.equal(declareDoc.privacy_mask.binding_digest, manifest.bindingDigest);
  assert.equal(declareDoc.applied_redaction_transform, manifest.redactionTransform);
  assert.equal(showDoc.format, "fss.privacy_mask_state.v1");
  assert.equal(showDoc.privacy_mask.policy_digest, manifest.policyDigest);
  assert.equal(showDoc.privacy_mask.fill.luma, manifest.fillLuma);
  assert.deepEqual(showDoc.privacy_mask.masked_rectangles, [manifest.maskRect]);

  // 3. Original vs masked export receipts + derivative lineage verification.
  const origPgmReceipt = fieldMap(checked("original-20-pgm.txt").toString("utf8").trim().split("\n"));
  const origJpgReceipt = fieldMap(checked("original-20-jpg.txt").toString("utf8").trim().split("\n"));
  const maskedPgmReceipt = fieldMap(checked("masked-20-pgm.txt").toString("utf8").trim().split("\n"));
  const maskedJpgReceipt = fieldMap(checked("masked-20-jpg.txt").toString("utf8").trim().split("\n"));
  const origJpgBytes = checked("original-20.jpg");
  const maskedPgmBytes = checked("masked-20.pgm");
  const maskedJpgBytes = checked("masked-20.jpg");

  assert.equal(origPgmReceipt.privacy_mask_binding, "no_policy_declared");
  assert.equal(origPgmReceipt.applied_redaction_transform, "none");
  assert.equal(origJpgReceipt.mjpeg_sha256, `sha256:${sha(origJpgBytes)}`);
  assert.equal(Number(origJpgReceipt.mjpeg_bytes), origJpgBytes.length);

  assert.equal(maskedPgmReceipt.privacy_mask_binding, "sensor_policy");
  assert.equal(maskedPgmReceipt.privacy_mask_policy, manifest.policyDigest);
  assert.equal(maskedPgmReceipt.privacy_mask_binding_digest, manifest.bindingDigest);
  assert.equal(maskedPgmReceipt.applied_redaction_transform, manifest.redactionTransform);
  assert.equal(maskedPgmReceipt.pgm_sha256, `sha256:${sha(maskedPgmBytes)}`);
  assert.equal(Number(maskedPgmReceipt.pgm_bytes), maskedPgmBytes.length);
  assert.equal(maskedPgmReceipt.movie_output_lineage_domain, "fss.file_movie_output.v2");
  assert.equal(maskedPgmReceipt.movie_output_lineage_sha256, manifest.maskedLineageDigest);
  assert.notEqual(
    maskedPgmReceipt.movie_output_lineage_sha256,
    origPgmReceipt.movie_output_lineage_sha256,
    "Masked derivative lineage must differ from unmasked lineage",
  );
  assert.equal(
    maskedJpgReceipt.movie_output_lineage_sha256,
    maskedPgmReceipt.movie_output_lineage_sha256,
    "Masked JPEG and PGM exports must share exact derivative lineage digest",
  );
  assert.equal(maskedJpgReceipt.mjpeg_sha256, `sha256:${sha(maskedJpgBytes)}`);
  assert.equal(Number(maskedJpgReceipt.mjpeg_bytes), maskedJpgBytes.length);
  assert.equal(maskedJpgReceipt.mjpeg_exact_redaction_pixels, "false");
  assert.notEqual(maskedPgmReceipt.frame_luma_sha256, origPgmReceipt.frame_luma_sha256);

  // 4. Directly inspect the downloaded masked-20.pgm pixels in JS: 0 disallowed pixels in rect!
  const headerEnd = maskedPgmBytes.indexOf(Buffer.from("255\n"));
  assert.ok(headerEnd > 0, "masked-20.pgm missing P5 header");
  const pixels = maskedPgmBytes.subarray(headerEnd + 4);
  const [w, h] = [manifest.width, manifest.height];
  assert.equal(pixels.length, w * h, "masked-20.pgm pixel count mismatch");
  const [rx, ry, rw, rh] = manifest.maskRect;
  let nonFillCount = 0;
  for (let y = ry; y < ry + rh; y++) {
    const row = y * w;
    for (let x = rx; x < rx + rw; x++) {
      if (pixels[row + x] !== manifest.fillLuma) nonFillCount += 1;
    }
  }
  assert.equal(nonFillCount, 0, "Downloaded masked-20.pgm contains disallowed non-fill pixels inside mask rectangle");

  // 5. Inspect both downloaded export binaries for leaked source handles or URIs.
  const forbiddenPatterns = [
    Buffer.from("fss://"),
    Buffer.from("sha256:"),
    Buffer.from("sensor:porch"),
    Buffer.from(manifest.importIdentity.replace("sha256:", "")),
    Buffer.from(maskedPgmReceipt.source_capsule_digest.replace("sha256:", "")),
  ];
  for (const [label, buf] of [
    ["masked-20.pgm", maskedPgmBytes],
    ["masked-20.jpg", maskedJpgBytes],
  ]) {
    for (const pat of forbiddenPatterns) {
      assert.equal(buf.indexOf(pat), -1, `${label} contains unauthorized source handle ${pat.toString()}`);
    }
  }

  // 6. Verify raw source extract refusal (ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001).
  const extractRefused = JSON.parse(checked("extract-refused.json"));
  assert.equal(extractRefused.schema, "fss.website.private_export_refusal.v1");
  assert.equal(extractRefused.refusalId, "ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001");
  assert.ok(extractRefused.exitCode !== 0);
  assert.equal(extractRefused.outputCreated, false);
  assert.equal(extractRefused.outputBytes, 0);
  assert.match(extractRefused.stderr, /ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001/);

  // 7. Verify receiving agent orientation permissions & privacyProjection.
  const orientEnv = verifyEnvelope(
    checked("agent-orient.json"),
    "AOP-003",
    "fss.situation_capsule.v1",
    "agent-orient",
  );
  const privacyProjection = orientEnv.payload.privacyProjection;
  const effectiveCapabilities = orientEnv.payload.effectiveCapabilities;
  assert.ok(
    privacyProjection.redactedDomains.includes("media-payloads"),
    "Receiving agent privacyProjection must keep media-payloads redacted",
  );
  assert.ok(
    !effectiveCapabilities.includes("CAP-READ-MEDIA-001"),
    "Receiving agent must not hold raw media read capability",
  );

  return {
    digest: sha(manifestBytes),
    site: manifest.site,
    sensorId: manifest.sensorId,
    frameSegment: manifest.frameSegment,
    frameSeconds: manifest.frameSeconds,
    width: w,
    height: h,
    maskRect: { x: rx, y: ry, w: rw, h: rh },
    fillLuma: manifest.fillLuma,
    sourceMovieSha256: `sha256:${movieSha}`,
    importIdentity: manifest.importIdentity,
    policyDigest: manifest.policyDigest,
    policyGeneration: showDoc.privacy_mask.policy_generation,
    bindingDigest: manifest.bindingDigest,
    redactionTransform: manifest.redactionTransform,
    original: {
      jpgFile: "original-20.jpg",
      jpgBytes: origJpgBytes.length,
      jpgSha256: origJpgReceipt.mjpeg_sha256,
      lumaSha256: origPgmReceipt.frame_luma_sha256,
      lineageDigest: origPgmReceipt.movie_output_lineage_sha256,
      binding: origPgmReceipt.privacy_mask_binding,
    },
    masked: {
      pgmFile: "masked-20.pgm",
      pgmBytes: maskedPgmBytes.length,
      pgmSha256: maskedPgmReceipt.pgm_sha256,
      jpgFile: "masked-20.jpg",
      jpgBytes: maskedJpgBytes.length,
      jpgSha256: maskedJpgReceipt.mjpeg_sha256,
      lumaSha256: maskedPgmReceipt.frame_luma_sha256,
      lineageDigest: maskedPgmReceipt.movie_output_lineage_sha256,
      lineageDomain: maskedPgmReceipt.movie_output_lineage_domain,
      binding: maskedPgmReceipt.privacy_mask_binding,
      jpegByteDelta: origJpgBytes.length - maskedJpgBytes.length,
    },
    pixelAudit: manifest.pixelAudit,
    refusal: {
      refusalId: extractRefused.refusalId,
      exitCode: extractRefused.exitCode,
      outputBytes: extractRefused.outputBytes,
      stderr: extractRefused.stderr,
    },
    agentPermissions: {
      anchorSequence: orientEnv.payload.anchor.capsuleSequence,
      policyGenerationId: privacyProjection.policyGenerationId,
      effectiveCapabilities,
      visibleDomains: privacyProjection.visibleDomains,
      redactedDomains: privacyProjection.redactedDomains,
    },
    receiptFiles: Object.entries(manifest.files).map(([name, digestHex]) => ({
      name,
      sha256: `sha256:${digestHex}`,
      bytes: read(name).length,
    })),
  };
}

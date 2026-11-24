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
  const end = text.indexOf(endMarker);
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
  assert.equal(env.errorId, null, `${label}: errorId`);
  assert.equal(env.outputAnchor, null, `${label}: outputAnchor must stay null (agent plane only)`);
  const rawPayload = extractRawPayload(text);
  assert.equal(
    env.payloadDigest,
    "sha256:" + sha(Buffer.from(rawPayload, "utf8")),
    `${label}: payloadDigest must match verbatim payload bytes`,
  );
  return env;
}

function classifyInvalidation(entry) {
  let match = /^assumption (\S+) invalidated: "(.*)" was bound to (\S+) and the head is now (\S+)$/.exec(entry);
  if (match) {
    return {
      kind: "assumption",
      id: match[1],
      statement: match[2],
      fromAnchor: match[3],
      toAnchor: match[4],
      actionNeeded: "Re-verify or retire this assumption against the new head.",
      raw: entry,
    };
  }
  match = /^next action (\S+) invalidated: it was listed at (\S+) and must be re-derived at the head$/.exec(entry);
  if (match) {
    return {
      kind: "affordance",
      id: match[1],
      statement: `Action ${match[1]} was compiled at the prior anchor.`,
      fromAnchor: match[2],
      toAnchor: null,
      actionNeeded: "Re-derive affordances at the new head before acting.",
      raw: entry,
    };
  }
  match = /^claim (\S+) changed: now (\S+) \((.*)\)$/.exec(entry);
  if (match) {
    return {
      kind: "claim",
      id: match[1],
      statement: match[3],
      state: match[2],
      fromAnchor: null,
      toAnchor: null,
      actionNeeded: "Read the updated claim and its supporting evidence digests.",
      raw: entry,
    };
  }
  throw new Error(`Unrecognized native invalidation format: ${entry}`);
}

function shortDigest(value, chars = 16) {
  if (typeof value !== "string") return String(value);
  if (value.startsWith("sha256:")) return `sha256:${value.slice(7, 7 + chars)}`;
  if (value.startsWith("anchor:")) {
    const parts = value.split(":");
    if (parts.length >= 5) return `${parts[0]}:${parts[1]}:${parts[2]}:${parts[3]}:${parts[4].slice(0, 12)}`;
  }
  return value;
}

export function readHandoffChange(directory, intrusionDirectory) {
  const read = (name) => readFileSync(join(directory, name));
  const manifestBytes = read("replay.json");
  const manifest = JSON.parse(manifestBytes);
  assert.equal(manifest.schema, "fss.website.handoff_change.v1");

  const checked = (name) => {
    const data = read(name);
    assert.equal(sha(data), manifest.files[name], `${name} digest mismatch`);
    return data;
  };

  // Pin to the published night-take scene and films so evidence is tied to the exact same house.
  const sceneBytes = readFileSync(join(intrusionDirectory, "scene.json"));
  const scene = JSON.parse(sceneBytes);
  assert.equal(sha(sceneBytes), manifest.sceneSha256, "scene.json digest mismatch");
  assert.equal(manifest.model, scene.source_blend_sha256, "House blend digest mismatch");
  const gateVideo = readFileSync(join(intrusionDirectory, "gate.mp4"));
  const porchVideo = readFileSync(join(intrusionDirectory, "porch.mp4"));
  const gateSha = sha(gateVideo);
  const porchSha = sha(porchVideo);
  assert.equal(gateSha, manifest.gateVideoSha256, "gate.mp4 digest mismatch");
  assert.equal(porchSha, manifest.porchVideoSha256, "porch.mp4 digest mismatch");

  // Verify both native import receipts match the real film bytes.
  const gateImport = fieldMap(checked("gate-import.txt").toString("utf8").trim().split("\n"));
  const porchImport = fieldMap(checked("porch-import.txt").toString("utf8").trim().split("\n"));
  for (const field of ["verified_source_sha256", "input_sha256"]) {
    assert.equal(gateImport[field], `sha256:${gateSha}`, `gate-import ${field}`);
    assert.equal(porchImport[field], `sha256:${porchSha}`, `porch-import ${field}`);
  }
  assert.equal(gateImport.input_bytes, String(gateVideo.length));
  assert.equal(porchImport.input_bytes, String(porchVideo.length));
  assert.equal(gateImport.media_format, "mp4avc");
  assert.equal(porchImport.media_format, "mp4avc");
  assert.equal(gateImport.absence_certifiable, "false");
  assert.equal(porchImport.absence_certifiable, "false");
  assert.ok(Number(porchImport.authority_sequence) > Number(gateImport.authority_sequence));

  // Verify both doctor receipts report healthy deployments.
  const doctorBefore = JSON.parse(checked("doctor-before.json"));
  const doctorAfter = JSON.parse(checked("doctor-after.json"));
  assert.equal(doctorBefore.schema, "fss.doctor.v1");
  assert.equal(doctorAfter.schema, "fss.doctor.v1");
  assert.equal(doctorBefore.verdict, "healthy", "Deployment must be healthy before handoff");
  assert.equal(doctorAfter.verdict, "healthy", "Deployment must be healthy after second import");

  // Verify all four native fss/1 agent response envelopes and their verbatim payload digests.
  const openEnv = verifyEnvelope(checked("open.json"), "AOP-001", "fss.situation_capsule.v1", "open");
  const handoffEnv = verifyEnvelope(
    checked("handoff.json"),
    "AOP-012",
    "fss.agent_handoff_capsule.v1",
    "handoff",
  );
  const resumeBeforeEnv = verifyEnvelope(
    checked("resume-before.json"),
    "AOP-002",
    "fss.situation_capsule.v1",
    "resume-before",
  );
  const resumeAfterEnv = verifyEnvelope(
    checked("resume-after.json"),
    "AOP-002",
    "fss.situation_capsule.v1",
    "resume-after",
  );

  // Verify root-last handoff publications match handoff.json proofPointers by exact SHA-256.
  const pubSessionBytes = checked("published-session.json");
  const pubWorkspaceBytes = checked("published-workspace.json");
  const pubSession = JSON.parse(pubSessionBytes);
  const pubWorkspace = JSON.parse(pubWorkspaceBytes);
  assert.equal(pubSession.schema, "fss.agent_session.v1");
  assert.equal(pubWorkspace.schema, "fss.agent_session_capsule.v1");
  assert.ok(
    handoffEnv.proofPointers.includes("sha256:" + sha(pubSessionBytes)),
    "handoff proofPointers must name published-session.json digest",
  );
  assert.ok(
    handoffEnv.proofPointers.includes("sha256:" + sha(pubWorkspaceBytes)),
    "handoff proofPointers must name published-workspace.json digest",
  );

  // Cross-bind session, mission, handoff, and principal identities across all receipts.
  const sessionId = openEnv.sessionId;
  const missionId = openEnv.missionId;
  const handoffId = handoffEnv.payload.handoffId;
  assert.equal(sessionId, manifest.sessionId);
  assert.equal(missionId, manifest.missionId);
  assert.equal(handoffId, manifest.handoffId);
  assert.equal(handoffEnv.payload.sourceSessionId, sessionId);
  assert.equal(pubSession.sessionId, sessionId);
  assert.equal(pubWorkspace.sessionId, sessionId);
  assert.equal(resumeBeforeEnv.sessionId, sessionId);
  assert.equal(resumeAfterEnv.sessionId, sessionId);
  assert.equal(resumeBeforeEnv.missionId, missionId);
  assert.equal(resumeAfterEnv.missionId, missionId);

  // Unchanged resume invariants (Agent 1 at Anchor A).
  const beforeCap = resumeBeforeEnv.payload;
  const afterCap = resumeAfterEnv.payload;
  assert.equal(resumeBeforeEnv.workspaceRevision, 0, "Unchanged resume must stay at workspaceRevision 0");
  assert.deepEqual(beforeCap.previousAnchor, beforeCap.anchor, "Unchanged resume must keep the same anchor");
  assert.equal(
    beforeCap.anchor.capsuleSequence,
    Number(gateImport.authority_sequence),
    "Initial anchor sequence must match gate import",
  );
  assert.equal(resumeBeforeEnv.executionBoundary.invalidated.length, 0, "Unchanged resume has zero invalidations");
  assert.equal(resumeBeforeEnv.warnings.length, 0, "Unchanged resume has zero warnings");
  assert.ok(beforeCap.meaningfulDelta !== null, "Unchanged resume has meaningfulDelta");
  assert.equal(beforeCap.meaningfulDelta.changedCells.length, 0, "Unchanged resume has zero changed cells");

  // Changed resume invariants (Agent 2 at Anchor B after authorized porch import).
  assert.equal(resumeAfterEnv.workspaceRevision, 1, "Changed resume must rebase to workspaceRevision 1");
  assert.deepEqual(
    afterCap.previousAnchor,
    beforeCap.anchor,
    "Changed resume previousAnchor must equal handoff anchor",
  );
  assert.equal(
    afterCap.anchor.capsuleSequence,
    Number(porchImport.authority_sequence),
    "Changed anchor sequence must match porch import",
  );
  assert.notEqual(
    afterCap.anchor.authorityRoot,
    beforeCap.anchor.authorityRoot,
    "Authority root must advance after second authorized observation",
  );
  const rawInvalidations = resumeAfterEnv.executionBoundary.invalidated;
  assert.ok(rawInvalidations.length > 0, "Changed resume must report explicit invalidations");
  const invalidations = rawInvalidations.map(classifyInvalidation);
  assert.ok(
    invalidations.some((item) => item.kind === "assumption" && item.id === "assumption:anchor-current"),
    "Must invalidate assumption:anchor-current",
  );
  assert.ok(
    invalidations.some((item) => item.kind === "claim" && item.id === "claim:deployment:imports"),
    "Must flag claim:deployment:imports change",
  );
  assert.ok(
    invalidations.some((item) => item.kind === "affordance"),
    "Must invalidate anchor-bound next affordances",
  );
  assert.ok(afterCap.meaningfulDelta !== null, "Changed resume must carry non-null meaningfulDelta");
  const importsCell = afterCap.meaningfulDelta.changedCells.find(
    (cell) => cell.cellId === "claim:deployment:imports",
  );
  assert.ok(importsCell, "meaningfulDelta.changedCells must include claim:deployment:imports");
  assert.equal(importsCell.knowledgeState, "known");
  assert.ok(
    importsCell.supportingEvidence.includes(gateImport.manifest_digest) &&
      importsCell.supportingEvidence.includes(porchImport.manifest_digest),
    "claim:deployment:imports must cite both gate and porch manifest digests",
  );
  assert.ok(resumeAfterEnv.warnings.length > 0, "Changed resume must warn about anchor drift");

  // Extract the exact anchor tokens named in proofPointers.
  const anchorBeforeToken =
    resumeBeforeEnv.proofPointers.find((p) => p.startsWith("anchor:")) ??
    `anchor:seq:${beforeCap.anchor.capsuleSequence}`;
  const anchorAfterToken =
    resumeAfterEnv.proofPointers.find(
      (p) => p.startsWith("anchor:") && p !== anchorBeforeToken,
    ) ?? `anchor:seq:${afterCap.anchor.capsuleSequence}`;

  // Build ONLY changed fields between Agent 1 (before) and Agent 2 (after) with proof links.
  const changedFields = [
    {
      field: "Committed anchor sequence",
      path: "payload.anchor.capsuleSequence",
      before: `Sequence ${beforeCap.anchor.capsuleSequence}`,
      after: `Sequence ${afterCap.anchor.capsuleSequence} (previous: ${afterCap.previousAnchor.capsuleSequence})`,
      why: "One authorized porch recording committed between the two resumes.",
      proofFile: "porch-import.txt",
      proofLabel: "Porch import receipt",
    },
    {
      field: "Authority ledger root",
      path: "payload.anchor.authorityRoot",
      before: shortDigest(beforeCap.anchor.authorityRoot),
      after: shortDigest(afterCap.anchor.authorityRoot),
      beforeFull: beforeCap.anchor.authorityRoot,
      afterFull: afterCap.anchor.authorityRoot,
      why: "The append-only authority state root advanced; prior anchor-bound reads cannot pose as current.",
      proofFile: "resume-after.json",
      proofLabel: "Agent 2 resume receipt",
    },
    {
      field: "Workspace revision",
      path: "workspaceRevision",
      before: `Revision ${resumeBeforeEnv.workspaceRevision} (no rebase)`,
      after: `Revision ${resumeAfterEnv.workspaceRevision} (rebased once onto sequence ${afterCap.anchor.capsuleSequence})`,
      why: "Resuming after anchor movement creates a new workspace revision without rewriting authority.",
      proofFile: "resume-after.json",
      proofLabel: "Agent 2 resume receipt",
    },
    {
      field: "Retained imports claim",
      path: "payload.meaningfulDelta.changedCells[claim:deployment:imports]",
      before: "1 completed file import (gate camera)",
      after: importsCell.value,
      why: `Supporting evidence now cites both ${shortDigest(gateImport.manifest_digest, 12)} and ${shortDigest(porchImport.manifest_digest, 12)}.`,
      proofFile: "resume-after.json",
      proofLabel: "Meaningful delta cell",
    },
    {
      field: "Invalidated handoff entries",
      path: "executionBoundary.invalidated",
      before: "0 invalidations",
      after: `${invalidations.length} invalidations (${invalidations.filter((i) => i.kind === "assumption").length} assumptions, ${invalidations.filter((i) => i.kind === "affordance").length} next actions, ${invalidations.filter((i) => i.kind === "claim").length} changed claim)`,
      why: "Every assumption and next action bound to anchor 3 is explicitly invalidated until re-derived.",
      proofFile: "resume-after.json",
      proofLabel: "Invalidation boundary",
    },
    {
      field: "Epistemic debt items",
      path: "payload.epistemicDebt",
      before: `${beforeCap.epistemicDebt.length} open debt item`,
      after: `${afterCap.epistemicDebt.length} debt items (+${afterCap.epistemicDebt.length - beforeCap.epistemicDebt.length} invalidated assumptions)`,
      why: "Invalidated assumptions become explicit debt with a cheapest re-check instead of vanishing.",
      proofFile: "resume-after.json",
      proofLabel: "Epistemic debt list",
    },
    {
      field: "Decision fingerprint & delta witness",
      path: "payload.meaningfulDelta.selectionWitness",
      before: shortDigest(beforeCap.meaningfulDelta.selectionWitness),
      after: `${shortDigest(afterCap.meaningfulDelta.selectionWitness)} (priority: ${afterCap.meaningfulDelta.priority})`,
      beforeFull: beforeCap.meaningfulDelta.selectionWitness,
      afterFull: afterCap.meaningfulDelta.selectionWitness,
      why: "Agent 2 receives a critical meaningful delta proving what changed since anchor 3.",
      proofFile: "resume-after.json",
      proofLabel: "Selection witness",
    },
  ];

  // Items that genuinely remained unchanged and usable across both resumes.
  const preservedItems = [
    {
      label: "Session & mission identity",
      value: `${sessionId} / ${missionId}`,
      detail: "Same durable session and mission carried through the handoff without chat history.",
      proofFile: "published-session.json",
      proofLabel: "Published session",
    },
    {
      label: "Stated objective",
      value: handoffEnv.payload.objective,
      detail: "Mission objective remained intact across the rebase onto anchor 6.",
      proofFile: "handoff.json",
      proofLabel: "Handoff capsule",
    },
    {
      label: "Shared handoff root",
      value: `${handoffId} (${shortDigest(handoffEnv.payload.handoffRoot, 12)})`,
      detail: "Both agents started from the exact same root-last handoff publication.",
      proofFile: "handoff.json",
      proofLabel: "Handoff capsule",
    },
    {
      label: "Gate camera custody root",
      value: shortDigest(gateImport.manifest_digest, 16),
      detail: `Gate recording (${gateImport.segment_count} frames, ${gateImport.input_bytes} bytes) stayed verified and unchanged.`,
      proofFile: "gate-import.txt",
      proofLabel: "Gate import receipt",
    },
    {
      label: "Contract basis & authority principal",
      value: `${handoffEnv.payload.contractBasis.semanticProtocol} · ${handoffEnv.payload.sourcePrincipalId}`,
      detail: "Schema, operation, capability, and cost registries matched; resume wrote zero authority bytes.",
      proofFile: "published-workspace.json",
      proofLabel: "Published workspace",
    },
  ];

  return {
    digest: sha(manifestBytes),
    site: manifest.site,
    principal: manifest.principal,
    sessionId,
    missionId,
    handoffId,
    handoffRoot: handoffEnv.payload.handoffRoot,
    objective: handoffEnv.payload.objective,
    anchorBefore: {
      sequence: beforeCap.anchor.capsuleSequence,
      authorityRoot: beforeCap.anchor.authorityRoot,
      token: anchorBeforeToken,
      workspaceRevision: resumeBeforeEnv.workspaceRevision,
      invalidations: 0,
      warnings: resumeBeforeEnv.warnings,
      epistemicDebtCount: beforeCap.epistemicDebt.length,
      deltaWitness: beforeCap.meaningfulDelta.selectionWitness,
      payloadDigest: resumeBeforeEnv.payloadDigest,
    },
    anchorAfter: {
      sequence: afterCap.anchor.capsuleSequence,
      previousSequence: afterCap.previousAnchor.capsuleSequence,
      authorityRoot: afterCap.anchor.authorityRoot,
      token: anchorAfterToken,
      workspaceRevision: resumeAfterEnv.workspaceRevision,
      invalidations: invalidations.length,
      warnings: resumeAfterEnv.warnings,
      epistemicDebtCount: afterCap.epistemicDebt.length,
      deltaWitness: afterCap.meaningfulDelta.selectionWitness,
      deltaId: afterCap.meaningfulDelta.deltaId,
      deltaPriority: afterCap.meaningfulDelta.priority,
      payloadDigest: resumeAfterEnv.payloadDigest,
    },
    gateImport: {
      manifestDigest: gateImport.manifest_digest,
      verifiedSourceSha256: gateImport.verified_source_sha256,
      segments: Number(gateImport.segment_count),
      bytes: Number(gateImport.input_bytes),
      sequence: Number(gateImport.authority_sequence),
    },
    porchImport: {
      manifestDigest: porchImport.manifest_digest,
      verifiedSourceSha256: porchImport.verified_source_sha256,
      segments: Number(porchImport.segment_count),
      bytes: Number(porchImport.input_bytes),
      sequence: Number(porchImport.authority_sequence),
    },
    changedFields,
    invalidations,
    preservedItems,
    receipts: [
      { file: "gate-import.txt", label: "Gate import (anchor 3)" },
      { file: "open.json", label: "Session open (AOP-001)" },
      { file: "handoff.json", label: "Shared handoff (AOP-012)" },
      { file: "published-session.json", label: "Published session" },
      { file: "published-workspace.json", label: "Published workspace" },
      { file: "resume-before.json", label: "Agent 1 resume (anchor 3)" },
      { file: "porch-import.txt", label: "Porch import (anchor 6)" },
      { file: "resume-after.json", label: "Agent 2 resume (anchor 6)" },
      { file: "doctor-before.json", label: "Doctor before" },
      { file: "doctor-after.json", label: "Doctor after" },
      { file: "replay.json", label: "Exhibit manifest" },
    ],
  };
}

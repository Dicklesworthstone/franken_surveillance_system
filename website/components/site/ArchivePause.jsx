"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import styles from "./ArchivePause.module.css";

const BASE = "/watch/archive-pause/";

const shortDigest = (digest) => (digest ? `${digest.slice(0, 19)}...` : "absent");

function RootLastDiagram({ replay, stage }) {
  const { roots } = replay;
  const isBaseline = stage.id === "baseline";
  const isPaused = stage.id === "paused";
  const isPublished2 = stage.id === "resumed" || stage.id === "retried";

  // 16 spool object slots for Root 1 (always verified & referenced) and 16 slots for Root 2
  // (15 child objects + 1 manifest object).
  const root1Slots = Array.from({ length: 16 }, (_, i) => i);
  const root2Slots = Array.from({ length: 16 }, (_, i) => i);

  return (
    <div className={styles.diagramWrap}>
      <svg
        className={styles.diagramSvg}
        viewBox="0 0 760 340"
        role="img"
        aria-label={`Root-last archive state diagram at stage ${stage.label}`}
      >
        <defs>
          <marker
            id="archive-arrow-ok"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="5.5"
            markerHeight="5.5"
            orient="auto"
          >
            <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#6ee7e0" />
          </marker>
          <marker
            id="archive-arrow-warn"
            viewBox="0 0 10 10"
            refX="8"
            refY="5"
            markerWidth="5.5"
            markerHeight="5.5"
            orient="auto"
          >
            <path d="M 0 1.5 L 9 5 L 0 8.5 z" fill="#ffb454" />
          </marker>
        </defs>

        {/* Left column: Visible roots & ledger authority */}
        <rect
          x="14"
          y="16"
          width="268"
          height="308"
          rx="12"
          fill="#090e17"
          stroke="rgba(255,255,255,0.14)"
          strokeWidth="1.2"
        />
        <text x="28" y="38" fill="#cbd5e1" fontSize="11" fontFamily="var(--mono)" fontWeight="700">
          VISIBLE ROOTS + LEDGER
        </text>
        <text x="28" y="54" fill="#8b9ab0" fontSize="10" fontFamily="var(--mono)">
          objects/roots/ · ledger records: {stage.doctor.ledgerRecords}
        </text>

        {/* Root 1 card (always visible, verified, and readable mid-write!) */}
        <g data-diagram-root="root1">
          <rect
            x="26"
            y="72"
            width="244"
            height="98"
            rx="10"
            fill="rgba(110, 231, 224, 0.1)"
            stroke="#6ee7e0"
            strokeWidth="1.6"
          />
          <text x="38" y="93" fill="#ffffff" fontSize="12" fontWeight="700">
            Root 1 · Gate + Driveway
          </text>
          <text x="38" y="110" fill="#6ee7e0" fontSize="10.2" fontFamily="var(--mono)">
            VISIBLE · VERIFIED (rc=0)
          </text>
          <text x="38" y="128" fill="#cbd5e1" fontSize="9.8" fontFamily="var(--mono)">
            {shortDigest(roots.root1.rootDigest)}
          </text>
          <text x="38" y="146" fill="#8b9ab0" fontSize="9.6" fontFamily="var(--mono)">
            seq {roots.root1.authoritySequence} · 16 referenced objects
          </text>
          <text x="38" y="161" fill="#8b9ab0" fontSize="9.2" fontFamily="var(--mono)">
            old root stays intact mid-write
          </text>
        </g>

        {/* Root 2 card (absent in stages 1-2, published last in stages 3-4) */}
        <g data-diagram-root="root2">
          <rect
            x="26"
            y="188"
            width="244"
            height="120"
            rx="10"
            fill={
              isPublished2
                ? "rgba(110, 231, 224, 0.1)"
                : isPaused
                  ? "rgba(255, 180, 84, 0.08)"
                  : "rgba(255, 255, 255, 0.025)"
            }
            stroke={
              isPublished2
                ? "#6ee7e0"
                : isPaused
                  ? "#ffb454"
                  : "rgba(255, 255, 255, 0.22)"
            }
            strokeWidth="1.6"
            strokeDasharray={isPublished2 ? undefined : "6 4"}
          />
          <text x="38" y="210" fill="#ffffff" fontSize="12" fontWeight="700">
            Root 2 · Porch + Entry
          </text>
          <text
            x="38"
            y="228"
            fill={isPublished2 ? "#6ee7e0" : isPaused ? "#ffb454" : "#8b9ab0"}
            fontSize="10.2"
            fontFamily="var(--mono)"
          >
            {isPublished2
              ? stage.id === "retried"
                ? "IDEMPOTENT · SAME ROOT (rc=0)"
                : "AUDITED · PUBLISHED LAST (rc=0)"
              : isPaused
                ? "NOT PUBLISHED · REFUSED (rc=1)"
                : "NOT STARTED YET"}
          </text>
          <text x="38" y="246" fill="#cbd5e1" fontSize="9.8" fontFamily="var(--mono)">
            {isPublished2 ? shortDigest(roots.root2.rootDigest) : "no root file in objects/roots/"}
          </text>
          <text x="38" y="264" fill="#8b9ab0" fontSize="9.6" fontFamily="var(--mono)">
            {isPublished2
              ? `seq ${roots.root2.authoritySequence} · 16 referenced objects`
              : isPaused
                ? "1 of 15 children staged; no manifest"
                : "waiting for second clip import"}
          </text>
          <text x="38" y="282" fill="#8b9ab0" fontSize="9.2" fontFamily="var(--mono)">
            {isPublished2
              ? stage.id === "retried"
                ? "duplicate retry emits 0 new roots"
                : "adopted staged child; 0 unreferenced"
              : isPaused
                ? "incomplete set cannot expose root"
                : "archive clean (0 unreferenced)"}
          </text>
        </g>

        {/* Arrows from visible roots into content-addressed spool */}
        <path
          d="M 270 120 C 296 120, 302 112, 326 112"
          fill="none"
          stroke="#6ee7e0"
          strokeWidth="2"
          markerEnd="url(#archive-arrow-ok)"
        />
        {isPublished2 ? (
          <path
            d="M 270 248 C 296 248, 302 244, 326 244"
            fill="none"
            stroke="#6ee7e0"
            strokeWidth="2"
            markerEnd="url(#archive-arrow-ok)"
          />
        ) : isPaused ? (
          <path
            d="M 270 248 C 296 248, 302 244, 326 244"
            fill="none"
            stroke="#ffb454"
            strokeWidth="1.6"
            strokeDasharray="4 4"
            opacity="0.7"
          />
        ) : null}

        {/* Right column: Content-addressed spool */}
        <rect
          x="328"
          y="16"
          width="418"
          height="308"
          rx="12"
          fill="#090e17"
          stroke="rgba(255,255,255,0.14)"
          strokeWidth="1.2"
        />
        <text x="344" y="38" fill="#cbd5e1" fontSize="11" fontFamily="var(--mono)" fontWeight="700">
          CONTENT-ADDRESSED SPOOL (objects/spool/objects/)
        </text>
        <text x="344" y="54" fill="#8b9ab0" fontSize="10" fontFamily="var(--mono)">
          admitted: {stage.doctor.admittedObjects} · unreferenced: {stage.doctor.unreferencedCount} · broken roots: {stage.doctor.brokenRoots}
        </text>

        {/* Root 1 object bank (16 verified referenced tiles) */}
        <text x="344" y="78" fill="#6ee7e0" fontSize="10" fontFamily="var(--mono)">
          Root 1 object set (15 children + 1 manifest · all reachable)
        </text>
        {root1Slots.map((idx) => {
          const col = idx % 8;
          const row = Math.floor(idx / 8);
          const x = 344 + col * 48;
          const y = 88 + row * 36;
          const isManifest = idx === 15;
          return (
            <g key={`r1-${idx}`}>
              <rect
                x={x}
                y={y}
                width="42"
                height="28"
                rx="5"
                fill={isManifest ? "rgba(110, 231, 224, 0.28)" : "rgba(110, 231, 224, 0.14)"}
                stroke="#6ee7e0"
                strokeWidth="1.2"
              />
              <text
                x={x + 21}
                y={y + 18}
                textAnchor="middle"
                fill="#ffffff"
                fontSize="9.5"
                fontFamily="var(--mono)"
              >
                {isManifest ? "M1" : `C${idx + 1}`}
              </text>
            </g>
          );
        })}

        {/* Divider */}
        <line x1="344" y1="172" x2="730" y2="172" stroke="rgba(255,255,255,0.12)" />

        {/* Root 2 object bank (0 in baseline, 1 unreferenced child in paused, 16 referenced in resumed/retried) */}
        <text
          x="344"
          y="192"
          fill={isPublished2 ? "#6ee7e0" : isPaused ? "#ffb454" : "#8b9ab0"}
          fontSize="10"
          fontFamily="var(--mono)"
        >
          {isPublished2
            ? "Root 2 object set (15 children + 1 manifest · all reachable)"
            : isPaused
              ? "Root 2 paused: 1 child staged, 14 children + M2 absent"
              : "Root 2 object set (not written yet)"}
        </text>
        {root2Slots.map((idx) => {
          const col = idx % 8;
          const row = Math.floor(idx / 8);
          const x = 344 + col * 48;
          const y = 202 + row * 36;
          const isManifest = idx === 15;
          const isFirstChild = idx === 0;
          const filled = isPublished2 || (isPaused && isFirstChild);
          const isUnreferenced = isPaused && isFirstChild;
          return (
            <g key={`r2-${idx}`}>
              <rect
                x={x}
                y={y}
                width="42"
                height="28"
                rx="5"
                fill={
                  isUnreferenced
                    ? "rgba(255, 180, 84, 0.26)"
                    : filled
                      ? isManifest
                        ? "rgba(110, 231, 224, 0.28)"
                        : "rgba(110, 231, 224, 0.14)"
                      : "rgba(255, 255, 255, 0.02)"
                }
                stroke={
                  isUnreferenced
                    ? "#ffb454"
                    : filled
                      ? "#6ee7e0"
                      : "rgba(255, 255, 255, 0.18)"
                }
                strokeWidth={isUnreferenced ? "2" : "1.2"}
                strokeDasharray={filled ? undefined : "3 3"}
              />
              <text
                x={x + 21}
                y={y + 18}
                textAnchor="middle"
                fill={filled ? "#ffffff" : "#64748b"}
                fontSize="9.5"
                fontFamily="var(--mono)"
              >
                {isManifest ? "M2" : `C${idx + 1}`}
              </text>
            </g>
          );
        })}

        {/* Status note along bottom of spool panel */}
        <text
          x="344"
          y="295"
          fill={isPaused ? "#ffd599" : "#8b9ab0"}
          fontSize="9.5"
          fontFamily="var(--mono)"
        >
          {isPaused
            ? `Unreferenced C1: ${shortDigest(roots.root2.firstChildDigest)} (${roots.root2.firstChildBytes.toLocaleString("en-US")} B)`
            : isPublished2
              ? `C1 (${shortDigest(roots.root2.firstChildDigest)}) reused as AlreadyPresent`
              : isBaseline
                ? "All 16 objects are reachable from Root 1; 0 unreferenced bytes"
                : ""}
        </text>
        <text x="344" y="311" fill="#8b9ab0" fontSize="9.2" fontFamily="var(--mono)">
          Rule: children stage and verify first; root publishes last.
        </text>
      </svg>
    </div>
  );
}

export default function ArchivePause({ replay }) {
  // Default directly to Step 2 ("paused") so visitors immediately see the mid-write cut point!
  const [stageId, setStageId] = useState("paused");
  const activeStage =
    replay.stages.find((s) => s.id === stageId) ?? replay.stages[1];
  const stageIndex = replay.stages.findIndex((s) => s.id === activeStage.id);
  const nextStage = replay.stages[(stageIndex + 1) % replay.stages.length];

  const isHealthy = activeStage.doctor.verdict === "healthy";

  return (
    <section
      id="archive-pause"
      className="section"
      data-archive-pause-digest={replay.digest}
      data-stage-id={activeStage.id}
      data-doctor-verdict={activeStage.doctor.verdict}
      data-visible-roots={String(activeStage.doctor.visibleRoots)}
      data-unreferenced-objects={String(activeStage.doctor.unreferencedCount)}
      data-old-root-readable={String(activeStage.verifyRoot1.readable)}
      data-new-root-readable={
        activeStage.verifyRoot2 ? String(activeStage.verifyRoot2.readable) : "not_started"
      }
      aria-labelledby="archive-pause-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("archive-pause")}</span>
              <i aria-hidden="true" />
              <span className="micro">Root-last publication under interruption</span>
            </p>
            <h3 className="display-3" id="archive-pause-title">
              <Lit text="Pause an [archive publication]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              A crash halfway through writing a recording must never corrupt what was already saved
              or expose half a clip as real evidence. Here a disposable Juniper House archive first
              commits Root 1 (Gate and Driveway frames), then stops right after staging the very
              first child object of Root 2 (Porch and Entry frames).
            </p>
            <p className="prose">
              Mid-write, native <code>fss-file verify</code> still reads and verifies Root 1
              cleanly, while <code>fss doctor</code> flags the single unreferenced child object and
              reports zero broken roots. Resuming reuses that staged child and publishes one audited
              Root 2; retrying again is a no-op with zero duplicate roots.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow="Disposable archive · native fss-file, fss doctor, fss query, and fss-lab crash-matrix"
            title="Stop after the first child object, verify the old root mid-write, then resume."
            badge={<Badge kind="measured">Native archive receipts</Badge>}
            note="Disposable archive verified at every step; crash-matrix cut points use in-process fault injection rather than power loss."
          >
            <div className={styles.controlBar}>
              <div className={styles.stepGroup} role="group" aria-label="Select publication stage">
                {replay.stages.map((stage) => (
                  <button
                    key={stage.id}
                    type="button"
                    aria-pressed={stage.id === activeStage.id}
                    onClick={() => setStageId(stage.id)}
                  >
                    {stage.shortLabel}
                  </button>
                ))}
              </div>

              <button
                type="button"
                className={styles.advanceBtn}
                onClick={() => setStageId(nextStage.id)}
              >
                {activeStage.id === "baseline"
                  ? "Pause after 1st child"
                  : activeStage.id === "paused"
                    ? "Resume publication"
                    : activeStage.id === "resumed"
                      ? "Test duplicate retry"
                      : "Reset to Root 1"}
              </button>
            </div>

            <div className={styles.workspace}>
              <div className={styles.diagramPanel}>
                <div className={styles.hud}>
                  <span
                    className={isHealthy ? styles.hudHealthy : styles.hudAttention}
                    data-doctor-banner
                  >
                    {`fss doctor: ${activeStage.doctor.verdict} (exit ${activeStage.doctorExitCode})`}
                  </span>
                  <span className={styles.hudMeta}>
                    {`Step ${activeStage.step} of ${replay.stages.length} · ${activeStage.label}`}
                  </span>
                </div>

                <RootLastDiagram replay={replay} stage={activeStage} />

                <p className={styles.stageNarrative}>
                  <strong>{activeStage.headline}</strong> {activeStage.explanation}
                </p>
              </div>

              <aside className={styles.readoutPanel} aria-live="polite">
                <p className={styles.readoutKicker}>Live native reader checks</p>

                <div className={styles.probeCards}>
                  <div className={styles.probeCard} data-probe="root1">
                    <div className={styles.probeHead}>
                      <strong>Old Root 1 (fss-file verify)</strong>
                      <span className={styles.badgeOk}>READABLE · rc=0</span>
                    </div>
                    <p>
                      Root: <code>{shortDigest(activeStage.verifyRoot1.rootDigest)}</code>
                    </p>
                    <p>Reconstructs and checks every byte of Gate + Driveway even mid-write.</p>
                  </div>

                  <div className={styles.probeCard} data-probe="root2">
                    <div className={styles.probeHead}>
                      <strong>New Root 2 (fss-file verify)</strong>
                      <span
                        className={
                          activeStage.verifyRoot2?.readable
                            ? styles.badgeOk
                            : activeStage.id === "paused"
                              ? styles.badgeWarn
                              : styles.badgeMuted
                        }
                      >
                        {activeStage.verifyRoot2?.readable
                          ? "AUDITED · rc=0"
                          : activeStage.id === "paused"
                            ? "REFUSED · rc=1"
                            : "ABSENT"}
                      </span>
                    </div>
                    {activeStage.verifyRoot2?.readable ? (
                      <>
                        <p>
                          Root: <code>{shortDigest(activeStage.verifyRoot2.rootDigest)}</code>
                        </p>
                        <p>
                          Operation: <code>{activeStage.importOperation}</code> (ledger seq{" "}
                          {activeStage.authoritySequence}).
                        </p>
                      </>
                    ) : activeStage.id === "paused" ? (
                      <>
                        <p className={styles.errorText}>
                          <code>{activeStage.verifyRoot2.errorLine}</code>
                        </p>
                        <p>One staged child object cannot form a visible or queryable root.</p>
                      </>
                    ) : (
                      <p>Not started yet. Click Pause after 1st child to stage one object.</p>
                    )}
                  </div>
                </div>

                <dl className={styles.metrics}>
                  <div>
                    <dt>Visible roots / ledgered roots</dt>
                    <dd>
                      {activeStage.doctor.visibleRoots} / {activeStage.doctor.ledgeredRoots}
                    </dd>
                  </div>
                  <div>
                    <dt>Admitted spool objects</dt>
                    <dd>{activeStage.doctor.admittedObjects}</dd>
                  </div>
                  <div>
                    <dt>Unreferenced spool objects</dt>
                    <dd className={activeStage.doctor.unreferencedCount > 0 ? styles.warnVal : styles.goodVal}>
                      {activeStage.doctor.unreferencedCount}
                    </dd>
                  </div>
                  <div>
                    <dt>Broken roots / orphaned temps</dt>
                    <dd className={styles.goodVal}>
                      {activeStage.doctor.brokenRoots} / {activeStage.doctor.orphanedRootTemps}
                    </dd>
                  </div>
                  <div>
                    <dt>Visible handles (fss query footage)</dt>
                    <dd>{activeStage.queryHandleCount}</dd>
                  </div>
                  <div>
                    <dt>Authority ledger records</dt>
                    <dd>{activeStage.doctor.ledgerRecords}</dd>
                  </div>
                </dl>
              </aside>
            </div>

            <div className={styles.tableCard}>
              <div className={styles.tableHead}>
                <h4>Native fss-lab crash-matrix cut points on event-root publication</h4>
                <span>{`Scenario: ${replay.crashMatrix.scenario} · verdict: ${replay.crashMatrix.verdict}`}</span>
              </div>
              <div className={styles.tableWrap}>
                <table className={styles.cutTable}>
                  <thead>
                    <tr>
                      <th>Cut point</th>
                      <th>Observed class</th>
                      <th>Unreferenced</th>
                      <th>Broken roots</th>
                      <th>Operator action</th>
                      <th>Rerun</th>
                      <th>Duplicates</th>
                    </tr>
                  </thead>
                  <tbody>
                    {replay.crashMatrix.rows.map((row) => (
                      <tr key={row.fault} data-cut-point={row.fault}>
                        <td>
                          <code>{row.fault}</code>
                        </td>
                        <td>
                          <code>{row.observed_class}</code>
                        </td>
                        <td>{row.unreferenced_objects}</td>
                        <td className={styles.goodVal}>{row.broken_roots}</td>
                        <td>
                          {row.operator_actions.length
                            ? row.operator_actions.join(" ")
                            : "rerun producing command"}
                        </td>
                        <td className={styles.goodVal}>{row.rerun}</td>
                        <td className={styles.goodVal}>{row.duplicate_effects}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <details className={styles.proofDrawer}>
              <summary>Inspect native doctor, verify, query, import, and crash-matrix receipts</summary>
              <p>
                Every receipt below is the verbatim JSON output produced against the disposable
                Juniper House archive and checked against its SHA-256 digest during static export.
              </p>
              <ul>
                <li>
                  <strong>Stage 1 (Root 1 committed)</strong> ·{" "}
                  <a href={BASE + "root1-import.json"}>Import receipt</a> ·{" "}
                  <a href={BASE + "stage-1-doctor.json"}>fss doctor</a> ·{" "}
                  <a href={BASE + "stage-1-verify-root1.json"}>Root 1 verify</a> ·{" "}
                  <a href={BASE + "stage-1-query.json"}>fss query footage</a>
                </li>
                <li>
                  <strong>Stage 2 (Paused after 1st child)</strong> ·{" "}
                  <a href={BASE + "stage-2-doctor.json"}>fss doctor (1 unreferenced)</a> ·{" "}
                  <a href={BASE + "stage-2-verify-root1.json"}>Old Root 1 verify (pass)</a> ·{" "}
                  <a href={BASE + "stage-2-verify-root2.json"}>Incomplete Root 2 verify (refused)</a> ·{" "}
                  <a href={BASE + "stage-2-query.json"}>fss query footage</a>
                </li>
                <li>
                  <strong>Stage 3 &amp; 4 (Resumed &amp; idempotent retry)</strong> ·{" "}
                  <a href={BASE + "root2-import.json"}>Resumed import</a> ·{" "}
                  <a href={BASE + "root2-retry.json"}>Duplicate retry</a> ·{" "}
                  <a href={BASE + "stage-3-doctor.json"}>Stage 3 doctor</a> ·{" "}
                  <a href={BASE + "stage-4-doctor.json"}>Stage 4 doctor</a>
                </li>
                <li>
                  <strong>Event-root cut points &amp; manifest</strong> ·{" "}
                  <a href={BASE + "crash-matrix-publish.json"}>fss-lab crash-matrix rows</a> ·{" "}
                  <a href={BASE + "summary.json"}>Archive stage summary</a> ·{" "}
                  <a href={BASE + "replay.json"}>Pinned replay manifest</a>
                </li>
              </ul>
            </details>
          </Figure>
        </div>
      </div>
    </section>
  );
}

"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import styles from "./HandoffChange.module.css";

const base = "/watch/handoff-change/";

const KIND_LABELS = {
  assumption: "Assumption",
  affordance: "Next action",
  claim: "Changed fact",
};

const shortHash = (value, chars = 14) =>
  typeof value === "string" && value.startsWith("sha256:")
    ? `sha256:${value.slice(7, 7 + chars)}`
    : String(value);

export default function HandoffChange({ replay }) {
  const [view, setView] = useState("diff");

  const steps = [
    {
      num: "01",
      title: "Gate import",
      meta: `Anchor ${replay.gateImport.sequence}`,
      active: true,
    },
    {
      num: "02",
      title: "Shared handoff",
      meta: replay.handoffId.slice(0, 18),
      active: true,
    },
    {
      num: "03",
      title: "Agent 1 resumes",
      meta: `Rev ${replay.anchorBefore.workspaceRevision} · 0 invalidated`,
      active: view === "diff" || view === "before",
    },
    {
      num: "04",
      title: "Porch import added",
      meta: `Anchor ${replay.porchImport.sequence}`,
      active: view === "diff" || view === "after",
    },
    {
      num: "05",
      title: "Agent 2 resumes",
      meta: `Rev ${replay.anchorAfter.workspaceRevision} · ${replay.anchorAfter.invalidations} invalidated`,
      active: view === "diff" || view === "after",
    },
  ];

  return (
    <section
      id="handoff-change"
      className="section"
      data-handoff-digest={replay.digest}
      aria-labelledby="handoff-change-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("handoff-change")}</span>
              <i aria-hidden="true" />
              <span className="micro">Returning to a case</span>
            </p>
            <h3 className="display-3" id="handoff-change-title">
              <Lit text="Return to a [changed case]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Two agents receive the exact same written handoff from the gate watch. Agent 1 resumes immediately at
              anchor {replay.anchorBefore.sequence}. Before Agent 2 arrives, one authorized porch recording commits at
              anchor {replay.anchorAfter.sequence}. Native resume keeps what still holds and marks every assumption and
              next action that needs a fresh read.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow="Same handoff, two anchors"
            title={`Anchor ${replay.anchorBefore.sequence} vs anchor ${replay.anchorAfter.sequence} across one shared handoff.`}
            badge={<Badge kind="measured">Native fss session resume receipts</Badge>}
            note="Both resumes ran through the native fss binary without mutating the authority ledger."
          >
            <ol className={styles.timeline} aria-label="Sequence of events">
              {steps.map((step) => (
                <li
                  key={step.num}
                  className={step.active ? styles.stepActive : styles.stepMuted}
                >
                  <span className={styles.stepNum}>{step.num}</span>
                  <strong>{step.title}</strong>
                  <small>{step.meta}</small>
                </li>
              ))}
            </ol>

            <div className={styles.switcher} role="group" aria-label="Handoff resume view">
              {[
                ["diff", "Changed fields only"],
                ["before", `Agent 1: anchor ${replay.anchorBefore.sequence}`],
                ["after", `Agent 2: anchor ${replay.anchorAfter.sequence}`],
              ].map(([id, label]) => (
                <button
                  key={id}
                  type="button"
                  aria-pressed={view === id}
                  onClick={() => setView(id)}
                >
                  {label}
                </button>
              ))}
            </div>

            {view === "diff" && (
              <div className={styles.panel} data-panel="changed-fields">
                <div className={styles.diffHeader}>
                  <div>
                    <h4>Only fields that changed between the two native resumes</h4>
                    <p>
                      Shared handoff <code>{replay.handoffId}</code> stays pinned to anchor{" "}
                      <code>{replay.anchorBefore.sequence}</code>. Every unchanged mission, session, and custody field
                      is held out of this diff below under &ldquo;Remains usable&rdquo;.
                    </p>
                  </div>
                </div>

                <div className={styles.diffList} role="table" aria-label="Changed resume fields">
                  <div className={styles.diffHead} role="row">
                    <span role="columnheader">Changed field</span>
                    <span role="columnheader">Agent 1 (anchor {replay.anchorBefore.sequence})</span>
                    <span role="columnheader">Agent 2 (anchor {replay.anchorAfter.sequence})</span>
                    <span role="columnheader">Proof</span>
                  </div>
                  {replay.changedFields.map((row) => (
                    <div key={row.path} className={styles.diffRow} role="row" data-changed-field={row.path}>
                      <div className={styles.diffCell} role="cell">
                        <strong>{row.field}</strong>
                        <code className={styles.path}>{row.path}</code>
                        <p className={styles.why}>{row.why}</p>
                      </div>
                      <div className={styles.diffCell} role="cell" data-col="before">
                        <span className={styles.mobileLabel}>Agent 1 (anchor {replay.anchorBefore.sequence})</span>
                        <span className={styles.monoVal}>{row.before}</span>
                      </div>
                      <div className={styles.diffCell} role="cell" data-col="after">
                        <span className={styles.mobileLabel}>Agent 2 (anchor {replay.anchorAfter.sequence})</span>
                        <span className={styles.monoValChanged}>{row.after}</span>
                      </div>
                      <div className={styles.diffCell} role="cell" data-col="proof">
                        <span className={styles.mobileLabel}>Proof</span>
                        <a href={base + row.proofFile} className={styles.proofLink}>
                          {row.proofLabel}
                        </a>
                      </div>
                    </div>
                  ))}
                </div>

                <div className={styles.split} data-panel="usability-split">
                  <div className={styles.columnUsable} data-column="usable">
                    <div className={styles.colHead}>
                      <h4>Remains usable</h4>
                      <span>{replay.preservedItems.length} preserved</span>
                    </div>
                    <ul>
                      {replay.preservedItems.map((item) => (
                        <li key={item.label}>
                          <strong>{item.label}</strong>
                          <code className={styles.itemValue}>{item.value}</code>
                          <p>{item.detail}</p>
                          <a href={base + item.proofFile} className={styles.proofLink}>
                            {item.proofLabel}
                          </a>
                        </li>
                      ))}
                    </ul>
                  </div>

                  <div className={styles.columnInvalidated} data-column="invalidated">
                    <div className={styles.colHead}>
                      <h4>Invalidated: needs a fresh read</h4>
                      <span>{replay.invalidations.length} flagged by native resume</span>
                    </div>
                    <ul>
                      {replay.invalidations.map((item) => (
                        <li key={item.raw} data-invalidation-kind={item.kind} data-invalidation-id={item.id}>
                          <div className={styles.invMeta}>
                            <span className={styles.invTag}>{KIND_LABELS[item.kind]}</span>
                            <code>{item.id}</code>
                          </div>
                          <p className={styles.invStatement}>{item.statement}</p>
                          <p className={styles.invAction}>{item.actionNeeded}</p>
                          <div className={styles.invLinks}>
                            <a href={base + "resume-after.json"} className={styles.proofLink}>
                              Agent 2 resume proof
                            </a>
                            {item.kind === "claim" ? (
                              <a href={base + "porch-import.txt"} className={styles.proofLink}>
                                Porch import proof
                              </a>
                            ) : (
                              <a href={base + "handoff.json"} className={styles.proofLink}>
                                Original handoff binding
                              </a>
                            )}
                          </div>
                        </li>
                      ))}
                    </ul>
                  </div>
                </div>
              </div>
            )}

            {view === "before" && (
              <div className={styles.panel} data-panel="agent-before">
                <div className={styles.summaryGrid}>
                  <div className={styles.metricCard}>
                    <span>Committed anchor</span>
                    <strong>Sequence {replay.anchorBefore.sequence}</strong>
                    <small>{shortHash(replay.anchorBefore.authorityRoot)}</small>
                  </div>
                  <div className={styles.metricCard}>
                    <span>Workspace revision</span>
                    <strong>Revision {replay.anchorBefore.workspaceRevision}</strong>
                    <small>No rebase needed</small>
                  </div>
                  <div className={styles.metricCard}>
                    <span>Invalidated items</span>
                    <strong>{replay.anchorBefore.invalidations}</strong>
                    <small>All assumptions and actions hold</small>
                  </div>
                  <div className={styles.metricCard}>
                    <span>Open epistemic debt</span>
                    <strong>{replay.anchorBefore.epistemicDebtCount}</strong>
                    <small>Uncertified coverage remains explicit</small>
                  </div>
                </div>
                <p className={styles.panelProse}>
                  Agent 1 resumed <code>{replay.handoffId}</code> before the porch camera committed. Because{" "}
                  <code>previousAnchor</code> equals <code>anchor</code> at sequence {replay.anchorBefore.sequence},
                  the native runtime returned zero invalidations, zero warnings, and zero changed cells.
                </p>
                <div className={styles.proofBar}>
                  <a href={base + "resume-before.json"} className={styles.proofLink}>
                    Inspect Agent 1 resume JSON ({shortHash(replay.anchorBefore.payloadDigest, 12)})
                  </a>
                  <a href={base + "handoff.json"} className={styles.proofLink}>
                    Inspect shared handoff capsule
                  </a>
                  <a href={base + "gate-import.txt"} className={styles.proofLink}>
                    Inspect gate import receipt
                  </a>
                </div>
              </div>
            )}

            {view === "after" && (
              <div className={styles.panel} data-panel="agent-after">
                <div className={styles.summaryGrid}>
                  <div className={styles.metricCardWarn}>
                    <span>Committed anchor moved</span>
                    <strong>
                      Sequence {replay.anchorAfter.previousSequence} to {replay.anchorAfter.sequence}
                    </strong>
                    <small>{shortHash(replay.anchorAfter.authorityRoot)}</small>
                  </div>
                  <div className={styles.metricCardWarn}>
                    <span>Workspace revision</span>
                    <strong>Revision {replay.anchorAfter.workspaceRevision}</strong>
                    <small>Rebased once onto head</small>
                  </div>
                  <div className={styles.metricCardWarn}>
                    <span>Invalidated items</span>
                    <strong>{replay.anchorAfter.invalidations}</strong>
                    <small>Re-derive next actions at head</small>
                  </div>
                  <div className={styles.metricCardWarn}>
                    <span>Delta priority</span>
                    <strong>{replay.anchorAfter.deltaPriority}</strong>
                    <small>{shortHash(replay.anchorAfter.deltaWitness, 12)}</small>
                  </div>
                </div>
                {replay.anchorAfter.warnings.length > 0 && (
                  <p className={styles.warningBox} role="note">
                    <strong>Native resume warning:</strong> {replay.anchorAfter.warnings[0]}
                  </p>
                )}
                <div className={styles.proofBar}>
                  <a href={base + "resume-after.json"} className={styles.proofLink}>
                    Inspect Agent 2 resume JSON ({shortHash(replay.anchorAfter.payloadDigest, 12)})
                  </a>
                  <a href={base + "porch-import.txt"} className={styles.proofLink}>
                    Inspect new porch observation receipt
                  </a>
                  <a href={base + "handoff.json"} className={styles.proofLink}>
                    Inspect shared handoff capsule
                  </a>
                </div>
              </div>
            )}

            <details className={styles.receiptDrawer}>
              <summary>Inspect all {replay.receipts.length} native receipts</summary>
              <p>
                Every JSON document below was emitted by the native{" "}
                <a href="https://github.com/Dicklesworthstone/franken_surveillance_system/blob/main/crates/fss-cli/src/session_cmd.rs">
                  fss session
                </a>{" "}
                command (backed by{" "}
                <a href="https://github.com/Dicklesworthstone/franken_surveillance_system/blob/main/crates/fss-reference/src/deployment_session.rs">
                  deployment_session.rs
                </a>
                ) over the published gate and porch films from this night take, then validated against the
                repository&rsquo;s Draft 2020-12 schemas and verified by SHA-256 at static export time.
              </p>
              <ul className={styles.receiptList}>
                {replay.receipts.map((item) => (
                  <li key={item.file}>
                    <a href={base + item.file}>{item.label}</a>
                  </li>
                ))}
              </ul>
            </details>
          </Figure>
        </div>
      </div>
    </section>
  );
}

"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import styles from "./InferenceBudget.module.css";

const base = "/watch/inference-budget/";

function fmtMacs(n) {
  if (n >= 1e9) return `${(n / 1e9).toFixed(3)} GMACs`;
  if (n >= 1e6) return `${(n / 1e6).toFixed(1)} MMACs`;
  return `${n.toLocaleString("en-US")} MACs`;
}

function fmtBytes(n) {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${n.toLocaleString("en-US")} B`;
}

function shortHash(value, chars = 14) {
  if (typeof value !== "string") return String(value);
  if (value.startsWith("sha256:")) return `sha256:${value.slice(7, 7 + chars)}`;
  return value;
}

const STATUS_LABELS = {
  inferred: "Inferred",
  newly_inferred: "Bought in budget 2",
  budget_skipped: "Budget skipped",
  cascade_skipped: "Cascade skipped",
};

export default function InferenceBudget({ replay }) {
  const [selectedBudget, setSelectedBudget] = useState(2);
  const run = selectedBudget === 1 ? replay.budget1 : replay.budget2;
  const firstSeg = replay.budget1.inferredSegments[0];
  const boughtSeg = replay.delta.newlyEvaluatedSegments[0];
  const frame1 = replay.evaluatedFrames[firstSeg];
  const frame2 = replay.evaluatedFrames[boughtSeg];
  const savedMacs =
    run.cascadeSkippedSegments.length * frame1.executedMacs;

  return (
    <section
      id="inference-budget"
      className="section"
      data-inference-budget-digest={replay.digest}
      aria-labelledby="inference-budget-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("inference-budget")}</span>
              <i aria-hidden="true" />
              <span className="micro">Detector cascade budget</span>
            </p>
            <h3 className="display-3" id="inference-budget-title">
              <Lit text="Buy a [second inference]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Cheap foreground tracking picks candidate frames first so the neural detector never burns compute on
              quiet video. Compare the exact same 12-frame porch clip run through pure-Rust YOLOX-Nano under a
              one-inference cap versus a two-inference cap: see the newly evaluated frame, the exact{" "}
              {replay.delta.additionalExecutedMacs.toLocaleString("en-US")} multiply-accumulates it charges, and what
              the second pass does and does not buy.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow={`${replay.detector.modelId} · segments ${replay.windowSegments[0]} to ${replay.windowSegments[1]}`}
            title="Same porch clip, two fixed inference budgets (1 vs 2 neural passes)."
            badge={<Badge kind="measured">Native YOLOX cascade</Badge>}
            note="Both watch reports ran on complete.mkv with models/yolox-nano/yolox_nano.fmpk; scores stay uncalibrated and single-sensor."
          >
            <div className={styles.toolbar} data-selected-budget={selectedBudget}>
              <div className={styles.switcher} role="group" aria-label="Detector inference budget">
                {[
                  [1, `Budget 1: 1 inference (${fmtMacs(replay.budget1.totalExecutedMacs)})`],
                  [2, `Budget 2: 2 inferences (${fmtMacs(replay.budget2.totalExecutedMacs)})`],
                ].map(([n, label]) => (
                  <button
                    key={n}
                    type="button"
                    aria-pressed={selectedBudget === n}
                    onClick={() => setSelectedBudget(n)}
                  >
                    {label}
                  </button>
                ))}
              </div>
              <span className={styles.deltaBadge} data-delta-macs={replay.delta.additionalExecutedMacs}>
                Delta: +{replay.delta.additionalInferences} frame (seg {boughtSeg}) · +
                {fmtMacs(replay.delta.additionalExecutedMacs)} ·{" "}
                {replay.delta.addedZeroDetections
                  ? "0 new detections"
                  : `+${replay.delta.additionalDetections} uncalibrated detection`}
              </span>
            </div>

            <div className={styles.metrics}>
              <div className={styles.metricCard}>
                <span>Charged neural operations</span>
                <strong>{run.totalExecutedMacs.toLocaleString("en-US")} MACs</strong>
                <small>
                  {fmtMacs(run.totalExecutedMacs)} across {run.inferenceCount} inferred frame
                  {run.inferenceCount === 1 ? "" : "s"}
                </small>
              </div>
              <div className={styles.metricCard}>
                <span>Newly evaluated in budget 2</span>
                <strong>Segment {boughtSeg} (+{frame2.seconds.toFixed(3)} s)</strong>
                <small>
                  +{replay.delta.additionalExecutedMacs.toLocaleString("en-US")} MACs charged (was{" "}
                  {frame2.budget1RefusalId})
                </small>
              </div>
              <div className={styles.metricCard}>
                <span>Cascade compute saved</span>
                <strong>{fmtMacs(savedMacs)} skipped</strong>
                <small>
                  {run.cascadeSkippedSegments.length} frames skipped by cheap stage · {run.budgetSkippedSegments.length}{" "}
                  still budget-capped
                </small>
              </div>
              <div className={styles.metricCard}>
                <span>Policy outcome</span>
                <strong>
                  {run.eventKind} · {run.eventState}
                </strong>
                <small>Same camera cannot corroborate itself; alert_authorized = false</small>
              </div>
            </div>

            <div className={styles.stripWrap}>
              <div className={styles.stripHead}>
                <h4>12-frame cascade disposition (segments {replay.windowSegments[0]} to {replay.windowSegments[1]})</h4>
                <span>
                  Viewing budget {selectedBudget}: {run.inferredSegments.length} inferred,{" "}
                  {run.budgetSkippedSegments.length} budget-skipped, {run.cascadeSkippedSegments.length} cascade-skipped
                </span>
              </div>
              <ol className={styles.strip} aria-label="Per-segment cascade budget status">
                {replay.timeline.map((slot) => {
                  const st = selectedBudget === 1 ? slot.state1 : slot.state2;
                  return (
                    <li
                      key={slot.segment}
                      className={styles[`cell_${st}`]}
                      data-segment={slot.segment}
                      data-disposition={st}
                    >
                      <strong>#{slot.segment}</strong>
                      <span>+{slot.seconds.toFixed(2)}s</span>
                      <small>{STATUS_LABELS[st]}</small>
                    </li>
                  );
                })}
              </ol>
            </div>

            <div className={styles.framePair}>
              <article className={styles.frameCard} data-frame-card={frame1.segment}>
                <div className={styles.frameHead}>
                  <div>
                    <span className={styles.frameTag}>Included in both budgets · zone entry</span>
                    <h4>
                      Segment {frame1.segment} (+{frame1.seconds.toFixed(3)} s)
                    </h4>
                  </div>
                  <span className={styles.pillOk}>Inferred</span>
                </div>
                <div className={styles.imgWrap}>
                  <img
                    loading="lazy"
                    src={base + frame1.jpgFile}
                    alt={`Porch frame segment ${frame1.segment} with native YOLOX-Nano box`}
                    width={replay.width}
                    height={replay.height}
                    className={styles.frameImg}
                  />
                  {frame1.topBoxPx && (
                    <svg
                      className={styles.boxOverlay}
                      viewBox={`0 0 ${replay.width} ${replay.height}`}
                      aria-hidden="true"
                    >
                      <rect
                        x={frame1.topBoxPx[0]}
                        y={frame1.topBoxPx[1]}
                        width={frame1.topBoxPx[2] - frame1.topBoxPx[0]}
                        height={frame1.topBoxPx[3] - frame1.topBoxPx[1]}
                      />
                    </svg>
                  )}
                </div>
                <dl className={styles.kvList}>
                  <div className={styles.kvRow}>
                    <dt>Charged operations</dt>
                    <dd>{frame1.executedMacs.toLocaleString("en-US")} MACs</dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Detector result (uncalibrated)</dt>
                    <dd>
                      {frame1.detections[0]
                        ? `${frame1.detections[0].label} score ${frame1.detections[0].score.toFixed(3)} · track IoU ${(
                            (frame1.budget2IouPpm ?? 0) / 1e6
                          ).toFixed(3)}`
                        : "0 detections above threshold"}
                    </dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Inference identity</dt>
                    <dd>{shortHash(frame1.inferenceIdentity, 16)}</dd>
                  </div>
                </dl>
              </article>

              <article
                className={selectedBudget === 2 ? styles.frameCardBought : styles.frameCardSkipped}
                data-frame-card={frame2.segment}
              >
                <div className={styles.frameHead}>
                  <div>
                    <span className={styles.frameTag}>Newly evaluated in budget 2 · following match</span>
                    <h4>
                      Segment {frame2.segment} (+{frame2.seconds.toFixed(3)} s)
                    </h4>
                  </div>
                  <span className={selectedBudget === 2 ? styles.pillOk : styles.pillWarn}>
                    {selectedBudget === 2 ? `Bought (+${fmtMacs(frame2.executedMacs)})` : "Budget skipped"}
                  </span>
                </div>
                <div className={styles.imgWrap}>
                  <img
                    loading="lazy"
                    src={base + frame2.jpgFile}
                    alt={`Porch frame segment ${frame2.segment} newly evaluated under budget 2`}
                    width={replay.width}
                    height={replay.height}
                    className={styles.frameImg}
                  />
                  {selectedBudget === 2 && frame2.topBoxPx && (
                    <svg
                      className={styles.boxOverlay}
                      viewBox={`0 0 ${replay.width} ${replay.height}`}
                      aria-hidden="true"
                    >
                      <rect
                        x={frame2.topBoxPx[0]}
                        y={frame2.topBoxPx[1]}
                        width={frame2.topBoxPx[2] - frame2.topBoxPx[0]}
                        height={frame2.topBoxPx[3] - frame2.topBoxPx[1]}
                      />
                    </svg>
                  )}
                  {selectedBudget === 1 && (
                    <div className={styles.skipBanner} data-banner="budget-skipped">
                      <strong>Skipped under budget 1</strong>
                      <span>{frame2.budget1RefusalId} · 0 MACs spent</span>
                    </div>
                  )}
                </div>
                <dl className={styles.kvList}>
                  <div className={styles.kvRow}>
                    <dt>Charged operations under budget {selectedBudget}</dt>
                    <dd>
                      {selectedBudget === 2
                        ? `${frame2.executedMacs.toLocaleString("en-US")} MACs (+${fmtMacs(frame2.executedMacs)})`
                        : `0 MACs (exhausted after segment ${firstSeg})`}
                    </dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Detector result under budget {selectedBudget}</dt>
                    <dd>
                      {selectedBudget === 1
                        ? `Not run (${frame2.budget1RefusalId})`
                        : frame2.detections[0]
                          ? `${frame2.detections[0].label} score ${frame2.detections[0].score.toFixed(3)} · track IoU ${(
                              (frame2.budget2IouPpm ?? 0) / 1e6
                            ).toFixed(3)} (still same-sensor, unclassified)`
                          : "0 detections added (charged operations still recorded)"}
                    </dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Inference identity</dt>
                    <dd>
                      {selectedBudget === 2 ? shortHash(frame2.inferenceIdentity, 16) : "None (not executed)"}
                    </dd>
                  </div>
                </dl>
              </article>
            </div>

            <div className={styles.proofBar}>
              <a href={base + replay.budget1.reportFile} className={styles.proofLink}>
                Download budget 1 native watch report ({fmtBytes(replay.budget1.reportBytes)})
              </a>
              <a href={base + replay.budget2.reportFile} className={styles.proofLink}>
                Download budget 2 native watch report ({fmtBytes(replay.budget2.reportBytes)})
              </a>
              <a href={base + "replay.json"} className={styles.proofLink}>
                Inspect SHA-256 manifest
              </a>
            </div>

            <details className={styles.receipts}>
              <summary>Inspect all two-budget watch &amp; frame receipts ({replay.receiptFiles.length} files)</summary>
              <p>
                Model package <code>{replay.detector.modelId}</code> (<code>{shortHash(replay.detector.packageSha256, 14)}</code>,{" "}
                {fmtBytes(replay.detector.packageBytes)}) ran inside pure-Rust <code>fss-event watch</code> with{" "}
                <code>--detector-frames-per-track {replay.detector.framesPerTrack}</code>. Even if the second budget
                adds zero detections, the native report still records every charged MAC and newly evaluated segment.
              </p>
              <ul>
                {replay.receiptFiles.map((file) => (
                  <li key={file.name}>
                    <a href={base + file.name} className={styles.proofLink}>
                      {file.name}
                    </a>
                    <span>· {fmtBytes(file.bytes)}</span>
                    <span>· {shortHash(file.sha256, 12)}</span>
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

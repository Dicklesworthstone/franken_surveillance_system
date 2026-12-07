"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import styles from "./DoorstepClocks.module.css";

const BASE = "/watch/doorstep-clocks/";
const shortHash = (h) => (typeof h === "string" && h.startsWith("sha256:") ? `sha256:${h.slice(7, 19)}` : String(h));

export default function DoorstepClocks({ replay }) {
  const defaultIdx = Math.max(0, replay.steps.findIndex((s) => s.id === "plus-250ms"));
  const [stepIdx, setStepIdx] = useState(defaultIdx);
  const active = replay.steps[stepIdx] ?? replay.steps[0];

  const gateRatio = Math.min(100, (active.worstCaseSeparationMs / 800) * 100);
  const gateThresholdPct = (replay.timeGateMs / 800) * 100;

  return (
    <section
      id="doorstep-clocks"
      className="section"
      data-doorstep-clocks-digest={replay.digest}
      data-clock-step-id={active.id}
      data-clock-offset-ms={String(active.offsetMs)}
      data-clock-verdict={active.verdict}
      data-arrival-matched={String(active.arrivalMatched)}
      data-candidate-count={String(active.candidateCount)}
      aria-labelledby="doorstep-clocks-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("doorstep-clocks")}</span>
              <i aria-hidden="true" />
              <span className="micro">Two clocks at the doorstep</span>
            </p>
            <h3 className="display-3" id="doorstep-clocks-title">
              <Lit text="Two [clocks] at the doorstep." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Hold the camera pixels byte for byte identical and leave the live {replay.timeGateMs} ms corroboration
              policy completely untouched. Only advance the driveway camera’s recorded capture clock across five
              explicit import generations. When the clock skew crosses the gate by just two milliseconds, the native
              corroborator stops linking the two sightings, proving how clock error mimics separate motion without
              changing a single pixel.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow={`Fixed policy (${replay.timeGateMs} ms time gate · ${replay.distanceGateMetres} m distance gate)`}
            title="Same doorstep pixels, five explicit capture-clock generations."
            badge={<Badge kind="measured">Native fss-event corroborate</Badge>}
            note={`Constant policy digest ${shortHash(replay.policyDigest)} across all ${replay.steps.length} runs.`}
          >
            <div className={styles.inner}>
            <div className={styles.stepBar} role="group" aria-label="Capture clock offset steps">
              {replay.steps.map((step, idx) => (
                <button
                  key={step.id}
                  type="button"
                  aria-pressed={idx === stepIdx}
                  className={step.insideGate ? styles.stepInside : styles.stepOutside}
                  onClick={() => setStepIdx(idx)}
                >
                  <strong>{step.offsetMs >= 0 ? `+${step.offsetMs} ms` : `${step.offsetMs} ms`}</strong>
                  <small>{step.insideGate ? "Inside gate" : "Outside gate"}</small>
                </button>
              ))}
            </div>

            <div className={styles.sliderRow}>
              <label htmlFor="doorstep-clock-slider">Step driveway capture clock:</label>
              <input
                id="doorstep-clock-slider"
                type="range"
                className="range"
                min="0"
                max={replay.steps.length - 1}
                step="1"
                value={stepIdx}
                aria-valuetext={`${active.label}, worst-case separation ${active.worstCaseSeparationMs} ms`}
                style={{ "--done": `${(stepIdx / Math.max(1, replay.steps.length - 1)) * 100}%` }}
                onChange={(e) => setStepIdx(Number(e.target.value))}
              />
              <output>{active.label}</output>
            </div>

            <div className={styles.gaugeCard}>
              <div className={styles.gaugeHeader}>
                <span
                  className={active.insideGate ? styles.verdictPass : styles.verdictMiss}
                  data-verdict-badge
                >
                  {active.insideGate
                    ? `ARRIVAL CORROBORATED INSIDE GATE (report candidates: ${active.candidateCount} · policy: ${active.policyAction})`
                    : `ARRIVAL OUTSIDE GATE (report candidates: ${active.candidateCount} · ${active.driveDisposition})`}
                </span>
                <span className={styles.sepReadout}>
                  Worst-case separation: <strong>{active.worstCaseSeparationMs.toFixed(0)} ms</strong> /{" "}
                  {replay.timeGateMs} ms gate
                </span>
              </div>

              <div className={styles.gaugeTrack} aria-hidden="true">
                <div
                  className={active.insideGate ? styles.gaugeFillPass : styles.gaugeFillMiss}
                  style={{ width: `${gateRatio}%` }}
                />
                <div className={styles.gateLine} style={{ left: `${gateThresholdPct}%` }}>
                  <span>{replay.timeGateMs} ms live gate</span>
                </div>
              </div>

              <dl className={styles.intervalGrid}>
                <div>
                  <dt>Porch sighting interval (seg 22)</dt>
                  <dd>
                    [{active.porchIntervalRelSec[0].toFixed(3)} s, {active.porchIntervalRelSec[1].toFixed(3)} s]
                  </dd>
                </div>
                <div>
                  <dt>Drive sighting interval (seg 23)</dt>
                  <dd>
                    [{active.driveIntervalRelSec[0].toFixed(3)} s, {active.driveIntervalRelSec[1].toFixed(3)} s]
                  </dd>
                </div>
                <div>
                  <dt>Ground distance (unchanged)</dt>
                  <dd>{active.groundDistanceMetres.toFixed(3)} m (gate {replay.distanceGateMetres.toFixed(1)} m)</dd>
                </div>
                <div>
                  <dt>Live policy digest (unchanged)</dt>
                  <dd>{shortHash(active.policyDigest)}</dd>
                </div>
              </dl>
            </div>

            <div className={styles.pixelStrip}>
              <div className={styles.camBox}>
                <div className={styles.camHead}>
                  <strong>Driveway camera (segment 23)</strong>
                  <span>Source bytes: {shortHash(active.driveSourceSha256)}</span>
                </div>
                <div className={styles.camBody}>
                  <img
                    src={BASE + replay.sources.drive.still}
                    alt="Driveway camera doorstep frame at segment 23"
                    width="160"
                    height="90"
                    loading="lazy"
                  />
                  <dl className={styles.genMeta}>
                    <div>
                      <dt>Import generation</dt>
                      <dd>{shortHash(active.driveImportIdentity)}</dd>
                    </div>
                    <div>
                      <dt>Clock offset</dt>
                      <dd>{active.offsetMs >= 0 ? `+${active.offsetMs} ms` : `${active.offsetMs} ms`}</dd>
                    </div>
                    <div>
                      <dt>Entry disposition</dt>
                      <dd>{active.driveDisposition}</dd>
                    </div>
                  </dl>
                </div>
              </div>

              <div className={styles.camBox}>
                <div className={styles.camHead}>
                  <strong>Porch camera (segment 22)</strong>
                  <span>Source bytes: {shortHash(active.porchSourceSha256)}</span>
                </div>
                <div className={styles.camBody}>
                  <img
                    src={BASE + replay.sources.porch.still}
                    alt="Porch camera doorstep frame at segment 22"
                    width="160"
                    height="90"
                    loading="lazy"
                  />
                  <dl className={styles.genMeta}>
                    <div>
                      <dt>Import generation</dt>
                      <dd>{shortHash(active.porchImportIdentity)}</dd>
                    </div>
                    <div>
                      <dt>Clock offset</dt>
                      <dd>0 ms (reference)</dd>
                    </div>
                    <div>
                      <dt>Entry disposition</dt>
                      <dd>{active.porchDisposition}</dd>
                    </div>
                  </dl>
                </div>
              </div>
            </div>

            <div className={styles.tableWrap}>
              <table className={styles.table}>
                <thead>
                  <tr>
                    <th>Clock step</th>
                    <th>Drive interval</th>
                    <th>Worst sep.</th>
                    <th>Drive import gen</th>
                    <th>Verdict</th>
                    <th>Report</th>
                  </tr>
                </thead>
                <tbody>
                  {replay.steps.map((s, idx) => (
                    <tr
                      key={s.id}
                      data-step-row={s.id}
                      className={idx === stepIdx ? styles.activeRow : undefined}
                    >
                      <td>{s.offsetMs >= 0 ? `+${s.offsetMs} ms` : `${s.offsetMs} ms`}</td>
                      <td>
                        [{s.driveIntervalRelSec[0].toFixed(3)}, {s.driveIntervalRelSec[1].toFixed(3)}] s
                      </td>
                      <td>{s.worstCaseSeparationMs.toFixed(0)} ms</td>
                      <td>
                        <code>{shortHash(s.driveImportIdentity)}</code>
                      </td>
                      <td>
                        <span className={s.insideGate ? styles.pillPass : styles.pillMiss}>
                          {s.insideGate
                            ? `Arrival matched (${s.candidateCount} total)`
                            : `Arrival split (${s.candidateCount} total)`}
                        </span>
                      </td>
                      <td>
                        <a href={BASE + s.pairReportFile}>JSON</a>
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>

            <details className={styles.drawer}>
              <summary>Inspect all pinned import receipts and native pair reports</summary>
              <p>
                Every step imported the exact same MJPEG bytes into a fresh deployment, advancing only{" "}
                <code>--capture-start-ns</code> while passing the exact same <code>fss-event corroborate</code>{" "}
                arguments (fixed <code>policy_digest</code> {shortHash(replay.policyDigest)}).
              </p>
              <ul>
                <li>
                  <strong>Shared porch import</strong> ·{" "}
                  <a href={BASE + "porch-import.txt"}>porch-import.txt</a> ·{" "}
                  <code>{shortHash(replay.steps[0].porchImportIdentity)}</code>
                </li>
                {replay.steps.map((s) => (
                  <li key={s.id}>
                    <strong>{s.label}</strong> ·{" "}
                    <a href={BASE + s.driveImportFile}>{s.driveImportFile}</a> ·{" "}
                    <a href={BASE + s.pairReportFile}>{s.pairReportFile}</a>
                  </li>
                ))}
                <li>
                  <strong>Manifest</strong> · <a href={BASE + "replay.json"}>replay.json</a>
                </li>
              </ul>
            </details>
            </div>
          </Figure>
        </div>
      </div>
    </section>
  );
}

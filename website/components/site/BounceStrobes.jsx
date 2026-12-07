"use client";

import { useRef, useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import styles from "./BounceStrobes.module.css";

const BASE = "/watch/bounce-strobes/";
const shortHash = (h) =>
  typeof h === "string" && h.startsWith("sha256:") ? `sha256:${h.slice(7, 19)}` : String(h);

export default function BounceStrobes({ replay }) {
  const [selectedIdx, setSelectedIdx] = useState(2); // Default to Pose 3 (Floor contact)
  const [plateMode, setPlateMode] = useState("chrono"); // "chrono" | "floor"
  const [showOverlay, setShowOverlay] = useState(true);
  const tabRefs = useRef([]);

  const active = replay.exposures[selectedIdx] ?? replay.exposures[0];
  const [plateW, plateH] = replay.plateSize;
  const [pairW, pairH] = replay.pairImageSize;
  const arcPoints = replay.arcWidePx.map(([x, y]) => `${x},${y}`).join(" ");
  const [contactX, contactY] = replay.physicsTimeline.contactWidePx;

  const selectAndFocus = (nextIdx) => {
    const clamped = ((nextIdx % replay.exposures.length) + replay.exposures.length) % replay.exposures.length;
    setSelectedIdx(clamped);
    tabRefs.current[clamped]?.focus();
  };

  const handlePoseKeyDown = (event, idx) => {
    if (event.key === "ArrowRight" || event.key === "ArrowDown") {
      event.preventDefault();
      selectAndFocus(idx + 1);
    } else if (event.key === "ArrowLeft" || event.key === "ArrowUp") {
      event.preventDefault();
      selectAndFocus(idx - 1);
    } else if (event.key === "Home") {
      event.preventDefault();
      selectAndFocus(0);
    } else if (event.key === "End") {
      event.preventDefault();
      selectAndFocus(replay.exposures.length - 1);
    }
  };

  return (
    <section
      id="bounce-strobes"
      className="section"
      data-bounce-strobes-digest={replay.digest}
      data-selected-pose-id={active.id}
      data-selected-frame={String(active.frame)}
      data-plate-mode={plateMode}
      aria-labelledby="bounce-strobes-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("bounce-strobes")}</span>
              <i aria-hidden="true" />
              <span className="micro">Chronophotograph of a pass</span>
            </p>
            <h3 className="display-3" id="bounce-strobes-title">
              <Lit text="Freeze a [bounce] into six poses." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Six articulated exposures from release to capture sit on one locked court camera without playing a video.
              The static courtyard floor is laid down once from a clean base plate and never composited repeatedly; only
              foreground player and basketball silhouettes are layered over it in linear light. Pick any pose with mouse
              or arrow keys to inspect its original Garden and Patio camera pair and compare film timestamps against the
              ballistic pass equations.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow={`${replay.lockedCamera.label} · 6 exposures at ${replay.fps} fps · single static floor plate`}
            title="Six poses from release (0.80 s) across floor contact (1.13 s) to capture (1.55 s)."
            badge={<Badge kind="measured">Single-floor chronophotograph</Badge>}
            note={`Static floor control delta: ${replay.floorSingleCompositeProof.maxAbsChannelDiffAcrossControls} RGB levels across ${replay.floorSingleCompositeProof.controlPatches.length} floor patches.`}
          >
            <div className={styles.inner}>
              <div className={styles.toolbar}>
                <div className={styles.modeGroup} role="group" aria-label="Plate display mode">
                  <button
                    type="button"
                    aria-pressed={plateMode === "chrono"}
                    onClick={() => setPlateMode("chrono")}
                  >
                    Chronophotograph (6 poses)
                  </button>
                  <button
                    type="button"
                    aria-pressed={plateMode === "floor"}
                    onClick={() => setPlateMode("floor")}
                  >
                    Static floor plate (1× base)
                  </button>
                  <button
                    type="button"
                    aria-pressed={showOverlay}
                    onClick={() => setShowOverlay((v) => !v)}
                  >
                    {showOverlay ? "Hide trajectory cues" : "Show trajectory cues"}
                  </button>
                </div>
                <span className={styles.floorBadge} data-floor-proof>
                  Floor composited: {replay.floorSingleCompositeProof.floorCompositeCount}× (0 px drift)
                </span>
              </div>

              <div className={styles.plateWrap}>
                <img
                  src={BASE + (plateMode === "chrono" ? replay.assets.chronophotograph : replay.assets.staticFloorPlate)}
                  alt={
                    plateMode === "chrono"
                      ? "Chronophotograph combining six articulated exposures of the Juniper Court bounce pass on one locked camera"
                      : "Clean static courtyard floor plate rendered once with players and ball removed"
                  }
                  width={plateW}
                  height={plateH}
                  loading="lazy"
                  decoding="async"
                  className={styles.plateImg}
                />

                {showOverlay && plateMode === "chrono" && (
                  <svg
                    className={styles.overlay}
                    viewBox={`0 0 ${plateW} ${plateH}`}
                    aria-hidden="true"
                  >
                    <polyline
                      points={arcPoints}
                      fill="none"
                      stroke="rgba(255, 224, 150, 0.72)"
                      strokeWidth="2.5"
                      strokeDasharray="6 5"
                    />
                    <circle
                      cx={contactX}
                      cy={contactY}
                      r="9"
                      fill="none"
                      stroke="#6ee7e0"
                      strokeWidth="2.5"
                    />
                    <text
                      x={contactX}
                      y={contactY + 38}
                      textAnchor="middle"
                      fill="#bdf7f2"
                      stroke="rgba(9, 13, 20, 0.88)"
                      strokeWidth="4"
                      paintOrder="stroke"
                      fontSize="16"
                      fontFamily="var(--mono)"
                    >
                      Floor contact {replay.physicsTimeline.firstContactSeconds.toFixed(3)} s
                    </text>
                    {replay.exposures.map((exp, idx) => {
                      const [bx, by] = exp.wideBallPx;
                      const isSel = idx === selectedIdx;
                      return (
                        <g key={exp.id}>
                          <circle
                            cx={bx}
                            cy={by}
                            r={isSel ? 22 : 14}
                            fill={isSel ? "rgba(255, 180, 84, 0.22)" : "rgba(9, 13, 20, 0.32)"}
                            stroke={isSel ? "#ffb454" : "rgba(255, 232, 184, 0.85)"}
                            strokeWidth={isSel ? 3.5 : 2}
                          />
                          <text
                            x={bx}
                            y={by - (isSel ? 29 : 21)}
                            textAnchor="middle"
                            fill={isSel ? "#ffd28a" : "#eef3f8"}
                            fontSize={isSel ? "18" : "15"}
                            fontWeight={isSel ? "700" : "600"}
                            fontFamily="var(--mono)"
                          >
                            {`#${exp.index} · f${exp.frame}`}
                          </text>
                        </g>
                      );
                    })}
                  </svg>
                )}

                {showOverlay && plateMode === "chrono" && (
                  <div className={styles.hotspotLayer}>
                    {replay.exposures.map((exp, idx) => {
                      const [bx, by] = exp.wideBallPx;
                      return (
                        <button
                          key={exp.id}
                          type="button"
                          className={idx === selectedIdx ? styles.hotspotActive : styles.hotspot}
                          style={{
                            left: `${(bx / plateW) * 100}%`,
                            top: `${(by / plateH) * 100}%`,
                          }}
                          aria-label={`Select pose ${exp.index}: ${exp.shortLabel} at frame ${exp.frame} (${exp.timeSeconds.toFixed(3)} s)`}
                          aria-pressed={idx === selectedIdx}
                          onClick={() => setSelectedIdx(idx)}
                          onKeyDown={(e) => handlePoseKeyDown(e, idx)}
                        >
                          <span>{exp.index}</span>
                        </button>
                      );
                    })}
                  </div>
                )}
              </div>

              <div
                className={styles.poseStrip}
                role="tablist"
                aria-label="Select one of the six bounce-pass exposures (use Left and Right arrow keys)"
              >
                {replay.exposures.map((exp, idx) => {
                  const selected = idx === selectedIdx;
                  return (
                    <button
                      key={exp.id}
                      ref={(el) => {
                        tabRefs.current[idx] = el;
                      }}
                      type="button"
                      role="tab"
                      id={`strobe-tab-${exp.id}`}
                      aria-selected={selected}
                      aria-controls="strobe-pair-panel"
                      tabIndex={selected ? 0 : -1}
                      data-pose-button={exp.id}
                      className={selected ? styles.poseBtnActive : styles.poseBtn}
                      onClick={() => setSelectedIdx(idx)}
                      onKeyDown={(e) => handlePoseKeyDown(e, idx)}
                    >
                      <span className={styles.poseNum}>Pose {exp.index} · f{exp.frame}</span>
                      <strong>{exp.shortLabel}</strong>
                      <small>
                        {exp.timeSeconds.toFixed(3)} s · {exp.contacts} {exp.contacts === 1 ? "bounce" : "bounces"}
                      </small>
                    </button>
                  );
                })}
              </div>

              <div
                id="strobe-pair-panel"
                role="tabpanel"
                aria-labelledby={`strobe-tab-${active.id}`}
                className={styles.detailPanel}
                data-active-pair-panel
              >
                <div className={styles.detailHead}>
                  <div>
                    <p className={styles.detailKicker}>
                      Original camera pair · Pose {active.index} of {replay.exposures.length} · Frame {active.frame}
                    </p>
                    <h4>
                      {active.shortLabel}: {active.cue}
                    </h4>
                  </div>
                  <span className={styles.phasePill}>{active.phase}</span>
                </div>

                <dl className={styles.metrics}>
                  <div>
                    <dt>Film timestamp (frame / 24)</dt>
                    <dd>
                      {active.timeSeconds.toFixed(4)} s (Garden / Patio PTS {active.pair.garden.filmPtsSeconds.toFixed(4)} s)
                    </dd>
                  </div>
                  <div>
                    <dt>Since release (0.800 s)</dt>
                    <dd>
                      {active.sinceReleaseSeconds >= 0
                        ? `+${active.sinceReleaseSeconds.toFixed(3)} s`
                        : `${active.sinceReleaseSeconds.toFixed(3)} s`}
                    </dd>
                  </div>
                  <div>
                    <dt>Ball coordinates (pass.js)</dt>
                    <dd>
                      x = {active.ballMetres[0].toFixed(3)} m, y = {active.ballMetres[1].toFixed(3)} m
                    </dd>
                  </div>
                  <div>
                    <dt>Floor contacts so far</dt>
                    <dd>
                      {active.contacts} (first contact at {replay.physicsTimeline.firstContactSeconds.toFixed(3)} s)
                    </dd>
                  </div>
                </dl>

                <div className={styles.pairGrid}>
                  {["garden", "patio"].map((camId) => {
                    const cam = active.pair[camId];
                    const [u, v] = cam.projectedBallPx;
                    return (
                      <div key={camId} className={styles.pairCard} data-pair-camera={camId}>
                        <div className={styles.pairCardHead}>
                          <strong>{camId === "garden" ? "Garden camera" : "Patio camera"}</strong>
                          <span>
                            f{active.frame} · PTS {cam.filmPtsSeconds.toFixed(3)} s
                          </span>
                        </div>
                        <div className={styles.pairImgWrap}>
                          <img
                            src={BASE + cam.image}
                            alt={`${camId === "garden" ? "Garden" : "Patio"} camera original film frame ${active.frame} for pose ${active.index} (${active.shortLabel})`}
                            width={pairW}
                            height={pairH}
                            loading="lazy"
                          />
                          <i
                            className={styles.crosshair}
                            aria-hidden="true"
                            style={{
                              left: `${(u / pairW) * 100}%`,
                              top: `${(v / pairH) * 100}%`,
                            }}
                          />
                        </div>
                        <div className={styles.pairCardFoot}>
                          <span>Projected ball: {u.toFixed(1)}, {v.toFixed(1)} px</span>
                          <a href={BASE + cam.image}>Open frame JPEG</a>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </div>

              <details className={styles.drawer}>
                <summary>Inspect single-floor proof, film timestamps, and all pinned source links</summary>
                <p>
                  The static floor plate (<code>{replay.assets.staticFloorPlate}</code>) was rendered once with actors
                  and ball hidden. Across all {replay.floorSingleCompositeProof.controlPatches.length} static floor
                  control rectangles, the final chronophotograph (<code>{replay.assets.chronophotograph}</code>) has{" "}
                  <strong>{replay.floorSingleCompositeProof.maxAbsChannelDiffAcrossControls} RGB channel difference</strong>{" "}
                  against the static floor plate, confirming the floor was never composited repeatedly.
                </p>
                <ul>
                  <li>
                    <strong>Chronophotograph &amp; floor base</strong> ·{" "}
                    <a href={BASE + replay.assets.chronophotograph}>{replay.assets.chronophotograph}</a> ·{" "}
                    <a href={BASE + replay.assets.staticFloorPlate}>{replay.assets.staticFloorPlate}</a> ·{" "}
                    <a href={BASE + "replay.json"}>replay.json</a>
                  </li>
                  {replay.exposures.map((exp) => (
                    <li key={exp.id}>
                      <strong>
                        Pose {exp.index} (f{exp.frame}, {exp.timeSeconds.toFixed(3)} s, {exp.shortLabel})
                      </strong>{" "}
                      · <a href={BASE + exp.pair.garden.image}>{exp.pair.garden.image}</a> ·{" "}
                      <a href={BASE + exp.pair.patio.image}>{exp.pair.patio.image}</a>
                    </li>
                  ))}
                  <li>
                    <strong>Verified film hashes</strong> · Garden{" "}
                    <code>{shortHash(replay.sourceFilms.garden.sha256)}</code> · Patio{" "}
                    <code>{shortHash(replay.sourceFilms.patio.sha256)}</code>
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

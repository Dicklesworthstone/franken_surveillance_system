"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import s from "./ShutterBlur.module.css";

function shortHex(h, n = 12) {
  return `${(h || "").replace(/^sha256:/, "").slice(0, n)}...`;
}

export default function ShutterBlur({ replay }) {
  const byId = Object.fromEntries(replay.windows.map((w) => [w.windowId, w]));
  const [compareMode, setCompareMode] = useState("split"); // "split" | "single"
  const [leftId, setLeftId] = useState("1-30");
  const [rightId, setRightId] = useState("1-480");
  const [singleId, setSingleId] = useState("1-30");
  const [splitPct, setSplitPct] = useState(50);
  const [showVectors, setShowVectors] = useState(true);

  const left = byId[leftId] ?? replay.windows[0];
  const right = byId[rightId] ?? replay.windows[2];
  const active = compareMode === "single" ? (byId[singleId] ?? replay.windows[0]) : left;

  const stPt = replay.stationaryTestPoint.pixel;

  return (
    <section
      id="shutter-blur"
      className="section"
      data-shutter-blur-digest={replay.digest}
      aria-labelledby="shutter-blur-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("shutter-blur")}</span>
              <i aria-hidden="true" />
              <span className="micro">Shutter exposure &amp; motion</span>
            </p>
            <h3 className="display-3" id="shutter-blur-title">
              <Lit text="Expose a moving ball [for longer]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Freeze the bounce pass at the exact release instant (t ={" "}
              {replay.releaseInstantSeconds.toFixed(2)} s) and hold the courtyard camera locked.
              For 1/30, 1/120, and 1/480 second shutter windows, seventeen temporal samples from
              the skinned 3D rig are decoded to IEC 61966-2-1 linear scene light, integrated with
              stored unit-sum weights, and encoded back to sRGB.
            </p>
            <p className="prose">
              A 1/30 s shutter gathers 16 times (+4.0 EV) as much linear light as 1/480 s while
              smearing the basketball along its exact projected physical trajectory. Meanwhile,
              a stationary architectural test point on the rear courtyard arch keeps the exact
              same footprint across all three renders (0.00 px shift).
            </p>
          </div>
        </div>

        <div className="section__figures">
          <div className={s.toolbar}>
            <div className={s.group} role="group" aria-label="View mode">
              <button
                type="button"
                data-shutter-mode="split"
                className={`${s.chip} ${compareMode === "split" ? s.chipActive : ""}`}
                aria-pressed={compareMode === "split"}
                onClick={() => setCompareMode("split")}
              >
                Split wipe
              </button>
              <button
                type="button"
                data-shutter-mode="single"
                className={`${s.chip} ${compareMode === "single" ? s.chipActive : ""}`}
                aria-pressed={compareMode === "single"}
                onClick={() => setCompareMode("single")}
              >
                Toggle single render
              </button>
              <button
                type="button"
                className={`${s.chip} ${showVectors ? s.chipActive : ""}`}
                aria-pressed={showVectors}
                onClick={() => setShowVectors((v) => !v)}
              >
                {showVectors ? "Hide path & static marker" : "Show path & static marker"}
              </button>
            </div>

            {compareMode === "single" ? (
              <div className={s.group} role="group" aria-label="Select rendered shutter plate">
                {replay.windows.map((w) => (
                  <button
                    key={w.windowId}
                    type="button"
                    data-select-window={w.windowId}
                    className={`${s.chip} ${singleId === w.windowId ? s.chipActive : ""}`}
                    aria-pressed={singleId === w.windowId}
                    onClick={() => setSingleId(w.windowId)}
                  >
                    {w.label} ({w.relativeLinearExposure}x light)
                  </button>
                ))}
              </div>
            ) : (
              <div className={s.group} role="group" aria-label="Choose split pair">
                <label className={s.selectLabel}>
                  <span>Left</span>
                  <select
                    aria-label="Left shutter window"
                    value={leftId}
                    onChange={(e) => setLeftId(e.target.value)}
                    className={s.select}
                  >
                    {replay.windows.map((w) => (
                      <option key={w.windowId} value={w.windowId}>
                        {w.label} ({w.durationMs} ms)
                      </option>
                    ))}
                  </select>
                </label>
                <label className={s.selectLabel}>
                  <span>Right</span>
                  <select
                    aria-label="Right shutter window"
                    value={rightId}
                    onChange={(e) => setRightId(e.target.value)}
                    className={s.select}
                  >
                    {replay.windows.map((w) => (
                      <option key={w.windowId} value={w.windowId}>
                        {w.label} ({w.durationMs} ms)
                      </option>
                    ))}
                  </select>
                </label>
              </div>
            )}
          </div>

          <Figure
            as="div"
            className={s.figCard}
            eyebrow={`Locked courtyard camera · ${replay.sampleCountPerWindow} linear-light samples per window · release t = ${replay.releaseInstantSeconds.toFixed(2)} s`}
            title={
              compareMode === "split"
                ? `Identical framing: ${left.label} (${left.relativeLinearExposure}x light) vs ${right.label} (${right.relativeLinearExposure}x light).`
                : `Actual linear-light render: ${active.label} (${active.durationMs} ms, ${active.relativeLinearExposure}x light).`
            }
            badge={<Badge kind="measured">Linear-light renders</Badge>}
            note="All three plates share the exact same camera matrix, skinned rig pose timing, and unit-sum sample weights."
          >
            <div
              className={s.viewport}
              data-shutter-view={compareMode}
              data-active-window={active.windowId}
            >
              {compareMode === "split" ? (
                <>
                  <img
                    loading="lazy"
                    src={right.plateUrl}
                    alt={`Courtyard bounce pass rendered with ${right.label} shutter window`}
                    className={s.plateImg}
                  />
                  <div
                    className={s.clipLayer}
                    style={{ clipPath: `inset(0 ${100 - splitPct}% 0 0)` }}
                  >
                    <img
                      loading="lazy"
                      src={left.plateUrl}
                      alt={`Courtyard bounce pass rendered with ${left.label} shutter window`}
                      className={s.plateImg}
                    />
                  </div>
                  <div
                    className={s.divider}
                    style={{ left: `${splitPct}%` }}
                    aria-hidden="true"
                  />
                  <span className={s.cornerLeft}>
                    {left.label} · {left.measuredBlur.centroidShiftBlurExtentPx} px blur · +
                    {left.evDeltaVs1_480.toFixed(1)} EV
                  </span>
                  <span className={s.cornerRight}>
                    {right.label} · {right.measuredBlur.centroidShiftBlurExtentPx} px blur · +
                    {right.evDeltaVs1_480.toFixed(1)} EV
                  </span>
                </>
              ) : (
                <>
                  <img
                    loading="lazy"
                    src={active.plateUrl}
                    alt={`Courtyard bounce pass rendered with ${active.label} shutter window`}
                    className={s.plateImg}
                    data-single-plate={active.windowId}
                  />
                  <span className={s.cornerLeft}>
                    {active.label} ({active.durationMs} ms) · {active.relativeLinearExposure}x
                    linear light
                  </span>
                </>
              )}

              {showVectors && (
                <svg
                  viewBox={`0 0 ${replay.camera.width} ${replay.camera.height}`}
                  className={s.overlaySvg}
                  aria-label="Projected physical ball trajectory and stationary courtyard test point"
                >
                  {/* Projected physical trajectory vector for the active/left window */}
                  <rect
                    x={replay.ballRoi.x}
                    y={replay.ballRoi.y}
                    width={replay.ballRoi.w}
                    height={replay.ballRoi.h}
                    fill="none"
                    stroke="rgba(255, 188, 134, 0.55)"
                    strokeWidth="1.4"
                    strokeDasharray="5 4"
                  />
                  <line
                    x1={active.physicalPath.startPixel[0]}
                    y1={active.physicalPath.startPixel[1]}
                    x2={active.physicalPath.endPixel[0]}
                    y2={active.physicalPath.endPixel[1]}
                    stroke="#d8f47b"
                    strokeWidth="3"
                    strokeLinecap="round"
                  />
                  <circle
                    cx={active.physicalPath.startPixel[0]}
                    cy={active.physicalPath.startPixel[1]}
                    r="4"
                    fill="#d8f47b"
                  />
                  <circle
                    cx={active.physicalPath.endPixel[0]}
                    cy={active.physicalPath.endPixel[1]}
                    r="4"
                    fill="#ffbc86"
                  />
                  <text
                    x={replay.ballRoi.x}
                    y={Math.max(16, replay.ballRoi.y - 6)}
                    fill="#ffe0b5"
                    fontSize="13"
                    fontFamily="monospace"
                  >
                    Ball blur: {active.measuredBlur.centroidShiftBlurExtentPx} px (pred{" "}
                    {active.physicalPath.predictedBlurExtentPx} px)
                  </text>

                  {/* Stationary architectural test point */}
                  <rect
                    x={replay.stationaryTestPoint.roi.x}
                    y={replay.stationaryTestPoint.roi.y}
                    width={replay.stationaryTestPoint.roi.w}
                    height={replay.stationaryTestPoint.roi.h}
                    fill="none"
                    stroke="#a4d7d4"
                    strokeWidth="1.6"
                  />
                  <circle cx={stPt[0]} cy={stPt[1]} r="4" fill="#a4d7d4" />
                  <text
                    x={replay.stationaryTestPoint.roi.x + replay.stationaryTestPoint.roi.w + 6}
                    y={replay.stationaryTestPoint.roi.y + 16}
                    fill="#c8f2ef"
                    fontSize="13"
                    fontFamily="monospace"
                  >
                    Stationary point: {active.stationaryTestPoint.footprintShiftPx.toFixed(2)} px
                    shift
                  </text>
                </svg>
              )}
            </div>

            {compareMode === "split" && (
              <div className={s.wipeRow}>
                <label htmlFor="shutter-wipe-slider" className={s.wipeLabel}>
                  Split wipe position: <strong>{splitPct}%</strong>
                </label>
                <input
                  id="shutter-wipe-slider"
                  type="range"
                  min={10}
                  max={90}
                  step={1}
                  value={splitPct}
                  onChange={(e) => setSplitPct(Number(e.target.value))}
                  className={s.slider}
                />
              </div>
            )}

            <div className={s.windowCards}>
              {replay.windows.map((w) => (
                <article
                  key={w.windowId}
                  className={`${s.winCard} ${active.windowId === w.windowId ? s.winCardActive : ""}`}
                  data-window-card={w.windowId}
                >
                  <div className={s.winHead}>
                    <h4>{w.label}</h4>
                    <span className={s.evBadge}>
                      {w.relativeLinearExposure}x light (+{w.evDeltaVs1_480.toFixed(1)} EV)
                    </span>
                  </div>
                  <dl className={s.metricList}>
                    <div>
                      <dt>Window timing</dt>
                      <dd>
                        {w.releaseInstantSeconds.toFixed(4)} s to {w.windowEndSeconds.toFixed(4)}{" "}
                        s ({w.durationMs} ms, {w.sampleCount} samples, weight sum{" "}
                        {w.weightSum.toFixed(2)})
                      </dd>
                    </div>
                    <div>
                      <dt>Predicted vs measured blur</dt>
                      <dd>
                        Pred <strong>{w.physicalPath.predictedBlurExtentPx} px</strong> · Measured{" "}
                        <strong>{w.measuredBlur.centroidShiftBlurExtentPx} px</strong> (diff{" "}
                        {w.measuredBlur.extentDifferencePx} px)
                      </dd>
                    </div>
                    <div>
                      <dt>Direction vs physical path</dt>
                      <dd>
                        Pred {w.physicalPath.predictedAngleDeg}° · Measured{" "}
                        {w.measuredBlur.measuredBlurDirectionDeg}° (err{" "}
                        {w.measuredBlur.directionErrorDeg}°)
                      </dd>
                    </div>
                    <div>
                      <dt>Stationary test point</dt>
                      <dd>
                        Shift <strong>{w.stationaryTestPoint.footprintShiftPx.toFixed(2)} px</strong>{" "}
                        · pixel delta {w.stationaryTestPoint.brightPixelDeltaVsT0} · linear max diff{" "}
                        {w.stationaryTestPoint.linearMaxDiffVs1_480}
                      </dd>
                    </div>
                  </dl>
                  <div className={s.sourceRow}>
                    <a href={w.receiptUrl} data-window-source={w.windowId}>
                      Sources &amp; weights ({w.label} JSON)
                    </a>
                    <a href={w.plateUrl}>Plate JPEG ({shortHex(w.plateSha256, 10)})</a>
                  </div>
                </article>
              ))}
            </div>

            <p className={s.manifestNote}>
              Exhibit manifest: <a href={replay.manifestUrl}>shutter-blur/replay.json</a> · Digest{" "}
              <code>{replay.digest}</code>
            </p>
          </Figure>
        </div>
      </div>
    </section>
  );
}

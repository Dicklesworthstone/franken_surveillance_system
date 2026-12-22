"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import {
  computeTwinViewBox,
  evaluateMarkUnderGeneration,
  mapPlanToTwinUV,
} from "../../lib/watch/survey-marks-math.mjs";
import styles from "./SurveyMarks.module.css";

const BASE = "/watch/survey-marks/";

const MODES = [
  { id: "compare", label: "Compare both", detail: "Gen 1 vs Gen 2" },
  { id: "baseline", label: "Baseline (gen 1)", detail: "Aligned" },
  { id: "perturbed", label: "Perturbed (gen 2)", detail: "Bumped mount" },
];

const fmtMm = (metres) => `${(metres * 1000).toFixed(1)} mm`;
const fmtM = (metres) => `${metres.toFixed(3)} m`;
const fmtPx = (px) => `${px.toFixed(2)} px`;

function CameraViewCard({
  camSpec,
  marks,
  activeMarkId,
  onSelectMark,
  mode,
  evalByMarkId,
}) {
  const camId = camSpec.id;
  const activeMark = marks.find((m) => m.id === activeMarkId) ?? marks[0];
  const activeEval = evalByMarkId[activeMark.id];
  const showBaseline = mode === "compare" || mode === "baseline";
  const showPerturbed = mode === "compare" || mode === "perturbed";
  const obs = activeMark.pixels[camId];
  const pertReproj = activeEval.perturbed.reprojection[camId];
  const baseReproj = activeEval.baseline.reprojection[camId];

  const activeReprojPx =
    mode === "baseline" ? baseReproj.residualPx : pertReproj.residualPx;

  return (
    <div className={styles.camCard} data-camera-view={camId}>
      <div className={styles.camHead}>
        <div>
          <strong>{camSpec.label}</strong>
          <small>{camSpec.product}</small>
        </div>
        <span className={styles.camReadout}>
          {activeMark.code}: ({obs.u.toFixed(1)}, {obs.v.toFixed(1)}) px ·{" "}
          {mode === "baseline"
            ? `gen 1 reproj ${fmtPx(baseReproj.residualPx)}`
            : `gen 2 reproj ${fmtPx(activeReprojPx)}`}
        </span>
      </div>

      <div className={styles.camFrame}>
        <img
          src={camSpec.still}
          alt={`${camSpec.label} camera view with authored ground survey marks`}
          width={camSpec.width}
          height={camSpec.height}
          loading="lazy"
        />
        <svg
          className={styles.camSvg}
          viewBox={`0 0 ${camSpec.width} ${camSpec.height}`}
          role="img"
          aria-label={`${camSpec.label} survey mark pixel overlay`}
        >
          {marks.map((mark) => {
            const p = mark.pixels[camId];
            const isSelected = mark.id === activeMark.id;
            const ev = evalByMarkId[mark.id];
            const pertP = ev.perturbed.reprojection[camId];
            const baseP = ev.baseline.reprojection[camId];
            return (
              <g
                key={mark.id}
                className={styles.clickableMark}
                onClick={() => onSelectMark(mark.id)}
              >
                {isSelected && showPerturbed && pertP.residualPx > 0.5 && (
                  <>
                    <line
                      x1={p.u}
                      y1={p.v}
                      x2={pertP.u}
                      y2={pertP.v}
                      stroke="#ffb454"
                      strokeWidth="5"
                      strokeDasharray="10 5"
                    />
                    <circle
                      cx={pertP.u}
                      cy={pertP.v}
                      r="16"
                      fill="rgba(255, 180, 84, 0.28)"
                      stroke="#ffb454"
                      strokeWidth="4"
                    />
                  </>
                )}
                {isSelected && showBaseline && (
                  <circle
                    cx={baseP.u}
                    cy={baseP.v}
                    r="11"
                    fill="none"
                    stroke="#6ee7e0"
                    strokeWidth="3"
                  />
                )}
                <circle
                  cx={p.u}
                  cy={p.v}
                  r={isSelected ? 18 : 11}
                  fill={isSelected ? "rgba(110, 231, 224, 0.16)" : "rgba(7, 11, 18, 0.65)"}
                  stroke={isSelected ? "#ffffff" : "rgba(255, 255, 255, 0.65)"}
                  strokeWidth={isSelected ? 3.5 : 2.2}
                />
                <line
                  x1={p.u - (isSelected ? 26 : 14)}
                  y1={p.v}
                  x2={p.u + (isSelected ? 26 : 14)}
                  y2={p.v}
                  stroke="#ffffff"
                  strokeWidth={isSelected ? 2.8 : 1.8}
                />
                <line
                  x1={p.u}
                  y1={p.v - (isSelected ? 26 : 14)}
                  x2={p.u}
                  y2={p.v + (isSelected ? 26 : 14)}
                  stroke="#ffffff"
                  strokeWidth={isSelected ? 2.8 : 1.8}
                />
                <rect
                  x={p.u + 20}
                  y={p.v - 30}
                  width="54"
                  height="32"
                  rx="6"
                  fill={isSelected ? "rgba(6, 10, 17, 0.92)" : "rgba(6, 10, 17, 0.72)"}
                  stroke={isSelected ? "#6ee7e0" : "rgba(255,255,255,0.28)"}
                  strokeWidth="2"
                />
                <text
                  x={p.u + 47}
                  y={p.v - 8}
                  textAnchor="middle"
                  fill={isSelected ? "#ffffff" : "#cbd5e1"}
                  fontSize="22"
                  fontFamily="var(--mono)"
                  fontWeight="700"
                >
                  {mark.code}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

function MetricTwinMap({
  replay,
  activeMark,
  evalByMarkId,
  mode,
  framing,
  onSelectMark,
}) {
  const { twinView, cameras, marks } = replay;
  // SVG images lack native lazy loading. Keep the interactive geometry available
  // immediately and request the photographic backdrop only near the viewport.
  const map = useRef(null);
  const [near, setNear] = useState(false);
  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") {
      setNear(true);
      return;
    }
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        setNear(true);
        observer.disconnect();
      }
    }, { rootMargin: "320px 0px" });
    observer.observe(map.current);
    return () => observer.disconnect();
  }, []);
  const bounds = framing === "full" ? twinView.fullBounds : twinView.focusBounds;
  const vb = useMemo(() => computeTwinViewBox(twinView, bounds), [twinView, bounds]);

  const showBaseline = mode === "compare" || mode === "baseline";
  const showPerturbed = mode === "compare" || mode === "perturbed";

  const activeEval = evalByMarkId[activeMark.id];
  const baseTwoPt = mapPlanToTwinUV(
    twinView,
    activeEval.baseline.twoViewGround.x,
    activeEval.baseline.twoViewGround.z,
    0,
  );
  const pertPorchPt = mapPlanToTwinUV(
    twinView,
    activeEval.perturbed.porchGround.x,
    activeEval.perturbed.porchGround.z,
    0,
  );
  const pertEntryPt = mapPlanToTwinUV(
    twinView,
    activeEval.perturbed.entryGround.x,
    activeEval.perturbed.entryGround.z,
    0,
  );

  const porchCamPt = mapPlanToTwinUV(
    twinView,
    cameras.porch.positionPlan.x,
    cameras.porch.positionPlan.z,
    0,
  );
  const entryCamPt = mapPlanToTwinUV(
    twinView,
    cameras.entry.positionPlan.x,
    cameras.entry.positionPlan.z,
    0,
  );

  // Unit scale relative to SVG viewBox width so strokes stay crisp in both zoom modes.
  const u = vb.width / 220;
  const scaleMetres = framing === "full" ? 2 : 1;
  const scaleBarPx = scaleMetres * vb.pxPerMetreX;

  // Grid lines every 2 metres inside the active plan bounds.
  const gridXs = [];
  for (let gx = Math.ceil(bounds.minX / 2) * 2; gx <= bounds.maxX; gx += 2) {
    gridXs.push(gx);
  }
  const gridZs = [];
  for (let gz = Math.ceil(bounds.minZ / 2) * 2; gz <= bounds.maxZ; gz += 2) {
    gridZs.push(gz);
  }

  return (
    <div ref={map} className={styles.twinWrap}>
      <svg
        className={styles.twinSvg}
        viewBox={`${vb.x} ${vb.y} ${vb.width} ${vb.height}`}
        role="img"
        aria-label="Metric twin ground plane showing reference survey marks and baseline vs perturbed residuals"
      >
        <defs>
          <marker
            id="survey-arrow-pert"
            viewBox="0 0 10 10"
            refX="7.5"
            refY="5"
            markerWidth="5.5"
            markerHeight="5.5"
            orient="auto-start-reverse"
          >
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#ffb454" />
          </marker>
          <marker
            id="survey-arrow-entry"
            viewBox="0 0 10 10"
            refX="7.5"
            refY="5"
            markerWidth="5"
            markerHeight="5"
            orient="auto-start-reverse"
          >
            <path d="M 0 1.5 L 8.5 5 L 0 8.5 z" fill="#fb7185" />
          </marker>
        </defs>

        {near && (
          <image
            href={twinView.image}
            x="0"
            y="0"
            width={twinView.width}
            height={twinView.height}
            preserveAspectRatio="none"
          />
        )}

        {/* Subtle dark scrim for high-contrast vector legibility over lit ground */}
        <rect
          x={vb.x}
          y={vb.y}
          width={vb.width}
          height={vb.height}
          fill="rgba(6, 10, 17, 0.34)"
        />

        {/* Metric 2 m coordinate grid */}
        {gridXs.map((gx) => {
          const p = mapPlanToTwinUV(twinView, gx, bounds.minZ, 0);
          return (
            <line
              key={`gx-${gx}`}
              x1={p.px}
              y1={vb.y}
              x2={p.px}
              y2={vb.y + vb.height}
              stroke="rgba(255,255,255,0.12)"
              strokeWidth={0.45 * u}
              strokeDasharray={`${2 * u} ${2.5 * u}`}
            />
          );
        })}
        {gridZs.map((gz) => {
          const p = mapPlanToTwinUV(twinView, bounds.minX, gz, 0);
          return (
            <line
              key={`gz-${gz}`}
              x1={vb.x}
              y1={p.py}
              x2={vb.x + vb.width}
              y2={p.py}
              stroke="rgba(255,255,255,0.12)"
              strokeWidth={0.45 * u}
              strokeDasharray={`${2 * u} ${2.5 * u}`}
            />
          );
        })}

        {/* Camera sightline rays for the active mark */}
        <line
          x1={porchCamPt.px}
          y1={porchCamPt.py}
          x2={showPerturbed ? pertPorchPt.px : baseTwoPt.px}
          y2={showPerturbed ? pertPorchPt.py : baseTwoPt.py}
          stroke="#6ee7e0"
          strokeWidth={0.9 * u}
          strokeDasharray={`${3 * u} ${2 * u}`}
          opacity="0.85"
        />
        {showBaseline && (
          <line
            x1={entryCamPt.px}
            y1={entryCamPt.py}
            x2={baseTwoPt.px}
            y2={baseTwoPt.py}
            stroke="#a7f3a0"
            strokeWidth={0.85 * u}
            strokeDasharray={`${2.5 * u} ${2 * u}`}
            opacity={mode === "compare" ? "0.5" : "0.9"}
          />
        )}
        {showPerturbed && (
          <line
            x1={entryCamPt.px}
            y1={entryCamPt.py}
            x2={pertEntryPt.px}
            y2={pertEntryPt.py}
            stroke="#fb7185"
            strokeWidth={1.0 * u}
            strokeDasharray={`${3.5 * u} ${2 * u}`}
            opacity="0.92"
          />
        )}

        {/* Background residual vectors for all 4 marks so full pattern is visible at once */}
        {marks.map((mark) => {
          const mRef = mapPlanToTwinUV(twinView, mark.referencePlan.x, mark.referencePlan.z, 0);
          const ev = evalByMarkId[mark.id];
          const mPertTwo = mapPlanToTwinUV(
            twinView,
            ev.perturbed.twoViewGround.x,
            ev.perturbed.twoViewGround.z,
            0,
          );
          const mPertEntry = mapPlanToTwinUV(
            twinView,
            ev.perturbed.entryGround.x,
            ev.perturbed.entryGround.z,
            0,
          );
          const mBaseTwo = mapPlanToTwinUV(
            twinView,
            ev.baseline.twoViewGround.x,
            ev.baseline.twoViewGround.z,
            0,
          );
          const isSelected = mark.id === activeMark.id;

          return (
            <g
              key={mark.id}
              className={styles.clickableMark}
              data-twin-mark={mark.id}
              onClick={() => onSelectMark(mark.id)}
            >
              {showPerturbed && (
                <>
                  {/* Entry-camera single-ray drift vector (reference -> entry gen 2 landing) */}
                  <line
                    x1={mRef.px}
                    y1={mRef.py}
                    x2={mPertEntry.px}
                    y2={mPertEntry.py}
                    stroke="#fb7185"
                    strokeWidth={isSelected ? 1.5 * u : 0.9 * u}
                    strokeOpacity={isSelected ? 0.95 : 0.45}
                    markerEnd={isSelected ? "url(#survey-arrow-entry)" : undefined}
                  />
                  {/* Two-view projected residual vector (reference -> two-view gen 2 midpoint) */}
                  <line
                    x1={mRef.px}
                    y1={mRef.py}
                    x2={mPertTwo.px}
                    y2={mPertTwo.py}
                    stroke="#ffb454"
                    strokeWidth={isSelected ? 2.1 * u : 1.15 * u}
                    strokeOpacity={isSelected ? 1 : 0.55}
                    markerEnd={isSelected ? "url(#survey-arrow-pert)" : undefined}
                  />
                  <circle
                    cx={mPertEntry.px}
                    cy={mPertEntry.py}
                    r={isSelected ? 3.2 * u : 2.0 * u}
                    fill="#fb7185"
                    stroke="#06090f"
                    strokeWidth={0.8 * u}
                    opacity={isSelected ? 1 : 0.55}
                  />
                  <circle
                    cx={mPertTwo.px}
                    cy={mPertTwo.py}
                    r={isSelected ? 3.8 * u : 2.3 * u}
                    fill="#ffb454"
                    stroke="#06090f"
                    strokeWidth={0.9 * u}
                    opacity={isSelected ? 1 : 0.65}
                  />
                </>
              )}

              {showBaseline && (
                <circle
                  cx={mBaseTwo.px}
                  cy={mBaseTwo.py}
                  r={isSelected ? 3.6 * u : 2.2 * u}
                  fill="rgba(110, 231, 224, 0.25)"
                  stroke="#6ee7e0"
                  strokeWidth={isSelected ? 1.5 * u : 1.0 * u}
                />
              )}

              {/* Reference survey mark crosshair */}
              <circle
                cx={mRef.px}
                cy={mRef.py}
                r={isSelected ? 4.8 * u : 3.2 * u}
                fill="none"
                stroke="#ffffff"
                strokeWidth={isSelected ? 1.4 * u : 0.9 * u}
              />
              <line
                x1={mRef.px - (isSelected ? 7 : 4.5) * u}
                y1={mRef.py}
                x2={mRef.px + (isSelected ? 7 : 4.5) * u}
                y2={mRef.py}
                stroke="#ffffff"
                strokeWidth={isSelected ? 1.1 * u : 0.75 * u}
              />
              <line
                x1={mRef.px}
                y1={mRef.py - (isSelected ? 7 : 4.5) * u}
                x2={mRef.px}
                y2={mRef.py + (isSelected ? 7 : 4.5) * u}
                stroke="#ffffff"
                strokeWidth={isSelected ? 1.1 * u : 0.75 * u}
              />

              {/* Compact mark label */}
              <g transform={`translate(${mRef.px + 6 * u}, ${mRef.py - 5 * u})`}>
                <rect
                  x="0"
                  y={-7.5 * u}
                  width={18 * u}
                  height={9.5 * u}
                  rx={2 * u}
                  fill={isSelected ? "rgba(6, 10, 17, 0.94)" : "rgba(6, 10, 17, 0.75)"}
                  stroke={isSelected ? "#6ee7e0" : "rgba(255,255,255,0.28)"}
                  strokeWidth={0.6 * u}
                />
                <text
                  x={9 * u}
                  y={-0.8 * u}
                  textAnchor="middle"
                  fill={isSelected ? "#ffffff" : "#cbd5e1"}
                  fontSize={6.2 * u}
                  fontFamily="var(--mono)"
                  fontWeight="700"
                >
                  {mark.code}
                </text>
              </g>
            </g>
          );
        })}

        {/* Camera mount icons visible in full framing */}
        {framing === "full" && (
          <>
            {[
              { id: "porch", pt: porchCamPt, label: "Porch cam (gen 1)", color: "#6ee7e0", align: "end" },
              { id: "entry", pt: entryCamPt, label: "Entry cam (gen 1 / 2)", color: "#ffb454", align: "start" },
            ].map((cam) => (
              <g key={cam.id} transform={`translate(${cam.pt.px}, ${cam.pt.py})`}>
                <rect
                  x={-4 * u}
                  y={-4 * u}
                  width={8 * u}
                  height={8 * u}
                  rx={1.5 * u}
                  fill="#06090f"
                  stroke={cam.color}
                  strokeWidth={1.3 * u}
                />
                <circle cx="0" cy="0" r={1.8 * u} fill={cam.color} />
                <text
                  x={cam.align === "end" ? -7 * u : 7 * u}
                  y={2 * u}
                  textAnchor={cam.align}
                  fill={cam.color}
                  fontSize={5.8 * u}
                  fontFamily="var(--mono)"
                  fontWeight="700"
                >
                  {cam.label}
                </text>
              </g>
            ))}
          </>
        )}

        {/* Metric scale bar pinned to twin.json affine */}
        <g transform={`translate(${vb.x + 7 * u}, ${vb.y + vb.height - 10 * u})`}>
          <rect
            x={-3 * u}
            y={-7.5 * u}
            width={scaleBarPx + 32 * u}
            height={12 * u}
            rx={2.5 * u}
            fill="rgba(6, 10, 17, 0.84)"
          />
          <line
            x1="0"
            y1="0"
            x2={scaleBarPx}
            y2="0"
            stroke="#ffffff"
            strokeWidth={1.4 * u}
          />
          <line x1="0" y1={-3 * u} x2="0" y2={2 * u} stroke="#ffffff" strokeWidth={1.2 * u} />
          <line
            x1={scaleBarPx}
            y1={-3 * u}
            x2={scaleBarPx}
            y2={2 * u}
            stroke="#ffffff"
            strokeWidth={1.2 * u}
          />
          <text
            x={scaleBarPx + 5 * u}
            y={1.8 * u}
            fill="#ffffff"
            fontSize={5.8 * u}
            fontFamily="var(--mono)"
          >
            {`${scaleMetres}.0 m`}
          </text>
        </g>
      </svg>
    </div>
  );
}

export default function SurveyMarks({ replay }) {
  const [selectedMarkId, setSelectedMarkId] = useState(replay.marks[0].id);
  const [mode, setMode] = useState("compare");
  const [framing, setFraming] = useState("focus");

  const activeMark =
    replay.marks.find((m) => m.id === selectedMarkId) ?? replay.marks[0];

  // Recompute residuals through the shared pure-JS geometry module identically to Node verification.
  const evalByMarkId = useMemo(() => {
    const out = {};
    for (const mark of replay.marks) {
      out[mark.id] = {
        baseline: evaluateMarkUnderGeneration(mark, replay.generations.baseline.cameras),
        perturbed: evaluateMarkUnderGeneration(mark, replay.generations.perturbed.cameras),
      };
    }
    return out;
  }, [replay]);

  const activeEval = evalByMarkId[activeMark.id];
  const baseGen = replay.generations.baseline;
  const pertGen = replay.generations.perturbed;

  return (
    <section
      id="survey-marks"
      className="section"
      data-survey-marks-digest={replay.digest}
      data-mark-id={activeMark.id}
      data-generation-mode={mode}
      data-twin-view={framing}
      data-residual-baseline-mm={(activeEval.baseline.twoViewGround.residualM * 1000).toFixed(3)}
      data-residual-perturbed-mm={(activeEval.perturbed.twoViewGround.residualM * 1000).toFixed(1)}
      aria-labelledby="survey-marks-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("survey-marks")}</span>
              <i aria-hidden="true" />
              <span className="micro">Calibration generations and residuals</span>
            </p>
            <h3 className="display-3" id="survey-marks-title">
              <Lit text="Line up the [survey marks]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              A camera pose is only trustworthy against surveyed ground control. Here the native{" "}
              <code>fss-event calibrate</code> solver produces two immutable <code>FSSCAL01</code>{" "}
              generations over the same property model and landmark atlas. Compare an aligned baseline
              (gen 1) and a deliberately perturbed mount bump on the entry walk camera (gen 2,{" "}
              <code>+{replay.perturbation.yawDeg.toFixed(1)}°</code> yaw,{" "}
              <code>+{replay.perturbation.pitchDeg.toFixed(1)}°</code> pitch droop).
            </p>
            <p className="prose">
              Pick any of the four authored ground survey marks visible in both views. Under
              baseline gen 1 every ray lands on the reference mark within a tenth of a millimetre;
              under perturbed gen 2 the entry camera swings off by half a metre to nearly a metre
              while the porch ray stays anchored. Both generations remain retained and digest-pinned
              rather than overwritten in place.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow="Native fss-event calibrate · FSSTWIN1 + FSATLAS1 · two retained FSSCAL01 generations"
            title="Project four ground survey marks from two views onto the metric twin."
            badge={<Badge kind="measured">Native FSSCAL01 generations</Badge>}
            note="Owner correspondence inputs on the staged property model. Synthetic correspondence accuracy does not prove real-camera calibration."
          >
            <div className={styles.controlBar}>
              <div className={styles.controlGroup} role="group" aria-label="Select ground survey mark">
                {replay.marks.map((mark) => (
                  <button
                    key={mark.id}
                    type="button"
                    aria-pressed={mark.id === activeMark.id}
                    onClick={() => setSelectedMarkId(mark.id)}
                  >
                    <strong>{mark.code}</strong>
                    <span>{mark.label}</span>
                  </button>
                ))}
              </div>

              <div className={styles.modeGroup} role="group" aria-label="Calibration generation view">
                {MODES.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    aria-pressed={mode === item.id}
                    onClick={() => setMode(item.id)}
                  >
                    {item.label}
                  </button>
                ))}
                <button
                  type="button"
                  aria-pressed={framing === "full"}
                  onClick={() => setFraming((f) => (f === "focus" ? "full" : "focus"))}
                >
                  {framing === "focus" ? "Show cameras" : "Focus on marks"}
                </button>
              </div>
            </div>

            <div className={styles.cameraStrip}>
              <CameraViewCard
                camSpec={replay.cameras.porch}
                marks={replay.marks}
                activeMarkId={activeMark.id}
                onSelectMark={setSelectedMarkId}
                mode={mode}
                evalByMarkId={evalByMarkId}
              />
              <CameraViewCard
                camSpec={replay.cameras.entry}
                marks={replay.marks}
                activeMarkId={activeMark.id}
                onSelectMark={setSelectedMarkId}
                mode={mode}
                evalByMarkId={evalByMarkId}
              />
            </div>

            <div className={styles.workspace}>
              <div className={styles.twinPanel}>
                <div className={styles.hud}>
                  <span className={styles.hudTag} data-mode-banner>
                    {mode === "baseline"
                      ? "BASELINE GEN 1: ALIGNED TO SURVEY REFERENCE (< 0.1 mm)"
                      : mode === "perturbed"
                        ? `PERTURBED GEN 2: ENTRY MOUNT BUMPED (+${replay.perturbation.yawDeg.toFixed(1)}° YAW, +${replay.perturbation.pitchDeg.toFixed(1)}° PITCH)`
                        : "COMPARE GEN 1 (ALIGNED) VS GEN 2 (PERTURBED RESIDUAL VECTORS)"}
                  </span>
                  <span className={styles.hudCoords}>
                    {mode === "baseline"
                      ? `${activeMark.code} gen 1 residual: ${fmtMm(activeEval.baseline.twoViewGround.residualM)}`
                      : `${activeMark.code} drift: two-view ${fmtMm(activeEval.perturbed.twoViewGround.residualM)} · entry ${fmtMm(activeEval.perturbed.entryGround.residualM)}`}
                  </span>
                </div>

                <MetricTwinMap
                  replay={replay}
                  activeMark={activeMark}
                  evalByMarkId={evalByMarkId}
                  mode={mode}
                  framing={framing}
                  onSelectMark={setSelectedMarkId}
                />

                <div className={styles.legend}>
                  <span>
                    <i style={{ background: "#ffffff" }} /> Reference survey mark
                  </span>
                  <span>
                    <i style={{ background: "#6ee7e0" }} /> Baseline gen 1 / Porch ray
                  </span>
                  <span>
                    <i style={{ background: "#ffb454" }} /> Perturbed gen 2 two-view landing
                  </span>
                  <span>
                    <i style={{ background: "#fb7185" }} /> Perturbed gen 2 Entry ray drift
                  </span>
                </div>
              </div>

              <aside className={styles.readoutPanel} aria-live="polite">
                <p className={styles.readoutKicker}>
                  {activeMark.code} · {activeMark.label}
                </p>
                <p className={styles.readoutSub}>{activeMark.location}</p>

                <dl className={styles.metrics}>
                  <div>
                    <dt>Reference ground point (plan x, z)</dt>
                    <dd>
                      ({activeMark.referencePlan.x.toFixed(2)},{" "}
                      {activeMark.referencePlan.z.toFixed(2)}) m
                    </dd>
                  </div>
                  <div>
                    <dt>Baseline (gen 1) two-view ground residual</dt>
                    <dd className={styles.goodVal} data-active-baseline-residual>
                      {fmtMm(activeEval.baseline.twoViewGround.residualM)}
                    </dd>
                  </div>
                  <div>
                    <dt>Perturbed (gen 2) two-view ground residual</dt>
                    <dd className={styles.warnVal} data-active-perturbed-residual>
                      {fmtMm(activeEval.perturbed.twoViewGround.residualM)} (
                      {fmtM(activeEval.perturbed.twoViewGround.residualM)})
                    </dd>
                  </div>
                  <div>
                    <dt>Perturbed Porch ray vs Entry ray ground error</dt>
                    <dd>
                      {fmtMm(activeEval.perturbed.porchGround.residualM)} /{" "}
                      {fmtMm(activeEval.perturbed.entryGround.residualM)}
                    </dd>
                  </div>
                  <div>
                    <dt>Perturbed 3D ray closest-approach miss</dt>
                    <dd>
                      {fmtMm(activeEval.perturbed.triangulation3D.raySeparationM)} (z ={" "}
                      {fmtMm(activeEval.perturbed.triangulation3D.heightM)})
                    </dd>
                  </div>
                  <div>
                    <dt>Entry image reprojection error (gen 1 vs gen 2)</dt>
                    <dd>
                      {fmtPx(activeEval.baseline.reprojection.entry.residualPx)} vs{" "}
                      {fmtPx(activeEval.perturbed.reprojection.entry.residualPx)}
                    </dd>
                  </div>
                </dl>

                <div className={styles.genCards}>
                  <div className={styles.genCard} data-generation-card="baseline">
                    <div className={styles.genCardHead}>
                      <strong>Baseline · gen 1</strong>
                      <span>extrinsics gen (1, 1)</span>
                    </div>
                    <p>
                      Joint RMS: <code>{baseGen.jointSolve.final_rms_px.toExponential(2)} px</code>
                    </p>
                    <p>
                      Digest: <code>{baseGen.calibrationDigest.slice(0, 23)}...</code>
                    </p>
                  </div>
                  <div className={styles.genCard} data-generation-card="perturbed">
                    <div className={styles.genCardHead}>
                      <strong>Perturbed · gen 2</strong>
                      <span>extrinsics gen (1, 2)</span>
                    </div>
                    <p>
                      Joint RMS: <code>{pertGen.jointSolve.final_rms_px.toExponential(2)} px</code>
                    </p>
                    <p>
                      Digest: <code>{pertGen.calibrationDigest.slice(0, 23)}...</code>
                    </p>
                  </div>
                </div>
              </aside>
            </div>

            <div className={styles.tableCard}>
              <div className={styles.tableHead}>
                <h4>All four fixture points compared against the reference projection</h4>
                <span>Click any row to highlight that mark on the cameras and twin</span>
              </div>
              <div className={styles.tableWrap}>
                <table className={styles.compTable}>
                  <thead>
                    <tr>
                      <th>Mark</th>
                      <th>Reference (x, z)</th>
                      <th>Gen 1 ground err</th>
                      <th>Gen 2 Porch err</th>
                      <th>Gen 2 Entry err</th>
                      <th>Gen 2 two-view err</th>
                      <th>Gen 2 3D ray miss</th>
                      <th>Entry reproj err</th>
                    </tr>
                  </thead>
                  <tbody>
                    {replay.marks.map((mark) => {
                      const ev = evalByMarkId[mark.id];
                      const isSelected = mark.id === activeMark.id;
                      return (
                        <tr
                          key={mark.id}
                          data-mark-row={mark.id}
                          data-selected={String(isSelected)}
                          onClick={() => setSelectedMarkId(mark.id)}
                        >
                          <td>
                            <strong>{mark.code}</strong> {mark.label}
                          </td>
                          <td>
                            ({mark.referencePlan.x.toFixed(2)}, {mark.referencePlan.z.toFixed(2)}) m
                          </td>
                          <td className={styles.goodVal}>
                            {fmtMm(ev.baseline.twoViewGround.residualM)}
                          </td>
                          <td className={styles.goodVal}>
                            {fmtMm(ev.perturbed.porchGround.residualM)}
                          </td>
                          <td className={styles.alertVal}>
                            {fmtMm(ev.perturbed.entryGround.residualM)}
                          </td>
                          <td className={styles.warnVal}>
                            {fmtMm(ev.perturbed.twoViewGround.residualM)}
                          </td>
                          <td>{fmtMm(ev.perturbed.triangulation3D.raySeparationM)}</td>
                          <td>{fmtPx(ev.perturbed.reprojection.entry.residualPx)}</td>
                        </tr>
                      );
                    })}
                  </tbody>
                </table>
              </div>
            </div>

            <details className={styles.proofDrawer}>
              <summary>Inspect retained FSSCAL01 calibration generations, twin, atlas, and observations</summary>
              <p>
                Both calibration records below were written by <code>fss-event calibrate</code> from
                the pinned <code>FSSTWIN1</code> metric twin, <code>FSATLAS1</code> surveyed landmark
                atlas, and camera correspondence files. Every file digest is verified during static
                export.
              </p>
              <ul>
                <li>
                  <strong>Baseline generation (gen 1)</strong> ·{" "}
                  <a href={BASE + "baseline-calibration.json"}>Native calibration report</a> ·{" "}
                  <a href={BASE + "baseline.fsscal"}>Binary FSSCAL01</a> ·{" "}
                  <a href={BASE + "porch-baseline.obs"}>Porch observations</a> ·{" "}
                  <a href={BASE + "entry-baseline.obs"}>Entry observations</a>
                </li>
                <li>
                  <strong>Perturbed generation (gen 2)</strong> ·{" "}
                  <a href={BASE + "perturbed-calibration.json"}>Native calibration report</a> ·{" "}
                  <a href={BASE + "perturbed.fsscal"}>Binary FSSCAL01</a> ·{" "}
                  <a href={BASE + "porch-perturbed.obs"}>Porch observations</a> ·{" "}
                  <a href={BASE + "entry-perturbed.obs"}>Entry observations</a>
                </li>
                <li>
                  <strong>Shared twin, atlas, and pinned manifest</strong> ·{" "}
                  <a href={BASE + "twin.fsstwin"}>Metric twin (FSSTWIN1)</a> ·{" "}
                  <a href={BASE + "atlas.fsatlas"}>Surveyed landmark atlas (FSATLAS1)</a> ·{" "}
                  <a href={BASE + "survey-marks.json"}>Survey mark residual dataset</a> ·{" "}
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

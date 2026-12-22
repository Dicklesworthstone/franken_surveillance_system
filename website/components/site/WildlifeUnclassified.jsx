"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { sectionIndex } from "./chapters";
import { FilmFailure, useFilm } from "./Feed";
import { Badge, Figure, Lit } from "./ui";
import s from "./WildlifeUnclassified.module.css";

function shortDigest(d) {
  if (!d) return "";
  const clean = d.replace(/^sha256:/, "");
  return `${clean.slice(0, 12)}...`;
}

function fmtSeconds(sec) {
  return `+${sec.toFixed(2)} s`;
}

function formatMacs(n) {
  return `${(n / 1e9).toFixed(2)}B MACs`;
}

const KEY_MOMENTS = [
  { seg: 0, label: "Warmup (0.00 s)", note: "Background warmup; outside zone" },
  { seg: 14, label: "Approach (3.50 s)", note: "Unassociated background bird box" },
  { seg: 23, label: "In zone (5.75 s)", note: "Visible inside Garden bins zone" },
  { seg: 29, label: "Best record (7.25 s)", note: "Peak pause beside bins; 0 YOLOX detections" },
  { seg: 37, label: "Re-entry (9.25 s)", note: "Leaves bins back across lawn" },
];

// Ground-plan coordinate transform for the garden corner: x in [-10.0, -4.6], z in [-2.8, 7.6].
function mapGround(x, z) {
  const vx = ((x - -10.0) / (-4.6 - -10.0)) * 280 + 20;
  const vz = ((z - -2.8) / (7.6 - -2.8)) * 200 + 20;
  return [Number(vx.toFixed(1)), Number(vz.toFixed(1))];
}

export default function WildlifeUnclassified({ replay }) {
  const bestSeg = replay.bestAvailableRecord.segment;
  const [segment, setSegment] = useState(14);
  const [viewMode, setViewMode] = useState("still");
  const [showOverlay, setShowOverlay] = useState(true);
  const videoRef = useRef(null);

  const filmCamera = useMemo(
    () => ({ video: replay.film.url, videoDigest: replay.film.sha256 }),
    [replay.film.sha256, replay.film.url],
  );
  const filmState = useFilm(filmCamera, viewMode === "video");
  const active = replay.segments[segment] ?? replay.segments[0];
  const isBest = segment === bestSeg;

  // Keep the verified film seeked to the selected segment time when video mode is active.
  useEffect(() => {
    if (viewMode !== "video") return;
    const vid = videoRef.current;
    if (!vid || !filmState.source) return;
    const seek = () => {
      try {
        vid.pause();
        vid.currentTime = active.seconds;
      } catch {
        // Ignore seek before metadata ready; onLoadedMetadata handles initial seek.
      }
    };
    if (vid.readyState >= 1) seek();
  }, [active.seconds, filmState.source, viewMode]);

  const nearestStillSeg = replay.keySegments.reduce((best, cand) =>
    Math.abs(cand - segment) < Math.abs(best - segment) ? cand : best,
  );
  const stillUrl = `/watch/wildlife-unclassified/seg-${nearestStillSeg}.jpg`;
  const exactStill = nearestStillSeg === segment;

  const { canonical, peakProbe, approachProbe } = replay.summary;

  // Ground plan geometry.
  const [zl, zr, zn, zf] = replay.sceneLabel.zoneBounds;
  const [zx1, zz1] = mapGround(zl, zn);
  const [zx2, zz2] = mapGround(zr, zf);
  const [camX, camZ] = mapGround(
    replay.sceneLabel.cameraPosition[0],
    replay.sceneLabel.cameraPosition[2],
  );
  const [tgtX, tgtZ] = mapGround(
    replay.sceneLabel.cameraTarget[0],
    replay.sceneLabel.cameraTarget[2],
  );
  const pathPoints = replay.sceneLabel.path
    .map(([, px, pz]) => mapGround(px, pz).join(","))
    .join(" ");
  const [curX, curZ] = mapGround(active.groundM[0], active.groundM[1]);
  const [bestX, bestZ] = mapGround(
    replay.segments[bestSeg].groundM[0],
    replay.segments[bestSeg].groundM[1],
  );

  // Projected scripted position and diagnostic boxes in 160x90 image coordinates.
  const [projU, projV] = active.projectedPx;
  const activeBoxes =
    active.peakBoxes.length > 0 ? active.peakBoxes : active.approachBoxes;
  const boxSourceLabel =
    active.peakBoxes.length > 0
      ? "Peak diagnostic probe (pixel=20, min=8)"
      : active.approachBoxes.length > 0
        ? "Approach diagnostic probe (pixel=15, min=6)"
        : "None in canonical or diagnostic probes";

  return (
    <section
      id="wildlife-unclassified"
      className="section"
      data-wildlife-unclassified-digest={replay.digest}
      aria-labelledby="wildlife-unclassified-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("wildlife-unclassified")}</span>
              <i aria-hidden="true" />
              <span className="micro">Unclassified wildlife</span>
            </p>
            <h3 className="display-3" id="wildlife-unclassified-title">
              <Lit text="Why the raccoon went [unclassified]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              The authored scene script names a raccoon crossing the garden bins zone, but the
              surveillance record never reads the script. On the current 48-frame garden import,
              the canonical watch pipeline produces zero foreground boxes, zero confirmed zone
              tracks, and zero detector runs while explicitly keeping physical absence uncertified.
            </p>
            <p className="prose">
              Two diagnostic probes on the exact same import show why: the animal occupies fewer
              than sixteen contiguous foreground pixels at 160 by 90, and even when lowered
              thresholds trigger pure-Rust YOLOX-Nano, the model has no raccoon class in COCO-80,
              returns zero detections on the best available frame, and fails IoU association on an
              unrelated background bird box earlier in the walk.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <div className={s.splitBanners} aria-label="Scene label separated from native FSS evidence">
            <article className={s.bannerScene} data-scene-label="separate">
              <div className={s.bannerHead}>
                <span className={s.eyebrow}>Authored scene label (not an FSS output)</span>
                <Badge kind="staged">Scene script</Badge>
              </div>
              <p className={s.bannerValue}>
                {replay.sceneLabel.subject} ({replay.sceneLabel.kind})
              </p>
              <p className={s.bannerNote}>
                Scripted walk at {replay.sceneLabel.localTime} through{" "}
                <strong>{replay.sceneLabel.zoneName}</strong> (ground x {zl}..{zr} m, z {zn}..{zf} m).
                Held strictly separate from native evidence.
              </p>
            </article>

            <article className={s.bannerNative} data-native-result="unchanged-zero-tracks">
              <div className={s.bannerHead}>
                <span className={s.eyebrow}>Current wildlife import (canonical FSS watch)</span>
                <Badge kind="measured">0 confirmed tracks</Badge>
              </div>
              <p className={s.bannerValue}>
                {canonical.eventKind} / {canonical.eventState}
              </p>
              <p className={s.bannerNote}>
                <strong>{canonical.foregroundBoxes}</strong> foreground boxes,{" "}
                <strong>{canonical.confirmedTracks}</strong> confirmed zone tracks,{" "}
                <strong>{canonical.candidateCount}</strong> candidates,{" "}
                <strong>{canonical.inferenceCount}</strong> detector runs.{" "}
                <code>absence_certifiable: false</code>.
              </p>
            </article>
          </div>

      <div className={s.controlsBar}>
        <button
          type="button"
          className={`${s.advanceBtn} ${isBest ? s.advanceBtnActive : ""}`}
          data-action="advance-best-record"
          onClick={() => setSegment(bestSeg)}
        >
          {isBest
            ? `At best available record (seg ${bestSeg}, ${fmtSeconds(replay.bestAvailableRecord.seconds)})`
            : `Advance to best available record (seg ${bestSeg}, ${fmtSeconds(replay.bestAvailableRecord.seconds)})`}
        </button>

        <div className={s.modeGroup} role="group" aria-label="Picture display mode">
          <button
            type="button"
            className={`${s.chip} ${viewMode === "still" ? s.chipActive : ""}`}
            aria-pressed={viewMode === "still"}
            onClick={() => setViewMode("still")}
          >
            Imported JPEG plate
          </button>
          <button
            type="button"
            className={`${s.chip} ${viewMode === "video" ? s.chipActive : ""}`}
            aria-pressed={viewMode === "video"}
            onClick={() => setViewMode("video")}
          >
            Source film (768x432)
          </button>
          <button
            type="button"
            className={`${s.chip} ${showOverlay ? s.chipActive : ""}`}
            aria-pressed={showOverlay}
            onClick={() => setShowOverlay((v) => !v)}
          >
            {showOverlay ? "Hide path & probe boxes" : "Show path & probe boxes"}
          </button>
        </div>
      </div>

      <div className={s.scrubberCard}>
        <div className={s.scrubberTop}>
          <label htmlFor="wildlife-seg-slider" className={s.scrubberLabel}>
            Segment <strong>{segment}</strong> of 47 ({fmtSeconds(active.seconds)} of 12.00 s)
          </label>
          <span className={s.scrubberState} data-active-segment={segment}>
            Scripted: {active.inZone ? "inside Garden bins zone" : "outside zone"} ·{" "}
            {active.visible ? "line-of-sight clear" : "bin occlusion / off-path"} · Native:{" "}
            <strong>0 confirmed zone tracks</strong>
          </span>
        </div>
        <input
          id="wildlife-seg-slider"
          type="range"
          min={0}
          max={47}
          step={1}
          value={segment}
          onChange={(e) => setSegment(Number(e.target.value))}
          className={s.slider}
        />
        <div className={s.momentRow}>
          {KEY_MOMENTS.map((m) => (
            <button
              key={m.seg}
              type="button"
              data-jump-segment={m.seg}
              className={`${s.momentBtn} ${segment === m.seg ? s.momentBtnActive : ""}`}
              onClick={() => setSegment(m.seg)}
            >
              <span>{m.label}</span>
            </button>
          ))}
        </div>
      </div>

      <div className={s.stageGrid}>
        <Figure
          as="div"
          className={s.figCard}
          eyebrow={
            viewMode === "video"
              ? "Verified source film (768x432)"
              : exactStill
                ? `Exact imported MJPEG plate · segment ${segment}`
                : `Nearest imported MJPEG plate · segment ${nearestStillSeg} (selected ${segment})`
          }
          title={
            isBest
              ? "Best available record: beside the bins, class still unknown."
              : `Garden camera at ${fmtSeconds(active.seconds)} (canonical: 0 tracks).`
          }
          badge={<Badge kind="measured">Native import</Badge>}
        >
          <div className={s.mediaBox}>
            {viewMode === "video" ? (
              filmState.source ? (
                <video
                  ref={videoRef}
                  src={filmState.source}
                  muted
                  playsInline
                  preload="auto"
                  className={s.mediaImg}
                  onLoadedMetadata={(e) => {
                    e.currentTarget.pause();
                    e.currentTarget.currentTime = active.seconds;
                  }}
                />
              ) : (
                <>
                  <img
                    loading="lazy"
                    src={stillUrl}
                    alt={`Garden camera imported JPEG plate at segment ${nearestStillSeg}`}
                    className={s.mediaImg}
                  />
                  <FilmFailure message={filmState.failure} retry={filmState.retry} />
                </>
              )
            ) : (
              <img
                loading="lazy"
                src={stillUrl}
                alt={`Garden camera imported JPEG plate at segment ${nearestStillSeg}`}
                className={s.mediaImg}
              />
            )}

            {showOverlay && (
              <svg
                viewBox="0 0 160 90"
                className={s.overlaySvg}
                aria-label="Projected scripted path and diagnostic foreground overlay"
              >
                <polyline
                  points={replay.segments
                    .map((row) => `${row.projectedPx[0]},${row.projectedPx[1]}`)
                    .join(" ")}
                  fill="none"
                  stroke="rgba(164, 215, 212, 0.55)"
                  strokeWidth="0.9"
                  strokeDasharray="2 2"
                />
                <circle
                  cx={projU}
                  cy={projV}
                  r="3.2"
                  fill="none"
                  stroke="#a4d7d4"
                  strokeWidth="1.2"
                />
                <circle cx={projU} cy={projV} r="1.1" fill="#a4d7d4" />

                {activeBoxes.map((b, idx) => {
                  const [cx, cy, w, h] = b.cxcywh;
                  return (
                    <rect
                      key={`${b.trackId}-${idx}`}
                      x={cx - w / 2}
                      y={cy - h / 2}
                      width={w}
                      height={h}
                      fill="rgba(255, 188, 134, 0.18)"
                      stroke="#ffbc86"
                      strokeWidth="1"
                    />
                  );
                })}

                {active.approachModelDetections.map((d, idx) => (
                  <g key={`det-${idx}`}>
                    <rect
                      x={d.boxPx.x}
                      y={d.boxPx.y}
                      width={d.boxPx.w}
                      height={d.boxPx.h}
                      fill="rgba(235, 118, 118, 0.10)"
                      stroke="#eb7676"
                      strokeWidth="1"
                      strokeDasharray="3 2"
                    />
                    <text
                      x={Math.min(118, Math.max(2, d.boxPx.x + 2))}
                      y={Math.max(9, d.boxPx.y + 8)}
                      fill="#ffb4b4"
                      fontSize="6.5"
                      fontFamily="monospace"
                    >
                      {d.label} {d.score.toFixed(2)} (no IoU match)
                    </text>
                  </g>
                ))}
              </svg>
            )}
          </div>

          <div className={s.legendRow}>
            <span className={s.legendItem}>
              <i className={s.swatchPath} /> Scripted projection ({projU.toFixed(1)}, {projV.toFixed(1)} px)
            </span>
            <span className={s.legendItem}>
              <i className={s.swatchFg} /> Diagnostic foreground ({activeBoxes.length} box
              {activeBoxes.length === 1 ? "" : "es"})
            </span>
            <span className={s.legendItem}>
              <i className={s.swatchDet} /> Unassociated YOLOX-Nano box (
              {active.approachModelDetections.length})
            </span>
          </div>

          <dl className={s.readoutGrid}>
            <div>
              <dt>Canonical watch at seg {segment}</dt>
              <dd>
                0 foreground boxes · 0 tracks ({active.canonicalStatus.replaceAll("_", " ")})
              </dd>
            </div>
            <div>
              <dt>Diagnostic foreground trace</dt>
              <dd>{boxSourceLabel}</dd>
            </div>
            <div>
              <dt>Model result at seg {segment}</dt>
              <dd data-model-readout="true">
                {active.peakModelEvaluated
                  ? `MOD-YOLOXNANO-001 ran (${formatMacs(peakProbe.executedMacs)}): 0 detections, no class guessed`
                  : active.approachModelEvaluated
                    ? `MOD-YOLOXNANO-001 ran: background ${active.approachModelDetections[0]?.label ?? "none"} (${active.approachModelDetections[0]?.score ?? 0}) rejected (no_association, supports: false)`
                    : "Not evaluated by canonical watch (0 cascade triggers)"}
              </dd>
            </div>
            <div>
              <dt>Best-record boundary</dt>
              <dd>
                Event class stays <code>unclassified</code>; state stays{" "}
                <code>indeterminate</code>; COCO-80 has no raccoon label.
              </dd>
            </div>
          </dl>
        </Figure>

        <Figure
          as="div"
          className={s.figCard}
          eyebrow="Scripted garden ground plan (metres)"
          title="Where the scripted path crosses the Garden bins zone."
          badge={<Badge kind="staged">Ground truth path</Badge>}
        >
          <svg
            viewBox="0 0 320 240"
            className={s.planSvg}
            aria-label="Top-down map of the garden camera, Garden bins zone, and scripted raccoon trajectory"
          >
            <rect x="0" y="0" width="320" height="240" fill="#101518" rx="6" />
            <polygon
              points={`${camX},${camZ} ${zx1 - 12},${zz2 + 40} ${zx2 + 24},${zz2 + 30}`}
              fill="rgba(164, 215, 212, 0.06)"
              stroke="rgba(164, 215, 212, 0.2)"
              strokeWidth="1"
            />
            <rect
              x={zx1}
              y={zz1}
              width={zx2 - zx1}
              height={zz2 - zz1}
              fill="rgba(216, 244, 123, 0.10)"
              stroke="#d8f47b"
              strokeWidth="1.2"
              strokeDasharray="4 3"
            />
            <text x={zx1 + 6} y={zz1 + 14} fill="#d8f47b" fontSize="10" fontFamily="monospace">
              Garden bins zone
            </text>
            <polyline
              points={pathPoints}
              fill="none"
              stroke="#a4d7d4"
              strokeWidth="2"
              strokeLinecap="round"
              strokeLinejoin="round"
            />
            <line
              x1={camX}
              y1={camZ}
              x2={tgtX}
              y2={tgtZ}
              stroke="rgba(255,255,255,0.22)"
              strokeWidth="1"
              strokeDasharray="2 3"
            />
            <circle cx={camX} cy={camZ} r="5" fill="#f3f5f7" />
            <text x={camX + 8} y={camZ + 4} fill="#f3f5f7" fontSize="10" fontFamily="monospace">
              Garden camera
            </text>
            <circle
              cx={bestX}
              cy={bestZ}
              r="7"
              fill="none"
              stroke="#ffbc86"
              strokeWidth="1.5"
              strokeDasharray="2 2"
            />
            <text x={bestX + 10} y={bestZ - 6} fill="#ffbc86" fontSize="9.5" fontFamily="monospace">
              Best record (7.25 s)
            </text>
            <circle cx={curX} cy={curZ} r="5.5" fill="#a4d7d4" stroke="#0c1114" strokeWidth="1.5" />
          </svg>

          <dl className={s.readoutGrid}>
            <div>
              <dt>Scripted coordinates</dt>
              <dd>
                x = {active.groundM[0].toFixed(2)} m, z = {active.groundM[1].toFixed(2)} m
              </dd>
            </div>
            <div>
              <dt>Coverage witness (canonical)</dt>
              <dd>
                Segs {canonical.witnessRange[0]}..{canonical.witnessRange[1]} ({canonical.witnessFrames}{" "}
                frames), warmup 0..3, latency 46..47
              </dd>
            </div>
          </dl>
        </Figure>
      </div>

      <div className={s.tableWrap}>
        <h4 className={s.subhead}>
          Same wildlife import ({shortDigest(replay.importIdentity)}), three native runs
        </h4>
        <div className={s.tableScroll}>
          <table className={s.table}>
            <thead>
              <tr>
                <th>Native run</th>
                <th>Foreground gate</th>
                <th>Boxes / tracks</th>
                <th>MOD-YOLOXNANO-001</th>
                <th>Event class &amp; state</th>
              </tr>
            </thead>
            <tbody>
              <tr className={s.rowCanonical}>
                <td>
                  <strong>Canonical default watch</strong>
                  <div className={s.rowSub}>Matches public/evidence/wildlife.json</div>
                </td>
                <td>pixel=25, min=16, hits=3</td>
                <td>
                  <strong>0</strong> boxes / <strong>0</strong> confirmed tracks
                </td>
                <td>0 runs (48 skipped; 0 triggers)</td>
                <td>
                  <code>unclassified</code> / <code>indeterminate</code>
                </td>
              </tr>
              <tr>
                <td>
                  <strong>Diagnostic peak probe</strong>
                  <div className={s.rowSub}>Same import, seg 29 (+7.25 s)</div>
                </td>
                <td>{peakProbe.settings}</td>
                <td>
                  {peakProbe.foregroundBoxes} boxes / {peakProbe.confirmedTracks} diagnostic tracks
                </td>
                <td>
                  1 run ({formatMacs(peakProbe.executedMacs)}): <strong>0 detections</strong> (
                  <code>{peakProbe.classEvidenceOutcome}</code>)
                </td>
                <td>
                  <code>{peakProbe.eventKind}</code> / <code>{peakProbe.eventState}</code>
                </td>
              </tr>
              <tr>
                <td>
                  <strong>Diagnostic approach probe</strong>
                  <div className={s.rowSub}>Same import, segs 14 &amp; 15 (+3.50 s)</div>
                </td>
                <td>{approachProbe.settings}</td>
                <td>
                  {approachProbe.foregroundBoxes} boxes / {approachProbe.confirmedTracks} diagnostic
                  tracks
                </td>
                <td>
                  2 runs ({formatMacs(approachProbe.executedMacs)}): background{" "}
                  <code>{approachProbe.segment14Detections[0]?.label}</code>{" "}
                  {approachProbe.segment14Detections[0]?.score.toFixed(3)} rejected (
                  <code>{approachProbe.classEvidenceOutcome}</code>)
                </td>
                <td>
                  <code>{approachProbe.eventKind}</code> / <code>{approachProbe.eventState}</code>
                </td>
              </tr>
            </tbody>
          </table>
        </div>
      </div>

      <div className={s.proofFooter}>
        <p className={s.proofLead}>
          <strong>Verified native receipts</strong> (import{" "}
          <code>{shortDigest(replay.importIdentity)}</code>, witness{" "}
          <code>{shortDigest(canonical.witnessDigest)}</code>, detector{" "}
          <code>{replay.detectorPackage.modelId}</code> COCO-80):
        </p>
        <ul className={s.linkList}>
          {replay.links.map((item) => (
            <li key={item.href}>
              <a href={item.href}>{item.label}</a>
            </li>
          ))}
        </ul>
      </div>
        </div>
      </div>
    </section>
  );
}

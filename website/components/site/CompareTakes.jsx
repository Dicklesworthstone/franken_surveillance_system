"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { sectionIndex } from "./chapters";
import { FilmFailure, useFilm } from "./Feed";
import { Badge, Figure, Lit } from "./ui";
import s from "./CompareTakes.module.css";

function resolveTakeSegmentEvidence(replay, takeId, segment, includeRequested = true) {
  const take = replay.takes[takeId];
  const cell = take.comparisons[String(segment)];
  const ownOnly = (list) =>
    list.filter(
      (b) => b.takeId === takeId && b.importIdentity === take.importIdentity && b.segment === segment,
    );

  if (cell.motionTriggeredStatus === "inferred") {
    const dets = ownOnly(cell.motionDetections);
    return {
      takeId,
      importIdentity: take.importIdentity,
      segment,
      source: "motion_triggered_watch",
      missingMotionSample: false,
      detections: dets,
      summary: `Motion-triggered watch inferred segment ${segment} (${dets.length} detections).`,
    };
  }
  const req = ownOnly(cell.requestedDetections);
  if (includeRequested && req.length > 0) {
    return {
      takeId,
      importIdentity: take.importIdentity,
      segment,
      source: cell.requestedSourceKind,
      missingMotionSample: true,
      detections: req,
      summary: `Motion-triggered watch skipped segment ${segment} (${cell.motionTriggeredStatus}); showing ${cell.requestedSourceLabel} (${req.length} detections).`,
    };
  }
  return {
    takeId,
    importIdentity: take.importIdentity,
    segment,
    source: "none",
    missingMotionSample: true,
    detections: [],
    summary: `No motion-triggered sample at segment ${segment} (${cell.motionTriggeredStatus}) and no separate inspection selected for this view.`,
  };
}

function shortHex(h, n = 12) {
  if (!h) return "";
  return `${h.replace(/^sha256:/, "").slice(0, n)}...`;
}

function TakePlate({
  take,
  segment,
  evidence,
  playing,
  mediaMode,
  showBoxes,
  filmState,
  videoRef,
}) {
  const segInfo = take.segments[String(segment)];
  const isEarlier = take.id === "earlier";
  const imgSrc = mediaMode === "native" ? segInfo.nativeUrl : segInfo.filmStillUrl;

  return (
    <article
      className={`${s.takeCard} ${isEarlier ? s.takeEarlier : s.takeCurrent}`}
      data-take-card={take.id}
      data-take-import={take.importIdentity}
    >
      <div className={s.takeHead}>
        <div>
          <span className={s.takeTag}>
            {isEarlier ? "Earlier take" : "Current take"} · {take.title}
          </span>
          <p className={s.takeImport}>
            Import <code>{shortHex(take.importIdentity, 14)}</code> · seg{" "}
            <strong>{segment}</strong> ({segInfo.seconds.toFixed(2)} s · film frame #
            {segInfo.filmFrame})
          </p>
        </div>
        <Badge kind={evidence.missingMotionSample ? "staged" : "measured"}>
          {evidence.missingMotionSample ? "Watch skipped" : "Watch inferred"}
        </Badge>
      </div>

      <div className={s.mediaStage}>
        {mediaMode === "film" ? (
          filmState.source ? (
            <video
              ref={videoRef}
              src={filmState.source}
              muted
              playsInline
              loop
              preload="auto"
              className={s.media}
              onLoadedMetadata={(e) => {
                e.currentTarget.currentTime = segInfo.seconds;
                if (playing) {
                  e.currentTarget.play().catch(() => {});
                } else {
                  e.currentTarget.pause();
                }
              }}
            />
          ) : (
            <>
              <img
                loading="lazy"
                src={segInfo.filmStillUrl}
                alt={`${take.title} garden camera at ${segInfo.seconds.toFixed(2)} seconds`}
                className={s.media}
              />
              <FilmFailure message={filmState.failure} retry={filmState.retry} />
            </>
          )
        ) : (
          <img
            loading="lazy"
            src={imgSrc}
            alt={`${take.title} garden camera at ${segInfo.seconds.toFixed(2)} seconds`}
            className={`${s.media} ${mediaMode === "native" ? s.mediaPixel : ""}`}
          />
        )}

        {showBoxes && !playing && (
          <svg
            viewBox="0 0 160 90"
            className={s.boxSvg}
            aria-label={`Native MOD-YOLOXNANO-001 detections bound to ${take.title} at ${segInfo.seconds.toFixed(2)} s`}
          >
            {evidence.detections.map((d, idx) => {
              const isBicycle = d.label === "bicycle";
              return (
                <g key={`${d.takeId}-${d.segment}-${d.label}-${idx}`}>
                  <rect
                    x={d.boxPx.x}
                    y={d.boxPx.y}
                    width={d.boxPx.w}
                    height={d.boxPx.h}
                    fill={isBicycle ? "rgba(235, 118, 118, 0.16)" : "rgba(164, 215, 212, 0.12)"}
                    stroke={isBicycle ? "#eb7676" : "#a4d7d4"}
                    strokeWidth="1.1"
                    strokeDasharray={isBicycle ? "3 2" : undefined}
                  />
                  <text
                    x={Math.min(116, Math.max(2, d.boxPx.x + 1.5))}
                    y={Math.max(8, isBicycle ? d.boxPx.y + d.boxPx.h - 2 : d.boxPx.y + 7)}
                    fill={isBicycle ? "#ffb4b4" : "#d8f4f2"}
                    fontSize="6.5"
                    fontFamily="monospace"
                  >
                    {d.label} {d.score.toFixed(2)}
                  </text>
                </g>
              );
            })}
          </svg>
        )}
      </div>

      <div className={s.evPanel} data-take-evidence={take.id}>
        <p className={s.evSummary}>{evidence.summary}</p>
        {evidence.detections.length > 0 ? (
          <ul className={s.detList}>
            {evidence.detections.map((d, i) => (
              <li
                key={`${d.label}-${i}`}
                className={d.label === "bicycle" ? s.detWarn : s.detOk}
              >
                <strong>{d.label}</strong> ({d.score.toFixed(3)}) · box [{d.boxPx.x}, {d.boxPx.y},{" "}
                {d.boxPx.w}x{d.boxPx.h}] · bound to{" "}
                <code>{shortHex(d.importIdentity, 10)}</code>
              </li>
            ))}
          </ul>
        ) : (
          <p className={s.emptyDet}>
            Zero detections attached for this view. Labels from the other take are never copied
            across imports.
          </p>
        )}
      </div>

      <div className={s.proofLinks}>
        <a href={take.watchUrl}>Canonical watch JSON</a>
        {take.comparisons[String(segment)].requestedReportUrl && (
          <a href={take.comparisons[String(segment)].requestedReportUrl}>
            {segment === 4 ? "Requested seg-4 report" : "Extended seg-7 report"}
          </a>
        )}
        <a href={segInfo.nativeUrl}>160x90 extract</a>
        <a href={segInfo.extractReceiptUrl}>fss-file receipt</a>
        <a href={take.filmUrl}>Source MP4</a>
      </div>
    </article>
  );
}

export default function CompareTakes({ replay }) {
  // Start paused at 1.75 s (seg 7) so visitors immediately see the earlier bicycle proposal vs current frame.
  const [segment, setSegment] = useState(replay.defaultStopSegment);
  const [layout, setLayout] = useState("split"); // "split" | "single"
  const [activeTakeId, setActiveTakeId] = useState("earlier");
  const [includeRequested, setIncludeRequested] = useState(true);
  const [mediaMode, setMediaMode] = useState("still"); // "still" | "native" | "film"
  const [playing, setPlaying] = useState(false);
  const [showBoxes, setShowBoxes] = useState(true);

  const earlierVidRef = useRef(null);
  const currentVidRef = useRef(null);

  const earlierCamera = useMemo(
    () => ({
      video: replay.takes.earlier.filmUrl,
      videoDigest: replay.takes.earlier.filmSha256,
    }),
    [replay.takes.earlier.filmSha256, replay.takes.earlier.filmUrl],
  );
  const currentCamera = useMemo(
    () => ({
      video: replay.takes.current.filmUrl,
      videoDigest: replay.takes.current.filmSha256,
    }),
    [replay.takes.current.filmSha256, replay.takes.current.filmUrl],
  );

  const wantFilms = mediaMode === "film";
  const earlierFilm = useFilm(earlierCamera, wantFilms);
  const currentFilm = useFilm(currentCamera, wantFilms);

  const targetSeconds = segment / replay.nativeFps;

  // Synchronize both videos when playing/pausing or jumping to 1.00 s / 1.75 s.
  useEffect(() => {
    if (mediaMode !== "film") return;
    for (const ref of [earlierVidRef, currentVidRef]) {
      const vid = ref.current;
      if (!vid || vid.readyState < 1) continue;
      if (playing) {
        vid.play().catch(() => {});
      } else {
        vid.pause();
        try {
          vid.currentTime = targetSeconds;
        } catch {
          // Wait for metadata.
        }
      }
    }
  }, [mediaMode, playing, targetSeconds, earlierFilm.source, currentFilm.source]);

  const earlierEvidence = resolveTakeSegmentEvidence(replay, "earlier", segment, includeRequested);
  const currentEvidence = resolveTakeSegmentEvidence(replay, "current", segment, includeRequested);

  const selectSegment = (seg) => {
    setPlaying(false);
    setSegment(seg);
  };

  return (
    <section
      id="compare-takes"
      className="section"
      data-compare-takes-digest={replay.digest}
      aria-labelledby="compare-takes-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("compare-takes")}</span>
              <i aria-hidden="true" />
              <span className="micro">Two takes, one camera</span>
            </p>
            <h3 className="display-3" id="compare-takes-title">
              <Lit text="Compare two performances of [the same pass]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Hold the garden camera pose, bounce-pass physics, and pinned YOLOX-Nano weights
              identical while swapping only the actor arm-and-torso animation. Because each take
              is an independent recording with its own <code>import_identity</code>, the cheap
              motion gate triggers on different frames and labels never transfer between takes.
            </p>
            <p className="prose">
              Paused at 1.75 seconds (segment 7), the earlier take triggered YOLOX-Nano and
              emitted a spurious <code>bicycle</code> (0.386) proposal alongside two people.
              In the improved animation, the canonical watch cascade skipped segment 7 entirely,
              and inspecting both 1.00 s and 1.75 s directly yields two people with zero bicycle
              proposals.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <div className={s.toolbar}>
            <div className={s.group} role="group" aria-label="Comparison timestamp">
              <button
                type="button"
                data-cue-segment="4"
                className={`${s.chip} ${segment === 4 ? s.chipActive : ""}`}
                aria-pressed={segment === 4}
                onClick={() => selectSegment(4)}
              >
                1.00 s (seg 4)
              </button>
              <button
                type="button"
                data-cue-segment="7"
                className={`${s.chip} ${segment === 7 ? s.chipActive : ""}`}
                aria-pressed={segment === 7}
                onClick={() => selectSegment(7)}
              >
                1.75 s (seg 7 · stop)
              </button>
            </div>

            <div className={s.group} role="group" aria-label="Take layout and paused switch">
              <button
                type="button"
                data-layout="split"
                className={`${s.chip} ${layout === "split" ? s.chipActive : ""}`}
                aria-pressed={layout === "split"}
                onClick={() => setLayout("split")}
              >
                Side-by-side
              </button>
              <button
                type="button"
                data-layout="single"
                className={`${s.chip} ${layout === "single" ? s.chipActive : ""}`}
                aria-pressed={layout === "single"}
                onClick={() => setLayout("single")}
              >
                Switch while paused
              </button>
              {layout === "single" && (
                <>
                  <button
                    type="button"
                    data-switch-take="earlier"
                    className={`${s.chip} ${activeTakeId === "earlier" ? s.chipActive : ""}`}
                    aria-pressed={activeTakeId === "earlier"}
                    onClick={() => {
                      setPlaying(false);
                      setActiveTakeId("earlier");
                    }}
                  >
                    Earlier take
                  </button>
                  <button
                    type="button"
                    data-switch-take="current"
                    className={`${s.chip} ${activeTakeId === "current" ? s.chipActive : ""}`}
                    aria-pressed={activeTakeId === "current"}
                    onClick={() => {
                      setPlaying(false);
                      setActiveTakeId("current");
                    }}
                  >
                    Current take
                  </button>
                </>
              )}
            </div>

            <div className={s.group} role="group" aria-label="Evidence and playback options">
              <button
                type="button"
                data-toggle-requested="true"
                className={`${s.chip} ${includeRequested ? s.chipActive : ""}`}
                aria-pressed={includeRequested}
                onClick={() => setIncludeRequested((v) => !v)}
              >
                {includeRequested ? "Showing requested inspections" : "Motion-triggered watch only"}
              </button>
              <button
                type="button"
                className={`${s.chip} ${mediaMode === "still" ? s.chipActive : ""}`}
                aria-pressed={mediaMode === "still"}
                onClick={() => {
                  setPlaying(false);
                  setMediaMode("still");
                }}
              >
                896x504 stills
              </button>
              <button
                type="button"
                className={`${s.chip} ${mediaMode === "native" ? s.chipActive : ""}`}
                aria-pressed={mediaMode === "native"}
                onClick={() => {
                  setPlaying(false);
                  setMediaMode("native");
                }}
              >
                160x90 extracts
              </button>
              <button
                type="button"
                data-action="sync-films"
                className={`${s.chip} ${mediaMode === "film" ? s.chipActive : ""}`}
                aria-pressed={mediaMode === "film"}
                onClick={() => setMediaMode("film")}
              >
                Synced MP4s
              </button>
              {mediaMode === "film" && (
                <button
                  type="button"
                  data-action="toggle-play"
                  className={s.playBtn}
                  onClick={() => setPlaying((p) => !p)}
                >
                  {playing ? "Pause at cue" : "Play synced"}
                </button>
              )}
              <button
                type="button"
                className={`${s.chip} ${showBoxes ? s.chipActive : ""}`}
                aria-pressed={showBoxes}
                onClick={() => setShowBoxes((v) => !v)}
              >
                {showBoxes ? "Hide boxes" : "Show boxes"}
              </button>
            </div>
          </div>

          <Figure
            as="div"
            className={s.figWrap}
            eyebrow={`Garden camera · identical pose · paused at ${targetSeconds.toFixed(2)} s (seg ${segment})`}
            title={
              segment === 7
                ? "1.75 s comparison: earlier bicycle proposal vs current take (watch skipped seg 7)."
                : "1.00 s comparison: both canonical watches skipped seg 4; current take has a requested-frame inspection."
            }
            badge={<Badge kind="measured">Two independent imports</Badge>}
            note={`Scene objects: ${replay.cameraPose.sceneObjects.join(", ")}. Detector: ${replay.detectorPackage.modelId}. No label ever crosses import boundaries.`}
          >
            <div
              className={layout === "split" ? s.splitGrid : s.singleGrid}
              data-compare-segment={segment}
              data-compare-layout={layout}
              data-compare-paused={String(!playing)}
            >
              {(layout === "split" || activeTakeId === "earlier") && (
                <TakePlate
                  take={replay.takes.earlier}
                  segment={segment}
                  evidence={earlierEvidence}
                  playing={playing}
                  mediaMode={mediaMode}
                  showBoxes={showBoxes}
                  filmState={earlierFilm}
                  videoRef={earlierVidRef}
                />
              )}
              {(layout === "split" || activeTakeId === "current") && (
                <TakePlate
                  take={replay.takes.current}
                  segment={segment}
                  evidence={currentEvidence}
                  playing={playing}
                  mediaMode={mediaMode}
                  showBoxes={showBoxes}
                  filmState={currentFilm}
                  videoRef={currentVidRef}
                />
              )}
            </div>

            <div className={s.tableScroll}>
              <table className={s.table}>
                <thead>
                  <tr>
                    <th>Independent import</th>
                    <th>Motion-triggered frames</th>
                    <th>1.00 s (seg 4)</th>
                    <th>1.75 s (seg 7)</th>
                  </tr>
                </thead>
                <tbody>
                  <tr>
                    <td>
                      <strong>Earlier take</strong>
                      <div className={s.sub}>
                        <code>{shortHex(replay.takes.earlier.importIdentity, 14)}</code>
                      </div>
                    </td>
                    <td>
                      Inferred: segs {replay.takes.earlier.inferredSegments.join(", ")} · Budget
                      skipped:{" "}
                      {replay.takes.earlier.budgetSkippedSegments.length
                        ? replay.takes.earlier.budgetSkippedSegments.join(", ")
                        : "none"}
                    </td>
                    <td>
                      <strong>Missing motion sample</strong> (<code>cascade_skipped</code>; no
                      requested-frame report)
                    </td>
                    <td>
                      <strong>Motion-triggered</strong>: person (0.821), person (0.797),{" "}
                      <strong className={s.warnText}>bicycle (0.386)</strong>
                    </td>
                  </tr>
                  <tr>
                    <td>
                      <strong>Current take</strong>
                      <div className={s.sub}>
                        <code>{shortHex(replay.takes.current.importIdentity, 14)}</code>
                      </div>
                    </td>
                    <td>
                      Inferred: segs {replay.takes.current.inferredSegments.join(", ")} · Budget
                      skipped:{" "}
                      {replay.takes.current.budgetSkippedSegments.length
                        ? replay.takes.current.budgetSkippedSegments.join(", ")
                        : "none"}
                    </td>
                    <td>
                      <strong>Missing motion sample</strong> (<code>cascade_skipped</code>) ·
                      Requested-frame report: person (0.810), person (0.801)
                    </td>
                    <td>
                      <strong>Missing motion sample</strong> (<code>cascade_skipped</code>) ·
                      Extended cascade: person (0.854), person (0.822), 0 bicycle
                    </td>
                  </tr>
                </tbody>
              </table>
            </div>

            <p className={s.manifestRow}>
              Full manifest: <a href={replay.manifestUrl}>compare-takes/replay.json</a> · Digest{" "}
              <code>{replay.digest}</code>
            </p>
          </Figure>
        </div>
      </div>
    </section>
  );
}

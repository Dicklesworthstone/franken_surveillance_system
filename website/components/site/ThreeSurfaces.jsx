"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { sectionIndex } from "./chapters";
import { FilmFailure, useFilm } from "./Feed";
import { Badge, Figure, Lit } from "./ui";
import s from "./ThreeSurfaces.module.css";

function shortHex(h, n = 12) {
  return `${(h || "").replace(/^sha256:/, "").slice(0, n)}...`;
}

// Map side-elevation court coordinates (x in [-2.35, +2.35] m, y in [0, 1.75] m) to SVG 560x220.
function elevPt(x, y) {
  const sx = ((x - -2.35) / (2.35 - -2.35)) * 500 + 30;
  const sy = 195 - (y / 1.75) * 168;
  return [Number(sx.toFixed(1)), Number(sy.toFixed(1))];
}

export default function ThreeSurfaces({ replay }) {
  // Start at Catch plane (cue index 4, t = 1.5516 s) where one-contact catch vs miss is sharpest.
  const [cueIdx, setCueIdx] = useState(4);
  const [focusId, setFocusId] = useState("hard");
  const [showVideos, setShowVideos] = useState(false);
  const [playing, setPlaying] = useState(false);

  const hardVidRef = useRef(null);
  const turfVidRef = useRef(null);

  const hardSurf = replay.surfaces.find((x) => x.id === "hard");
  const turfSurf = replay.surfaces.find((x) => x.id === "turf");
  const activeCue = replay.cues[cueIdx] ?? replay.cues[0];
  const focusedSurf = replay.surfaces.find((x) => x.id === focusId) ?? replay.surfaces[0];
  const focusedCueData = focusedSurf.cues[cueIdx];

  const hardCamera = useMemo(
    () => ({
      video: hardSurf.synchronizedFilm.url,
      videoDigest: hardSurf.synchronizedFilm.sha256,
    }),
    [hardSurf.synchronizedFilm.sha256, hardSurf.synchronizedFilm.url],
  );
  const turfCamera = useMemo(
    () => ({
      video: turfSurf.synchronizedFilm.url,
      videoDigest: turfSurf.synchronizedFilm.sha256,
    }),
    [turfSurf.synchronizedFilm.sha256, turfSurf.synchronizedFilm.url],
  );

  const hardFilm = useFilm(hardCamera, showVideos);
  const turfFilm = useFilm(turfCamera, showVideos);

  const relativeCueSec = Math.max(
    0,
    Math.min(
      hardSurf.synchronizedFilm.durationSeconds - 0.04,
      activeCue.time - hardSurf.synchronizedFilm.startSeconds,
    ),
  );

  useEffect(() => {
    if (!showVideos) return;
    for (const ref of [hardVidRef, turfVidRef]) {
      const vid = ref.current;
      if (!vid || vid.readyState < 1) continue;
      if (playing) {
        vid.play().catch(() => {});
      } else {
        vid.pause();
        try {
          vid.currentTime = relativeCueSec;
        } catch {
          // Wait for metadata.
        }
      }
    }
  }, [showVideos, playing, relativeCueSec, hardFilm.source, turfFilm.source]);

  const onKeyControl = (e) => {
    if (e.key === "ArrowRight") {
      e.preventDefault();
      setPlaying(false);
      setCueIdx((i) => (i + 1) % replay.cues.length);
    } else if (e.key === "ArrowLeft") {
      e.preventDefault();
      setPlaying(false);
      setCueIdx((i) => (i - 1 + replay.cues.length) % replay.cues.length);
    } else if (e.key === "1") {
      setFocusId("hard");
    } else if (e.key === "2") {
      setFocusId("rubber");
    } else if (e.key === "3") {
      setFocusId("turf");
    } else if (e.key === "ArrowDown" || e.key === "ArrowUp") {
      e.preventDefault();
      const idx = replay.surfaces.findIndex((x) => x.id === focusId);
      const next =
        e.key === "ArrowDown"
          ? (idx + 1) % replay.surfaces.length
          : (idx - 1 + replay.surfaces.length) % replay.surfaces.length;
      setFocusId(replay.surfaces[next].id);
    }
  };

  const fixed = replay.fixedPassParameters;
  const [floorX1, floorY] = elevPt(-2.3, 0);
  const [floorX2] = elevPt(2.3, 0);
  const [catchX, catchTopY] = elevPt(1.67, 1.56);
  const [, catchBotY] = elevPt(1.67, 0.57);
  const [passerX] = elevPt(-1.56, 0);

  return (
    <section
      id="three-surfaces"
      className="section"
      data-three-surfaces-digest={replay.digest}
      aria-labelledby="three-surfaces-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("three-surfaces")}</span>
              <i aria-hidden="true" />
              <span className="micro">Restitution &amp; contact physics</span>
            </p>
            <h3 className="display-3" id="three-surfaces-title">
              <Lit text="One pass on [three surfaces]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Hold the release instant ({fixed.releaseSeconds.toFixed(2)} s), horizontal speed (
              {fixed.speedMps.toFixed(1)} m/s), player spacing ({fixed.spacingM.toFixed(1)} m),
              passer height ({fixed.passerHeightM.toFixed(1)} m), and courtyard camera geometry
              strictly constant while varying only the authored floor restitution coefficient{" "}
              <code>e</code>.
            </p>
            <p className="prose">
              Every trajectory hits the floor at the exact same free-flight first-contact instant (
              {hardSurf.physics.firstContactSeconds.toFixed(3)} s), then diverges purely from
              rebound energy: hard court (<code>e = 0.82</code>) rises cleanly into a single-contact
              catch, damped rubber (<code>e = 0.62</code>) falls 8 cm below reach, and soft turf (
              <code>e = 0.39</code>) hits the floor a second time before reaching the receiver.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <div
            className={s.controlDeck}
            tabIndex={0}
            role="region"
            aria-label="Keyboard surface and cue comparator (use Left/Right arrows for cues, 1/2/3 or Up/Down for surfaces)"
            data-keyboard-deck="true"
            onKeyDown={onKeyControl}
          >
            <div className={s.fixedStrip}>
              <span>
                <strong>Fixed invariants:</strong> release {fixed.releaseSeconds.toFixed(2)} s ·
                speed {fixed.speedMps.toFixed(1)} m/s · spacing {fixed.spacingM.toFixed(1)} m ·
                height {fixed.passerHeightM.toFixed(1)} m · camera{" "}
                <code>{replay.camera.view}</code> (fov {replay.camera.fovDegrees}°)
              </span>
              <span className={s.kbdHint}>
                Keys: Left/Right = cue · 1/2/3 or Up/Down = surface
              </span>
            </div>

            <div className={s.cueRow} role="group" aria-label="Select synchronized time cue">
              {replay.cues.map((cue, idx) => (
                <button
                  key={cue.id}
                  type="button"
                  data-surface-cue={cue.id}
                  className={`${s.chip} ${cueIdx === idx ? s.chipActive : ""}`}
                  aria-pressed={cueIdx === idx}
                  onClick={() => {
                    setPlaying(false);
                    setCueIdx(idx);
                  }}
                >
                  {cue.label} ({cue.time.toFixed(3)} s)
                </button>
              ))}
            </div>

            <div className={s.surfaceRow} role="group" aria-label="Focus authored surface coefficient">
              {replay.surfaces.map((surf, idx) => (
                <button
                  key={surf.id}
                  type="button"
                  data-focus-surface={surf.id}
                  className={`${s.surfChip} ${focusId === surf.id ? s.surfChipActive : ""}`}
                  aria-pressed={focusId === surf.id}
                  onClick={() => setFocusId(surf.id)}
                >
                  <i className={s.swatch} style={{ background: surf.color }} />
                  <span>
                    {idx + 1}. {surf.name} (e = {surf.rebound.toFixed(2)}) ·{" "}
                    {surf.physics.caught ? "Caught" : "Missed"}
                  </span>
                </button>
              ))}
            </div>
          </div>

          <Figure
            as="div"
            className={s.figCard}
            eyebrow={`No-WebGL side elevation · cue ${activeCue.label} (${activeCue.time.toFixed(3)} s) · focused: ${focusedSurf.name} (e = ${focusedSurf.rebound.toFixed(2)})`}
            title={`All three free-flight trajectories plotted together: ${activeCue.note}`}
            badge={<Badge kind="measured">Exact free flight</Badge>}
            note="SVG elevation computed directly from the same analytical passAt(p, t) physics as the Three.js renders."
          >
            <div
              className={s.elevWrap}
              data-active-cue={activeCue.id}
              data-focused-surface={focusId}
            >
              <svg
                viewBox="0 0 560 220"
                className={s.elevSvg}
                role="img"
                aria-label="No-WebGL side elevation comparing hard court (e=0.82), damped rubber (e=0.62), and soft turf (e=0.39) trajectories"
              >
                <rect x="0" y="0" width="560" height="220" fill="#0f1417" rx="6" />
                {/* Court floor */}
                <line x1={floorX1} y1={floorY} x2={floorX2} y2={floorY} stroke="#8f8574" strokeWidth="2" />
                {/* Passer release vertical & Receiver catch reach envelope [0.57, 1.56] m */}
                <line
                  x1={passerX}
                  y1={28}
                  x2={passerX}
                  y2={floorY}
                  stroke="rgba(255,255,255,0.16)"
                  strokeDasharray="3 3"
                />
                <text x={passerX - 18} y={22} fill="rgba(220,228,234,0.75)" fontSize="9.5" fontFamily="monospace">
                  Release (0.80 s)
                </text>

                <rect
                  x={catchX - 7}
                  y={catchTopY}
                  width="14"
                  height={catchBotY - catchTopY}
                  fill="rgba(216, 244, 123, 0.14)"
                  stroke="#d8f47b"
                  strokeWidth="1.2"
                  strokeDasharray="3 2"
                />
                <text x={catchX - 58} y={catchTopY - 5} fill="#d8f47b" fontSize="9.5" fontFamily="monospace">
                  Catch reach (0.57..1.56 m)
                </text>

                {/* All 3 analytical curves */}
                {replay.surfaces.map((surf) => {
                  const pts = surf.curve.map(([, x, y]) => elevPt(x, y).join(",")).join(" ");
                  const isFocused = surf.id === focusId;
                  return (
                    <polyline
                      key={`curve-${surf.id}`}
                      points={pts}
                      fill="none"
                      stroke={surf.color}
                      strokeWidth={isFocused ? 2.8 : 1.5}
                      strokeOpacity={isFocused ? 1 : 0.55}
                    />
                  );
                })}

                {/* Live ball markers at the exact selected cue for ALL 3 surfaces */}
                {replay.surfaces.map((surf) => {
                  const cd = surf.cues[cueIdx];
                  const [bx, by] = elevPt(cd.ballX, cd.ballY);
                  const isFocused = surf.id === focusId;
                  return (
                    <g
                      key={`ball-${surf.id}`}
                      data-elev-ball={surf.id}
                      data-elev-y={cd.ballY.toFixed(3)}
                      data-elev-contacts={cd.contacts}
                    >
                      {isFocused && (
                        <circle
                          cx={bx}
                          cy={by}
                          r="9"
                          fill="none"
                          stroke={surf.color}
                          strokeWidth="1.5"
                          strokeDasharray="2 2"
                        />
                      )}
                      <circle cx={bx} cy={by} r={isFocused ? 5.5 : 4.2} fill={surf.color} stroke="#0f1417" strokeWidth="1.2" />
                    </g>
                  );
                })}

                <text x="32" y="212" fill="rgba(208,218,226,0.72)" fontSize="9.5" fontFamily="monospace">
                  1st contact (all 3): {hardSurf.physics.firstContactSeconds.toFixed(3)} s · Turf 2nd: {turfSurf.physics.contactTimesSeconds[1].toFixed(3)} s · Arrival: {hardSurf.physics.arrivalSeconds.toFixed(3)} s
                </text>
              </svg>

              <div className={s.elevReadout} data-elev-readout="true">
                <strong>
                  {focusedSurf.name} (e = {focusedSurf.rebound.toFixed(2)})
                </strong>{" "}
                at <strong>{activeCue.time.toFixed(3)} s</strong>: x ={" "}
                <code>{focusedCueData.ballX.toFixed(3)} m</code>, y ={" "}
                <code>{focusedCueData.ballY.toFixed(3)} m</code>, contacts ={" "}
                <code>{focusedCueData.contacts}</code>, phase ={" "}
                <code>{focusedCueData.phase}</code>.
              </div>
            </div>
          </Figure>

          <Figure
            as="div"
            className={s.figCard}
            eyebrow="Synchronized film strips · one contact & catch vs double-bounce miss"
            title="Hard court (e = 0.82, Caught) synchronized side-by-side with Soft turf (e = 0.39, Missed catch)."
            badge={<Badge kind="measured">Locked camera geometry</Badge>}
            note="Toggle between the 6-cue synchronized frame strips and WebCrypto-verified 24 fps MP4 playback."
          >
            <div className={s.stripToolbar}>
              <button
                type="button"
                data-toggle-strip-video="true"
                className={`${s.chip} ${showVideos ? s.chipActive : ""}`}
                aria-pressed={showVideos}
                onClick={() => {
                  setPlaying(false);
                  setShowVideos((v) => !v);
                }}
              >
                {showVideos ? "Show synchronized cue stills" : "Load synchronized MP4 strips"}
              </button>
              {showVideos && (
                <button
                  type="button"
                  className={s.playBtn}
                  onClick={() => setPlaying((p) => !p)}
                >
                  {playing ? "Pause synced strips" : "Play synced strips"}
                </button>
              )}
            </div>

            <div className={s.syncPair}>
              {[
                { surf: hardSurf, film: hardFilm, ref: hardVidRef, badge: "One contact -> Caught" },
                { surf: turfSurf, film: turfFilm, ref: turfVidRef, badge: "Two contacts -> Missed" },
              ].map(({ surf, film, ref, badge }) => {
                const cd = surf.cues[cueIdx];
                return (
                  <article
                    key={`strip-${surf.id}`}
                    className={s.stripCard}
                    data-sync-strip={surf.id}
                    data-strip-y={cd.ballY.toFixed(3)}
                    data-strip-phase={cd.phase}
                  >
                    <div className={s.stripHead}>
                      <div>
                        <h4>
                          {surf.name} <code>e = {surf.rebound.toFixed(2)}</code>
                        </h4>
                        <p className={s.stripMeta}>
                          t = {activeCue.time.toFixed(3)} s · y = {cd.ballY.toFixed(3)} m ·{" "}
                          {cd.contacts} contact{cd.contacts === 1 ? "" : "s"} ·{" "}
                          <strong>{cd.phase}</strong>
                        </p>
                      </div>
                      <span className={s.outcomePill} style={{ borderColor: surf.color, color: surf.color }}>
                        {badge}
                      </span>
                    </div>

                    <div className={s.stripMedia}>
                      {showVideos ? (
                        film.source ? (
                          <video
                            ref={ref}
                            src={film.source}
                            muted
                            playsInline
                            loop
                            preload="auto"
                            className={s.media}
                            onLoadedMetadata={(e) => {
                              e.currentTarget.currentTime = relativeCueSec;
                              if (playing) e.currentTarget.play().catch(() => {});
                              else e.currentTarget.pause();
                            }}
                          />
                        ) : (
                          <>
                            <img
                              loading="lazy"
                              src={cd.imageUrl}
                              alt={`${surf.name} (e=${surf.rebound}) at ${activeCue.label} (${activeCue.time.toFixed(3)} s)`}
                              className={s.media}
                            />
                            <FilmFailure message={film.failure} retry={film.retry} />
                          </>
                        )
                      ) : (
                        <img
                          loading="lazy"
                          src={cd.imageUrl}
                          alt={`${surf.name} (e=${surf.rebound}) at ${activeCue.label} (${activeCue.time.toFixed(3)} s)`}
                          className={s.media}
                        />
                      )}
                    </div>

                    <div className={s.stripLinks}>
                      <a href={surf.synchronizedFilm.url}>MP4 strip ({shortHex(surf.synchronizedFilm.sha256, 10)})</a>
                      <a href={cd.imageUrl}>Cue JPEG</a>
                      <a href={surf.settingsUrl}>Surface settings JSON</a>
                    </div>
                  </article>
                );
              })}
            </div>
          </Figure>

          <div className={s.refGrid} aria-label="Three surface reference plates with authored coefficients and settings">
            {replay.surfaces.map((surf) => {
              const cd = surf.cues[cueIdx];
              return (
                <article
                  key={`ref-${surf.id}`}
                  className={`${s.refCard} ${focusId === surf.id ? s.refCardActive : ""}`}
                  data-surface-ref={surf.id}
                >
                  <div className={s.refHead}>
                    <h4>{surf.name}</h4>
                    <span className={s.coeffTag} style={{ borderColor: surf.color, color: surf.color }}>
                      e = {surf.rebound.toFixed(2)}
                    </span>
                  </div>
                  <div className={s.refImgBox}>
                    <img
                      loading="lazy"
                      src={surf.referenceUrl}
                      alt={`Reference plate for ${surf.name} (e=${surf.rebound.toFixed(2)}) at catch plane`}
                      className={s.media}
                    />
                  </div>
                  <dl className={s.refMeta}>
                    <div>
                      <dt>Authored settings</dt>
                      <dd>
                        e = <strong>{surf.rebound.toFixed(2)}</strong> · v0 = {fixed.speedMps} m/s ·
                        spacing = {fixed.spacingM} m · release = {fixed.releaseSeconds} s
                      </dd>
                    </div>
                    <div>
                      <dt>Verified contact times</dt>
                      <dd>
                        {surf.physics.caught
                          ? `1st ${surf.physics.firstContactSeconds.toFixed(3)} s · caught at ${surf.physics.arrivalSeconds.toFixed(3)} s (uncaught 2nd: ${surf.physics.contactTimesSeconds[1].toFixed(3)} s)`
                          : `1st ${surf.physics.firstContactSeconds.toFixed(3)} s · 2nd ${surf.physics.contactTimesSeconds[1].toFixed(3)} s`}
                      </dd>
                    </div>
                    <div>
                      <dt>Arrival &amp; outcome</dt>
                      <dd>
                        y = {surf.physics.arrivalHeightM.toFixed(3)} m ({surf.physics.outcome})
                      </dd>
                    </div>
                    <div>
                      <dt>At active cue ({activeCue.label})</dt>
                      <dd>
                        x = {cd.ballX.toFixed(3)} m, y = {cd.ballY.toFixed(3)} m ({cd.phase})
                      </dd>
                    </div>
                  </dl>
                  <div className={s.refLinks}>
                    <a href={surf.settingsUrl} data-surface-settings={surf.id}>
                      Settings JSON
                    </a>
                    <a href={surf.referenceUrl}>Reference JPEG ({shortHex(surf.referenceSha256, 10)})</a>
                  </div>
                </article>
              );
            })}
          </div>

          <p className={s.manifestRow}>
            Exhibit manifest: <a href={replay.manifestUrl}>three-surfaces/replay.json</a> · Digest{" "}
            <code>{replay.digest}</code>
          </p>
        </div>
      </div>
    </section>
  );
}

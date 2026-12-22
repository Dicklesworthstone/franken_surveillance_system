"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import s from "./ContactSheet.module.css";

function shortHex(hex, n = 14) {
  if (!hex) return "";
  const clean = hex.replace(/^sha256:/, "");
  return `${clean.slice(0, n)}...`;
}

// Map Juniper House lot coordinates (x in [-11.4, 11.4], z in [-9.6, 10.9]) to SVG 480x420.
function pt(x, z) {
  const sx = ((x - -11.4) / (11.4 - -11.4)) * 440 + 20;
  const sz = ((z - -9.6) / (10.9 - -9.6)) * 380 + 20;
  return [Number(sx.toFixed(1)), Number(sz.toFixed(1))];
}

function rectBox(x, z, w, d) {
  const [x1, z1] = pt(x, z);
  const [x2, z2] = pt(x + w, z + d);
  return { x: x1, y: z1, width: Number((x2 - x1).toFixed(1)), height: Number((z2 - z1).toFixed(1)) };
}

function conePoints(cam) {
  const [cx, cz] = cam.position ? [cam.position[0], cam.position[2]] : [0, 0];
  const [tx, tz] = [cam.target[0], cam.target[2]];
  const angle = Math.atan2(tz - cz, tx - cx);
  const half = ((cam.fov * Math.PI) / 180) * 0.42;
  const reach = 7.4;
  const [p0x, p0z] = pt(cx, cz);
  const [p1x, p1z] = pt(cx + Math.cos(angle - half) * reach, cz + Math.sin(angle - half) * reach);
  const [p2x, p2z] = pt(cx + Math.cos(angle + half) * reach, cz + Math.sin(angle + half) * reach);
  return `${p0x},${p0z} ${p1x},${p1z} ${p2x},${p2z}`;
}

export default function ContactSheet({ replay }) {
  const [momentId, setMomentId] = useState(replay.moments[0].id);
  const [thumbMode, setThumbMode] = useState("print");

  const active = replay.moments.find((m) => m.id === momentId) ?? replay.moments[0];
  const plan = replay.sitePlan;

  const lotR = rectBox(plan.lot.xMin, plan.lot.zMin, plan.lot.xMax - plan.lot.xMin, plan.lot.zMax - plan.lot.zMin);
  const houseR = rectBox(plan.house.x, plan.house.z, plan.house.width, plan.house.depth);
  const porchR = rectBox(plan.porch.x, plan.porch.z, plan.porch.width, plan.porch.depth);
  const garageR = rectBox(plan.garage.x, plan.garage.z, plan.garage.width, plan.garage.depth);
  const driveR = rectBox(plan.driveway.x, plan.driveway.z, plan.driveway.width, plan.driveway.depth);
  const walkR = rectBox(plan.walkway.x, plan.walkway.z, plan.walkway.width, plan.walkway.depth);
  const sideR = rectBox(plan.sidewalk.x, plan.sidewalk.z, plan.sidewalk.width, plan.sidewalk.depth);
  const streetR = rectBox(plan.street.x, plan.street.z, plan.street.width, plan.street.depth);

  const [zl, zr, zn, zf] = active.zoneBounds;
  const zoneR = rectBox(zl, zn, zr - zl, zf - zn);
  const pathPts = active.path.map(([, px, pz]) => pt(px, pz).join(",")).join(" ");
  const [subX, subZ] = pt(active.subject.x, active.subject.z);

  return (
    <section
      id="contact-sheet"
      className={`section ${s.contactSection}`}
      data-contact-sheet-digest={replay.digest}
      aria-labelledby="contact-sheet-title"
    >
      <div className="wrap">
        <div className={`section__head reveal ${s.noPrintHead}`}>
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("contact-sheet")}</span>
              <i aria-hidden="true" />
              <span className="micro">Printable contact sheet</span>
            </p>
            <h3 className="display-3" id="contact-sheet-title">
              <Lit text="Print the property [contact sheet]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              A 3D viewport is convenient on a workstation, but an audit review often happens on
              paper or in a static packet. Pick a scenario and timestamp below to compose a
              reproducible contact sheet pairing the architectural site plan with all three
              fixed cameras (Porch, Garden, and Driveway).
            </p>
            <p className="prose">
              Every plate carries its exact native MJPEG segment number, source film frame index,
              and SHA-256 digests backed by read-only <code>fss-file extract</code> receipts.
              Each print thumbnail is verified against its native source frame so an offline
              printout can be traced back to the exact bytes that produced it.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <div className={s.toolbar} data-print-hide="true">
            <div className={s.momentGroup} role="group" aria-label="Select contact sheet time">
              {replay.moments.map((m) => (
                <button
                  key={m.id}
                  type="button"
                  data-moment-id={m.id}
                  className={`${s.chip} ${active.id === m.id ? s.chipActive : ""}`}
                  aria-pressed={active.id === m.id}
                  onClick={() => setMomentId(m.id)}
                >
                  {m.shortLabel}
                </button>
              ))}
            </div>

            <div className={s.actionGroup}>
              <button
                type="button"
                className={`${s.chip} ${thumbMode === "print" ? s.chipActive : ""}`}
                aria-pressed={thumbMode === "print"}
                onClick={() => setThumbMode("print")}
              >
                768x432 print plates
              </button>
              <button
                type="button"
                className={`${s.chip} ${thumbMode === "native" ? s.chipActive : ""}`}
                aria-pressed={thumbMode === "native"}
                onClick={() => setThumbMode("native")}
              >
                160x90 native extracts
              </button>
              <button
                type="button"
                className={s.printBtn}
                data-action="print-sheet"
                onClick={() => window.print()}
              >
                Print contact sheet
              </button>
            </div>
          </div>

          <Figure
            as="div"
            className={s.sheetFrame}
            eyebrow={`Staged property contact sheet · ${active.caseTitle} (${active.localTime})`}
            title={`Site plan & 3 cameras at +${active.seconds.toFixed(2)} s (native seg ${active.nativeSegment} / film frame ${active.filmFrame})`}
            badge={<Badge kind="measured">Verified contact sheet</Badge>}
            note={`Sheet digest ${replay.digest} · staged site · native ${replay.nativeFps} fps / film ${replay.filmFps} fps`}
          >
            <div className={s.sheetPaper} data-contact-sheet-paper="true" data-selected-moment={active.id}>
              <header className={s.sheetHeader}>
                <div>
                  <p className={s.sheetTitle}>
                    Property Contact Sheet · {active.caseTitle}
                  </p>
                  <p className={s.sheetMeta}>
                    Time <strong>+{active.seconds.toFixed(2)} s</strong> ({active.localTime}) ·
                    Native segment <strong>{active.nativeSegment}</strong> of {active.nativeFrameCount - 1} ·
                    Film frame <strong>{active.filmFrame}</strong> of {active.filmFrameCount - 1} ·
                    Zone <strong>{active.zone}</strong>
                  </p>
                </div>
                <div className={s.sheetStamp}>
                  <span>Sheet digest</span>
                  <code>{replay.digest}</code>
                </div>
              </header>

              <p className={s.sheetSummary}>
                {active.summary} Scene script label (separate from FSS): <strong>{active.sceneLabel}</strong>.
              </p>

              <div className={s.sheetBody}>
                <div className={s.planCol}>
                  <svg
                    viewBox="0 0 480 420"
                    className={s.planSvg}
                    role="img"
                    aria-label={`Staged property architectural site plan at +${active.seconds.toFixed(2)} seconds showing Porch, Garden, and Driveway cameras`}
                  >
                    <rect x="0" y="0" width="480" height="420" className={s.svgBg} rx="6" />
                    <rect {...lotR} className={s.svgLot} />
                    <rect {...streetR} className={s.svgStreet} />
                    <rect {...sideR} className={s.svgSidewalk} />
                    <rect {...driveR} className={s.svgDriveway} />
                    <rect {...walkR} className={s.svgWalkway} />

                    {/* Camera field-of-view cones */}
                    {replay.cameras.map((cam) => (
                      <polygon key={`cone-${cam.id}`} points={conePoints(cam)} className={s.svgCone} />
                    ))}

                    {/* Monitored zone for active case */}
                    <rect {...zoneR} className={s.svgZone} />
                    <text x={zoneR.x + 5} y={zoneR.y + 13} className={s.svgZoneText}>
                      Zone: {active.zone}
                    </text>

                    {/* Buildings */}
                    <rect {...houseR} className={s.svgHouse} />
                    <text x={houseR.x + 12} y={houseR.y + 24} className={s.svgStructText}>
                      MAIN HOUSE
                    </text>
                    <rect {...porchR} className={s.svgPorch} />
                    <text x={porchR.x + 8} y={porchR.y + 18} className={s.svgSmallText}>
                      Porch
                    </text>
                    <rect {...garageR} className={s.svgGarage} />
                    <text x={garageR.x + 10} y={garageR.y + 24} className={s.svgStructText}>
                      GARAGE
                    </text>

                    {/* Perimeter fence */}
                    <polyline
                      points={[
                        pt(-10, 6).join(","),
                        pt(-10, -8).join(","),
                        pt(10, -8).join(","),
                        pt(10, 6).join(","),
                      ].join(" ")}
                      fill="none"
                      className={s.svgFence}
                    />

                    {/* Scripted path & current position marker */}
                    <polyline points={pathPts} fill="none" className={s.svgPath} />
                    <circle cx={subX} cy={subZ} r="7" className={s.svgSubjectRing} />
                    <circle cx={subX} cy={subZ} r="3.5" className={s.svgSubjectDot} />

                    {/* Fixed camera positions */}
                    {replay.cameras.map((cam) => {
                      const [cx, cz] = pt(cam.position[0], cam.position[2]);
                      return (
                        <g key={cam.id}>
                          <circle cx={cx} cy={cz} r="5.5" className={s.svgCamDot} />
                          <text x={cx + 8} y={cz + 4} className={s.svgCamLabel}>
                            {cam.label}
                          </text>
                        </g>
                      );
                    })}

                    <text x={sideR.x + 10} y={sideR.y + 14} className={s.svgSmallText}>
                      Sidewalk
                    </text>
                    <text x={streetR.x + 10} y={streetR.y + 16} className={s.svgSmallText}>
                      Street (+z south)
                    </text>
                    <text x="24" y="34" className={s.svgCompass}>
                      N (rear yard -z) · 1 unit = 1 m
                    </text>
                  </svg>

                  <div className={s.planCaption}>
                    <span>
                      Subject position at +{active.seconds.toFixed(2)} s: x = {active.subject.x.toFixed(2)} m, z ={" "}
                      {active.subject.z.toFixed(2)} m ({active.subject.inZone ? "inside zone" : "outside zone"}).
                    </span>
                  </div>
                </div>

                <div className={s.camsCol} data-camera-strip="true">
                  {active.cameras.map((cam) => {
                    const imgSrc = thumbMode === "native" ? cam.nativeUrl : cam.printUrl;
                    return (
                      <article
                        key={cam.cameraId}
                        className={s.camCard}
                        data-contact-camera={cam.cameraId}
                      >
                        <div className={s.camHead}>
                          <div>
                            <h4 className={s.camName}>
                              {cam.label} <span className={s.camSensor}>({cam.sensor})</span>
                            </h4>
                            <p className={s.camFrames}>
                              Native seg <strong>#{cam.nativeSegment}</strong> · Film frame{" "}
                              <strong>#{cam.filmFrame}</strong> ·{" "}
                              {cam.visibleInScript ? "subject in view" : "subject out of view"}
                            </p>
                          </div>
                          <span className={s.maePill}>MAE {cam.sourceCheckLumaMae.toFixed(2)}</span>
                        </div>

                        <div className={s.thumbBox}>
                          <img
                            loading="lazy"
                            src={imgSrc}
                            alt={`${cam.label} camera frame ${cam.filmFrame} (native segment ${cam.nativeSegment}) for ${active.caseTitle}`}
                            className={`${s.thumbImg} ${thumbMode === "native" ? s.thumbPixel : ""}`}
                          />
                        </div>

                        <dl className={s.digestList}>
                          <div>
                            <dt>Import ID</dt>
                            <dd>
                              <code>{shortHex(cam.importIdentity, 16)}</code>
                            </dd>
                          </div>
                          <div>
                            <dt>Source MJPEG SHA-256</dt>
                            <dd>
                              <code>{shortHex(cam.mjpegSha256, 16)}</code>
                            </dd>
                          </div>
                          <div>
                            <dt>Source MP4 SHA-256</dt>
                            <dd>
                              <code>{shortHex(cam.filmSha256, 16)}</code>
                            </dd>
                          </div>
                          <div>
                            <dt>Native frame SHA-256</dt>
                            <dd>
                              <code>{shortHex(cam.nativeSha256, 16)}</code>
                            </dd>
                          </div>
                        </dl>

                        <div className={s.cardLinks} data-print-hide="true">
                          <a href={cam.printUrl}>768x432 JPEG</a>
                          <a href={cam.nativeUrl}>160x90 extract</a>
                          <a href={cam.receiptUrl}>fss-file receipt</a>
                        </div>
                      </article>
                    );
                  })}
                </div>
              </div>

              <footer className={s.sheetFooter}>
                <span>
                  Manifest: <a href={replay.manifestUrl}>contact-sheet/replay.json</a> · All 3
                  thumbnails verified byte-for-byte against native <code>fss-file extract</code>{" "}
                  and source MP4 frames.
                </span>
              </footer>
            </div>
          </Figure>
        </div>
      </div>
    </section>
  );
}

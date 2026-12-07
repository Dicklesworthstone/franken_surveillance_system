"use client";

import { useEffect, useMemo, useRef, useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import {
  BALL_RADIUS_METRES,
  buildEllipsoidState,
  projectEllipsoid2D,
} from "../../lib/watch/stereo-ellipse-math.mjs";
import styles from "./StereoEllipse.module.css";

const BASE = "/watch/stereo-ellipse/";
const AXIS_COLORS = ["#ffb454", "#6ee7e0", "#a7f3a0"];
const AXIS_NAMES = ["Major (σ₁ · weakest constraint)", "Middle (σ₂)", "Minor (σ₃ · tightest constraint)"];

const EXCLUDE_LABELS = {
  camera_pose: "Camera pose error",
  intrinsics: "Camera intrinsics error",
  clock: "Clock synchronization error",
  pixel_rectangle: "Pixel quantization rectangle",
  correspondence: "Cross-camera correspondence mismatch",
  motion_model: "Motion model error",
  rolling_shutter: "Rolling shutter skew",
  shared_failure_modes: "Shared failure modes",
  map_error: "Property map / twin geometry error",
};

const fmtMm = (metres) => `${(metres * 1000).toFixed(2)} mm`;
const fmtSci = (val) => val.toExponential(3);
const fmtVec = (v) => `[${v.map((n) => (n >= 0 ? "+" : "") + n.toFixed(3)).join(", ")}]`;

function EllipsoidSvgFallback({ ellipsoid, cameras, scale, missingReason }) {
  const ballR = BALL_RADIUS_METRES;
  const extent = ellipsoid.visible
    ? Math.max(0.28, ...ellipsoid.displayedSemiAxesMetres.map((r) => r * 1.35))
    : 0.28;
  const pxPerMetre = 92 / extent;

  const renderPlane = (plane, title, hLabel, vLabel) => {
    const proj = projectEllipsoid2D(ellipsoid, plane);
    const cx = 130;
    const cy = 110;
    const ballPx = ballR * pxPerMetre;

    // Camera ray directions from ball toward each camera in Y-up plane.
    const camRays = ellipsoid.visible
      ? Object.entries(cameras).map(([id, cam]) => {
          const [ix, iy] = plane === "xy" ? [0, 1] : [0, 2];
          const dx = cam.position[ix] - ellipsoid.positionYUp[ix];
          const dy = cam.position[iy] - ellipsoid.positionYUp[iy];
          const len = Math.hypot(dx, dy) || 1;
          // SVG y grows downward, so negate vertical axis for elevation ("xy").
          const sx = (dx / len) * 95;
          const sy = (plane === "xy" ? -dy : dy) / len * 95;
          return { id, x2: cx + sx, y2: cy + sy, color: id === "garden" ? "#7feae0" : "#ffc262" };
        })
      : [];

    return (
      <div className={styles.svgCard}>
        <div className={styles.svgCardHead}>
          <span>{title}</span>
          <small>{hLabel} / {vLabel}</small>
        </div>
        <svg viewBox="0 0 260 220" role="img" aria-label={`${title} covariance projection`}>
          <line x1="20" y1={cy} x2="240" y2={cy} stroke="rgba(255,255,255,0.12)" strokeDasharray="3 3" />
          <line x1={cx} y1="18" x2={cx} y2="202" stroke="rgba(255,255,255,0.12)" strokeDasharray="3 3" />
          {camRays.map((ray) => (
            <line
              key={ray.id}
              x1={cx}
              y1={cy}
              x2={ray.x2}
              y2={ray.y2}
              stroke={ray.color}
              strokeWidth="1.6"
              strokeDasharray="4 3"
              opacity="0.8"
            />
          ))}
          <circle
            cx={cx}
            cy={cy}
            r={ballPx}
            fill="rgba(217, 119, 66, 0.16)"
            stroke="rgba(245, 165, 110, 0.72)"
            strokeWidth="1.4"
          />
          {proj.visible ? (
            <g transform={`translate(${cx} ${cy}) rotate(${plane === "xy" ? -proj.angleDeg : proj.angleDeg})`}>
              <ellipse
                cx="0"
                cy="0"
                rx={Math.max(1.5, proj.rx * pxPerMetre)}
                ry={Math.max(1.5, proj.ry * pxPerMetre)}
                fill="rgba(255, 180, 84, 0.24)"
                stroke="#ffb454"
                strokeWidth="2"
              />
              <line
                x1={-Math.max(2, proj.rx * pxPerMetre)}
                y1="0"
                x2={Math.max(2, proj.rx * pxPerMetre)}
                y2="0"
                stroke="#ffb454"
                strokeWidth="1.5"
              />
              <line
                x1="0"
                y1={-Math.max(2, proj.ry * pxPerMetre)}
                x2="0"
                y2={Math.max(2, proj.ry * pxPerMetre)}
                stroke="#6ee7e0"
                strokeWidth="1.5"
              />
            </g>
          ) : (
            <text x={cx} y={cy + 4} textAnchor="middle" fill="#cbd5e1" fontSize="11" fontFamily="var(--mono)">
              Ellipsoid hidden ({missingReason || "missing estimate"})
            </text>
          )}
          <circle cx={cx} cy={cy} r="2.2" fill="#fff" />
        </svg>
        <p className={styles.svgScaleNote}>
          Orange circle: 24 cm basketball (1:1).{" "}
          {proj.visible
            ? `Ellipsoid shown at ${scale.shortLabel}.`
            : "No covariance rendered without two views."}
        </p>
      </div>
    );
  };

  return (
    <div className={styles.svgFallback} data-viewport-kind="svg-projection">
      {renderPlane("xz", "Top-down court plane (Y-up X/Z)", "+X across court", "+Z toward cameras")}
      {renderPlane("xy", "Front elevation plane (Y-up X/Y)", "+X across court", "+Y height")}
    </div>
  );
}

function Ellipsoid3DCanvas({ ellipsoid, cameras, onFallback, resetNonce }) {
  const hostRef = useRef(null);
  const sceneRef = useRef(null);
  const latestRef = useRef({ ellipsoid, cameras });
  const [nearViewport, setNearViewport] = useState(false);

  useEffect(() => {
    latestRef.current = { ellipsoid, cameras };
    sceneRef.current?.update(ellipsoid, cameras);
  }, [ellipsoid, cameras]);

  useEffect(() => {
    sceneRef.current?.resetCamera();
  }, [resetNonce]);

  useEffect(() => {
    const canvas = hostRef.current;
    if (!canvas || nearViewport) return undefined;
    if (typeof IntersectionObserver === "undefined") {
      setNearViewport(true);
      return undefined;
    }
    const observer = new IntersectionObserver(
      (entries) => {
        if (entries.some((entry) => entry.isIntersecting)) {
          setNearViewport(true);
          observer.disconnect();
        }
      },
      { rootMargin: "320px 0px" },
    );
    observer.observe(canvas);
    return () => observer.disconnect();
  }, [nearViewport]);

  useEffect(() => {
    if (!nearViewport) return undefined;
    let alive = true;
    const canvas = hostRef.current;
    if (!canvas) return undefined;

    let cleanup = () => {};

    (async () => {
      try {
        const [T, { OrbitControls }] = await Promise.all([
          import("three"),
          import("three/addons/controls/OrbitControls.js"),
        ]);
        if (!alive) return;

        const renderer = new T.WebGLRenderer({
          canvas,
          antialias: true,
          alpha: false,
          powerPreference: "high-performance",
        });
        renderer.setPixelRatio(Math.min(window.devicePixelRatio || 1, 2));
        renderer.setClearColor(0x090d14, 1);

        const scene = new T.Scene();
        const camera = new T.PerspectiveCamera(34, 16 / 10, 0.02, 50);

        const controls = new OrbitControls(camera, canvas);
        controls.enablePan = false;
        controls.minDistance = 0.25;
        controls.maxDistance = 3.2;

        scene.add(new T.AmbientLight(0xdce7f5, 0.85));
        const keyLight = new T.DirectionalLight(0xfff4e0, 1.8);
        keyLight.position.set(1.8, 2.6, 2.2);
        scene.add(keyLight);
        const rimLight = new T.DirectionalLight(0x7feae0, 0.75);
        rimLight.position.set(-2.0, 1.2, -1.5);
        scene.add(rimLight);

        // Local court reference grid centred under the ball.
        const grid = new T.GridHelper(1.2, 12, 0x324256, 0x1b2533);
        grid.position.y = -0.22;
        scene.add(grid);

        // Reference basketball (24 cm diameter, 12 cm radius, always 1:1 true metres).
        const ballGroup = new T.Group();
        const ballSolid = new T.Mesh(
          new T.SphereGeometry(BALL_RADIUS_METRES, 32, 24),
          new T.MeshStandardMaterial({
            color: 0xd4713a,
            roughness: 0.55,
            metalness: 0.05,
            transparent: true,
            opacity: 0.34,
            depthWrite: false,
          }),
        );
        const ballWire = new T.Mesh(
          new T.SphereGeometry(BALL_RADIUS_METRES, 18, 12),
          new T.MeshBasicMaterial({
            color: 0xf4a26a,
            wireframe: true,
            transparent: true,
            opacity: 0.24,
          }),
        );
        ballGroup.add(ballSolid, ballWire);
        scene.add(ballGroup);

        // Native 3D covariance ellipsoid + 3 orthogonal principal-axis rods.
        const ellGroup = new T.Group();
        const ellSolid = new T.Mesh(
          new T.SphereGeometry(1, 36, 24),
          new T.MeshStandardMaterial({
            color: 0xffb454,
            emissive: 0x5c340b,
            roughness: 0.3,
            metalness: 0.1,
            transparent: true,
            opacity: 0.36,
            depthWrite: false,
          }),
        );
        const ellWire = new T.Mesh(
          new T.SphereGeometry(1, 20, 14),
          new T.MeshBasicMaterial({
            color: 0xffd28a,
            wireframe: true,
            transparent: true,
            opacity: 0.62,
          }),
        );
        ellGroup.add(ellSolid, ellWire);

        const axisRods = AXIS_COLORS.map((hex) => {
          const mat = new T.MeshBasicMaterial({ color: hex });
          const rod = new T.Mesh(new T.CylinderGeometry(0.0045, 0.0045, 2, 10), mat);
          scene.add(rod);
          return rod;
        });
        scene.add(ellGroup);

        // Sightline rays from the reconstructed center toward Garden and Patio cameras.
        const rayLines = {
          garden: new T.Line(
            new T.BufferGeometry(),
            new T.LineBasicMaterial({ color: 0x7feae0, transparent: true, opacity: 0.85 }),
          ),
          patio: new T.Line(
            new T.BufferGeometry(),
            new T.LineBasicMaterial({ color: 0xffc262, transparent: true, opacity: 0.85 }),
          ),
        };
        scene.add(rayLines.garden, rayLines.patio);

        const renderOnce = () => renderer.render(scene, camera);

        const resetCamera = () => {
          camera.position.set(0.46, 0.36, 0.62);
          controls.target.set(0, 0, 0);
          controls.update();
          renderOnce();
        };

        const update = (state, camRig) => {
          const show = Boolean(state?.visible);
          ellGroup.visible = show;
          for (const rod of axisRods) rod.visible = show;
          rayLines.garden.visible = show;
          rayLines.patio.visible = show;

          if (show) {
            // Orient ellipsoid via exact right-handed Y-up eigenvector basis (det = +1).
            const basis = new T.Matrix4().makeBasis(
              new T.Vector3(...state.axesYUp[0]),
              new T.Vector3(...state.axesYUp[1]),
              new T.Vector3(...state.axesYUp[2]),
            );
            ellGroup.quaternion.setFromRotationMatrix(basis);
            const [sx, sy, sz] = state.displayedSemiAxesMetres;
            ellGroup.scale.set(Math.max(1e-4, sx), Math.max(1e-4, sy), Math.max(1e-4, sz));

            const yAxis = new T.Vector3(0, 1, 0);
            for (let i = 0; i < 3; i++) {
              const dir = new T.Vector3(...state.axesYUp[i]).normalize();
              const halfLen = Math.max(0.012, state.displayedSemiAxesMetres[i]);
              axisRods[i].position.set(0, 0, 0);
              axisRods[i].scale.set(1, halfLen, 1);
              axisRods[i].quaternion.setFromUnitVectors(yAxis, dir);
            }

            // Draw local ray stubs pointing toward each camera in Y-up coordinates.
            const ballPos = new T.Vector3(...state.positionYUp);
            for (const id of ["garden", "patio"]) {
              const camPos = new T.Vector3(...camRig[id].position);
              const dir = camPos.sub(ballPos).normalize();
              const end = dir.multiplyScalar(0.75);
              rayLines[id].geometry.dispose();
              rayLines[id].geometry = new T.BufferGeometry().setFromPoints([
                new T.Vector3(0, 0, 0),
                end,
              ]);
            }
          }
          renderOnce();
        };

        const resize = () => {
          const width = Math.max(240, canvas.clientWidth || 640);
          const height = Math.max(200, canvas.clientHeight || 380);
          renderer.setSize(width, height, false);
          camera.aspect = width / height;
          camera.updateProjectionMatrix();
          renderOnce();
        };

        const onLost = (e) => {
          e?.preventDefault?.();
          onFallback();
        };
        canvas.addEventListener("webglcontextlost", onLost);
        controls.addEventListener("change", renderOnce);

        const ro = new ResizeObserver(resize);
        ro.observe(canvas);

        sceneRef.current = { update, resetCamera };
        resize();
        resetCamera();
        update(latestRef.current.ellipsoid, latestRef.current.cameras);

        cleanup = () => {
          ro.disconnect();
          canvas.removeEventListener("webglcontextlost", onLost);
          controls.dispose();
          scene.traverse((obj) => {
            obj.geometry?.dispose?.();
            if (Array.isArray(obj.material)) obj.material.forEach((m) => m.dispose());
            else obj.material?.dispose?.();
          });
          renderer.dispose();
          sceneRef.current = null;
        };
      } catch {
        if (alive) onFallback();
      }
    })();

    return () => {
      alive = false;
      cleanup();
    };
  }, [nearViewport, onFallback]);

  return (
    <canvas
      ref={hostRef}
      className={styles.canvas}
      aria-label="Interactive 3D covariance ellipsoid centred on the reconstructed basketball"
    />
  );
}

export default function StereoEllipse({ replay }) {
  const allOptions = useMemo(() => [...replay.frames, replay.missingFrame], [replay]);
  const [selectedId, setSelectedId] = useState(replay.frames[0].id);
  const [scaleId, setScaleId] = useState("magnified");
  const [renderMode, setRenderMode] = useState("webgl");
  const [resetNonce, setResetNonce] = useState(0);

  const active = allOptions.find((f) => f.id === selectedId) ?? replay.frames[0];
  const scale = replay.scales.find((s) => s.id === scaleId) ?? replay.scales[0];
  const ellipsoid = useMemo(
    () => buildEllipsoidState(active.estimate, scale.factor),
    [active, scale.factor],
  );

  const handleFallback = useMemo(() => () => setRenderMode("svg"), []);

  return (
    <section
      id="stereo-ellipse"
      className="section"
      data-stereo-ellipse-digest={replay.digest}
      data-frame-id={active.id}
      data-displayed-scale={String(scale.factor)}
      data-ellipsoid-visible={String(ellipsoid.visible)}
      data-render-mode={renderMode}
      aria-labelledby="stereo-ellipse-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("stereo-ellipse")}</span>
              <i aria-hidden="true" />
              <span className="micro">3D uncertainty around a point</span>
            </p>
            <h3 className="display-3" id="stereo-ellipse-title">
              <Lit text="See the [uncertainty] around a point." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Two camera rays crossing at roughly seventy degrees do not pin down every direction equally. The native
              Rust triangulator (<code>fss-scene-fuse</code>) outputs a 3×3 pixel-noise covariance matrix around the
              reconstructed basketball. Compare the true 1σ size (~6 mm inside a 24 cm ball) against an explicitly
              labelled 25× magnification, switch frames along the bounce pass, or drop one camera to see the ellipsoid
              disappear when depth cannot be estimated.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow="Native 3×3 pixel-noise covariance · RH_Z_UP → Three.js RH_Y_UP"
            title="Anisotropic 3D error ellipsoid on the Juniper Court bounce pass."
            badge={<Badge kind="measured">Native fss-scene-fuse covariance</Badge>}
            note="Right-handed orthogonal basis transform (det = +1) preserves native eigenvalues identically."
          >
            <div className={styles.controlBar}>
              <div className={styles.controlGroup} role="group" aria-label="Select recorded frame">
                {allOptions.map((item) => (
                  <button
                    key={item.id}
                    type="button"
                    aria-pressed={item.id === active.id}
                    onClick={() => setSelectedId(item.id)}
                  >
                    {item.estimate ? `Frame ${item.frame} · ${item.label}` : item.label}
                    <small>{item.timeSeconds.toFixed(2)} s</small>
                  </button>
                ))}
              </div>

              <div className={styles.scaleGroup} role="group" aria-label="Ellipsoid display scale">
                {replay.scales.map((s) => (
                  <button
                    key={s.id}
                    type="button"
                    aria-pressed={s.id === scale.id}
                    onClick={() => setScaleId(s.id)}
                  >
                    {s.shortLabel}
                  </button>
                ))}
                <button
                  type="button"
                  aria-pressed={renderMode === "svg"}
                  onClick={() => setRenderMode((m) => (m === "webgl" ? "svg" : "webgl"))}
                >
                  {renderMode === "webgl" ? "2D projection" : "3D WebGL"}
                </button>
              </div>
            </div>

            <div className={styles.workspace}>
              <div className={styles.stagePanel}>
                <div className={styles.hud}>
                  <span
                    className={
                      scale.factor > 1 ? styles.hudScaleMagnified : styles.hudScaleReal
                    }
                    data-scale-banner
                  >
                    {ellipsoid.visible
                      ? scale.hudLabel
                      : "ELLIPSOID HIDDEN: MISSING ESTIMATE (SINGLE VIEW)"}
                  </span>
                  {renderMode === "webgl" && ellipsoid.visible && (
                    <button
                      type="button"
                      className={styles.resetBtn}
                      onClick={() => setResetNonce((n) => n + 1)}
                    >
                      Reset orbit
                    </button>
                  )}
                </div>

                <div className={styles.viewportWrap}>
                  {renderMode === "webgl" ? (
                    <>
                      <Ellipsoid3DCanvas
                        ellipsoid={ellipsoid}
                        cameras={replay.cameras}
                        onFallback={handleFallback}
                        resetNonce={resetNonce}
                      />
                      {!ellipsoid.visible && (
                        <div className={styles.hiddenOverlay} data-missing-estimate-banner>
                          <strong>Ellipsoid hidden: no 3D estimate</strong>
                          <span>
                            Single-camera observation cannot constrain depth (<code>min_views = 2</code>).
                            No synthetic or cached covariance is drawn.
                          </span>
                        </div>
                      )}
                    </>
                  ) : (
                    <EllipsoidSvgFallback
                      ellipsoid={ellipsoid}
                      cameras={replay.cameras}
                      scale={scale}
                      missingReason={active.refusalReason}
                    />
                  )}
                </div>

                <div className={styles.legend}>
                  <span><i style={{ background: "#d4713a" }} /> Basketball (24 cm · always 1×)</span>
                  <span><i style={{ background: AXIS_COLORS[0] }} /> σ₁ major axis</span>
                  <span><i style={{ background: AXIS_COLORS[1] }} /> σ₂ middle axis</span>
                  <span><i style={{ background: AXIS_COLORS[2] }} /> σ₃ minor axis</span>
                  <span><i style={{ background: "#7feae0" }} /> Garden ray</span>
                  <span><i style={{ background: "#ffc262" }} /> Patio ray</span>
                </div>
              </div>

              <aside className={styles.readoutPanel} aria-live="polite">
                <p className={styles.readoutKicker}>
                  {ellipsoid.visible
                    ? `Frame ${active.frame} · ${active.label}`
                    : "Single view · depth unresolved"}
                </p>

                {ellipsoid.visible ? (
                  <>
                    <dl className={styles.metrics}>
                      <div>
                        <dt>Ray intersection angle</dt>
                        <dd>{active.maxRayAngleDegrees.toFixed(1)}°</dd>
                      </div>
                      <div>
                        <dt>Condition number (λ₁ / λ₃)</dt>
                        <dd>{active.conditionNumber.toFixed(3)}</dd>
                      </div>
                      <div>
                        <dt>Anisotropy (σ₁ / σ₃)</dt>
                        <dd>{ellipsoid.anisotropyRatio.toFixed(2)}×</dd>
                      </div>
                      <div>
                        <dt>Displayed scale</dt>
                        <dd>{scale.shortLabel}</dd>
                      </div>
                      <div>
                        <dt>Z-up → Y-up orientation det</dt>
                        <dd>+{ellipsoid.axisOrientationDet.toFixed(3)}</dd>
                      </div>
                    </dl>

                    <div className={styles.axesTableWrap}>
                      <table className={styles.axesTable}>
                        <thead>
                          <tr>
                            <th>Axis</th>
                            <th>Native λ (m²)</th>
                            <th>Real 1σ</th>
                            <th>Shown ({scale.factor}×)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {[0, 1, 2].map((i) => (
                            <tr key={i} data-eigen-row={i}>
                              <td>
                                <span
                                  className={styles.axisSwatch}
                                  style={{ background: AXIS_COLORS[i] }}
                                />
                                {`σ${i + 1}`}
                              </td>
                              <td>{fmtSci(ellipsoid.nativeEigenvalues[i])}</td>
                              <td>{fmtMm(ellipsoid.semiAxesMetres[i])}</td>
                              <td>{fmtMm(ellipsoid.displayedSemiAxesMetres[i])}</td>
                            </tr>
                          ))}
                        </tbody>
                      </table>
                    </div>

                    <div className={styles.vectors}>
                      <p className={styles.vectorsTitle}>Principal directions (unit vectors)</p>
                      {[0, 1, 2].map((i) => (
                        <div key={i} className={styles.vectorRow}>
                          <strong>{AXIS_NAMES[i]}</strong>
                          <span>RH_Z_UP: {fmtVec(ellipsoid.axesZUp[i])}</span>
                          <span>RH_Y_UP: {fmtVec(ellipsoid.axesYUp[i])}</span>
                        </div>
                      ))}
                    </div>
                  </>
                ) : (
                  <div className={styles.missingBox}>
                    <h4>Estimate unavailable</h4>
                    <p>
                      Reason: <code>{active.refusalReason}</code>. Only the Garden view is present; the
                      Patio camera mark was withheld, so triangulation is refused and the 3D ellipsoid is
                      explicitly hidden rather than guessed.
                    </p>
                  </div>
                )}
              </aside>
            </div>

            <div className={styles.cameraStrip}>
              {["garden", "patio"].map((camId) => {
                const pt = active.marks[camId];
                const img = active.images[camId];
                return (
                  <div key={camId} className={styles.camCard}>
                    <div className={styles.camHead}>
                      <strong>{camId === "garden" ? "Garden camera" : "Patio camera"}</strong>
                      <span>
                        {pt
                          ? `${pt[0].toFixed(1)}, ${pt[1].toFixed(1)} px (σ = ${active.sigmaPixels} px)`
                          : "View omitted (missing)"}
                      </span>
                    </div>
                    <div className={styles.camFrame}>
                      {img && pt ? (
                        <>
                          <img
                            src={BASE + img}
                            alt={`${camId} camera view at frame ${active.frame}`}
                            width="896"
                            height="504"
                            loading="lazy"
                          />
                          <i
                            className={styles.crosshair}
                            aria-hidden="true"
                            style={{
                              left: `${(pt[0] / replay.imageSize[0]) * 100}%`,
                              top: `${(pt[1] / replay.imageSize[1]) * 100}%`,
                            }}
                          />
                        </>
                      ) : (
                        <div className={styles.camOmitted}>
                          No observation supplied for Patio camera
                        </div>
                      )}
                    </div>
                  </div>
                );
              })}
            </div>

            <div className={styles.assumptions} data-noise-assumptions>
              <div className={styles.assumptionsHead}>
                <h4>Noise assumptions disclosed verbatim from native report</h4>
                <code>{replay.assumptions.covariance_scope}</code>
              </div>
              <p>
                Each covariance matrix models <strong>independent isotropic Gaussian pixel noise</strong>{" "}
                with <code>σ_pixels = {replay.frames[0]?.sigmaPixels ?? 0.5} px</code> on the two authored ball-center marks, evaluated in
                native <code>RH_Z_UP</code> source world units (<code>1 unit = 1 m</code> declared). It
                explicitly <strong>excludes</strong> all {replay.assumptions.covariance_excludes.length}{" "}
                other error sources listed below:
              </p>
              <ul className={styles.excludeList}>
                {replay.assumptions.covariance_excludes.map((code) => (
                  <li key={code} data-excluded-source={code}>
                    <code>{code}</code>
                    <span>{EXCLUDE_LABELS[code] ?? code}</span>
                  </li>
                ))}
              </ul>
            </div>

            <details className={styles.proofDrawer}>
              <summary>Inspect native fss-scene-fuse reports, queries, and rig</summary>
              <p>
                Every covariance matrix, eigenvalue, condition number, and exclusion list above is read
                directly from the pinned <code>fss-scene-fuse</code> outputs below and checked against
                their SHA-256 digests during static export.
              </p>
              <ul>
                {replay.frames.map((f) => (
                  <li key={f.id}>
                    <strong>Frame {f.frame} ({f.label})</strong> ·{" "}
                    <a href={BASE + f.reportFile}>Native report</a> ·{" "}
                    <a href={BASE + f.queryFile}>Observations query</a> ·{" "}
                    <code>{f.reportDigest.slice(0, 23)}…</code>
                  </li>
                ))}
                <li>
                  <strong>Missing-estimate fixture</strong> ·{" "}
                  <a href={BASE + replay.missingFrame.reportFile}>Single-view refusal</a>
                </li>
                <li>
                  <strong>Shared rig &amp; manifest</strong> ·{" "}
                  <a href={BASE + "rig.json"}>Camera rig (RH_Z_UP)</a> ·{" "}
                  <a href={BASE + "capture.json"}>Scene capture metadata</a> ·{" "}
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

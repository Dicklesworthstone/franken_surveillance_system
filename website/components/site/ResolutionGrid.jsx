"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import styles from "./ResolutionGrid.module.css";

const BASE = "/watch/resolution-grid/";

const LABEL_COLOR = {
  person: "#6ee7e0",
  "sports ball": "#ffb454",
  "potted plant": "#a7f3a0",
};

const fmtScore = (score) => `${(score * 100).toFixed(1)}%`;

function GridStage({ grid, sceneObjects, showSceneAnchors, isCrop }) {
  const [cx0, cy0, cx1, cy1] = grid.crop.cropPixels;
  const vbX = isCrop ? cx0 : 0;
  const vbY = isCrop ? cy0 : 0;
  const vbW = isCrop ? cx1 - cx0 : grid.width;
  const vbH = isCrop ? cy1 - cy0 : grid.height;

  // Keep SVG strokes and font labels visually crisp regardless of whether grid is 896px or 32px wide.
  const u = vbW / 320;

  return (
    <div className={styles.stageCard} data-stage-kind={isCrop ? "crop" : "full"}>
      <div className={styles.stageHead}>
        <strong>{isCrop ? "Nearest-neighbor pixel crop" : "Full input grid"}</strong>
        <span>
          {isCrop
            ? `${grid.crop.cropSize[0]} x ${grid.crop.cropSize[1]} px · ${grid.crop.nearestMagnification}x nearest`
            : `${grid.width} x ${grid.height} px · ${grid.pixels.toLocaleString("en-US")} samples`}
        </span>
      </div>

      <div
        className={isCrop ? styles.cropFrame : styles.fullFrame}
        style={{ aspectRatio: `${vbW} / ${vbH}` }}
      >
        <img
          src={BASE + (isCrop ? grid.cropPngFile : grid.gridJpgFile)}
          alt={
            isCrop
              ? `Nearest-neighbor magnified crop of ${grid.label} grid`
              : `Juniper Court frame on ${grid.label} input grid`
          }
          className={styles.pixelImg}
          loading="lazy"
        />
        <svg
          className={styles.overlaySvg}
          viewBox={`${vbX} ${vbY} ${vbW} ${vbH}`}
          role="img"
          aria-label={
            isCrop
              ? `Detector boxes over nearest-neighbor crop on ${grid.label}`
              : `Detector boxes over full ${grid.label} grid`
          }
        >
          {/* Crop boundary indicator on the full frame */}
          {!isCrop && (
            <rect
              x={cx0}
              y={cy0}
              width={cx1 - cx0}
              height={cy1 - cy0}
              fill="none"
              stroke="rgba(255, 255, 255, 0.36)"
              strokeWidth={1.1 * u}
              strokeDasharray={`${4 * u} ${3 * u}`}
            />
          )}

          {/* Optional authored scene-object center markers (explicitly separated from detector labels!) */}
          {showSceneAnchors &&
            sceneObjects.map((obj) => {
              const sx = obj.centerNorm[0] * grid.width;
              const sy = obj.centerNorm[1] * grid.height;
              if (sx < vbX || sx > vbX + vbW || sy < vbY || sy > vbY + vbH) return null;
              return (
                <g key={obj.id} data-scene-anchor={obj.id}>
                  <circle
                    cx={sx}
                    cy={sy}
                    r={4.2 * u}
                    fill="none"
                    stroke="#ffffff"
                    strokeWidth={1.2 * u}
                    strokeDasharray={`${2.2 * u} ${1.8 * u}`}
                  />
                  <circle cx={sx} cy={sy} r={1.4 * u} fill="#ffffff" />
                </g>
              );
            })}

          {/* Exact native detector boxes from bounds_subpixel / 256 */}
          {grid.detections.map((det, idx) => {
            const [x0, y0, x1, y1] = det.boundsPx;
            const color = LABEL_COLOR[det.label] ?? "#cbd5e1";
            const tagText = `${det.label} ${det.score.toFixed(2)}`;
            const tagW = Math.max(42 * u, tagText.length * 4.5 * u + 6 * u);
            const tagH = 10.5 * u;
            const preferBelow = det.label === "sports ball";
            const labelY = preferBelow
              ? y1 + 1.5 * u + tagH <= vbY + vbH
                ? y1 + 1.5 * u
                : y0 - tagH - 1.5 * u
              : y0 - tagH - 1.5 * u >= vbY
                ? y0 - tagH - 1.5 * u
                : y0 + 2 * u;
            const labelX = Math.max(vbX + 2 * u, Math.min(x0, vbX + vbW - tagW - 2 * u));
            return (
              <g
                key={`${det.row}-${idx}`}
                data-det-box={isCrop ? undefined : `${det.label}:${det.boundsSubpixel.join(",")}`}
              >
                <rect
                  x={x0}
                  y={y0}
                  width={x1 - x0}
                  height={y1 - y0}
                  fill="none"
                  stroke={color}
                  strokeWidth={1.8 * u}
                />
                <rect
                  x={labelX}
                  y={labelY}
                  width={tagW}
                  height={tagH}
                  rx={2 * u}
                  fill="rgba(6, 10, 17, 0.9)"
                  stroke={color}
                  strokeWidth={0.8 * u}
                />
                <text
                  x={labelX + 3 * u}
                  y={labelY + 7.8 * u}
                  fill="#ffffff"
                  fontSize={6.8 * u}
                  fontFamily="var(--mono)"
                  fontWeight="700"
                >
                  {tagText}
                </text>
              </g>
            );
          })}
        </svg>
      </div>
    </div>
  );
}

export default function ResolutionGrid({ replay }) {
  const [gridId, setGridId] = useState(replay.grids[0].id);
  const [showSceneAnchors, setShowSceneAnchors] = useState(true);

  const activeGrid = replay.grids.find((g) => g.id === gridId) ?? replay.grids[0];

  return (
    <section
      id="resolution-grid"
      className="section"
      data-resolution-grid-digest={replay.digest}
      data-grid-id={activeGrid.id}
      data-grid-width={String(activeGrid.width)}
      data-grid-height={String(activeGrid.height)}
      data-detection-count={String(activeGrid.detections.length)}
      aria-labelledby="resolution-grid-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("resolution-grid")}</span>
              <i aria-hidden="true" />
              <span className="micro">Resolution floor and size contracts</span>
            </p>
            <h3 className="display-3" id="resolution-grid-title">
              <Lit text="How [small] can the ball and players appear?" />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Downsampling a camera feed trades bandwidth for small-object visibility. Here the exact
              same synthetic Juniper Court frame (<code>garden-24.png</code>, 896 x 504) is
              resampled onto three progressively coarser 16:9 grids (192 x 108, 48 x 27, and 32 x
              18) and scored by the pinned pure-Rust <code>MOD-YOLOXNANO-001</code> package.
            </p>
            <p className="prose">
              Authored scene object names stay strictly separate from COCO-80 detector labels. At
              192 x 108 the basketball shrinks to roughly 5 pixels and the detector stops proposing{" "}
              <code>sports ball</code>; at 48 x 27 the far player disappears; at 32 x 18 the model
              still executes 1.22 billion MACs and proposes zero classes, which is never absence.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow="Pinned MOD-YOLOXNANO-001 · BILINEAR downsample · NEAREST crop · ERR-DECODE-001 size contracts"
            title="Compare nearest-neighbor pixel grids, native detector boxes, and unsupported-size refusals."
            badge={<Badge kind="measured">Native YOLOX-Nano outputs</Badge>}
            note="Uncalibrated COCO-80 proposals on one synthetic court frame. Zero proposals never certifies physical absence."
          >
            <div className={styles.controlBar}>
              <div className={styles.gridGroup} role="group" aria-label="Select input grid resolution">
                {replay.grids.map((g) => (
                  <button
                    key={g.id}
                    type="button"
                    aria-pressed={g.id === activeGrid.id}
                    onClick={() => setGridId(g.id)}
                  >
                    <strong>{g.label}</strong>
                    <small>{g.shortNote}</small>
                  </button>
                ))}
              </div>

              <button
                type="button"
                className={styles.toggleBtn}
                aria-pressed={showSceneAnchors}
                onClick={() => setShowSceneAnchors((v) => !v)}
              >
                {showSceneAnchors ? "Hide scene anchors" : "Show scene anchors"}
              </button>
            </div>

            <div className={styles.visualPair}>
              <GridStage
                grid={activeGrid}
                sceneObjects={replay.sceneObjects}
                showSceneAnchors={showSceneAnchors}
                isCrop={false}
              />
              <GridStage
                grid={activeGrid}
                sceneObjects={replay.sceneObjects}
                showSceneAnchors={showSceneAnchors}
                isCrop={true}
              />
            </div>

            <div className={styles.detailSplit}>
              <div className={styles.proposalsCard} aria-live="polite">
                <div className={styles.cardHead}>
                  <h4>{`Pinned native detector proposals on ${activeGrid.label}`}</h4>
                  <span>{`${activeGrid.detections.length} proposed · ${activeGrid.executedMacs.toLocaleString("en-US")} MACs`}</span>
                </div>

                {activeGrid.detections.length > 0 ? (
                  <div className={styles.tableWrap}>
                    <table className={styles.detTable}>
                      <thead>
                        <tr>
                          <th>Detector label (COCO-80)</th>
                          <th>Score</th>
                          <th>Exact report box (px)</th>
                          <th>Box size (px)</th>
                          <th>Row</th>
                        </tr>
                      </thead>
                      <tbody>
                        {activeGrid.detections.map((det, idx) => (
                          <tr key={`${det.row}-${idx}`} data-proposal-row={det.label}>
                            <td>
                              <span
                                className={styles.swatch}
                                style={{ background: LABEL_COLOR[det.label] ?? "#cbd5e1" }}
                              />
                              <code>{det.label}</code>
                            </td>
                            <td>{fmtScore(det.score)}</td>
                            <td>
                              [{det.boundsPx.map((n) => n.toFixed(1)).join(", ")}]
                            </td>
                            <td>
                              {det.widthPx.toFixed(1)} x {det.heightPx.toFixed(1)}
                            </td>
                            <td>{det.row}</td>
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                ) : (
                  <div className={styles.emptyBox} data-empty-proposals>
                    <strong>No class proposed (0 detections)</strong>
                    <p>
                      Native inference still ran to completion (<code>status = inferred</code>,{" "}
                      <code>{activeGrid.executedMacs.toLocaleString("en-US")}</code> MACs), and no
                      COCO-80 class crossed the package threshold (
                      <code>{activeGrid.minimumScorePpm / 10000}%</code>). All four authored scene
                      objects are still in the underlying frame; zero proposals is never evidence
                      that the court is empty.
                    </p>
                  </div>
                )}

                <div className={styles.recipeRow}>
                  <div>
                    <span>Resampling recipe</span>
                    <code>{replay.resamplingRecipe.downsampleFilter}</code>
                  </div>
                  <div>
                    <span>Model package</span>
                    <code>
                      {replay.modelPackage.modelId} · {replay.modelPackage.packageSha256.slice(0, 23)}...
                    </code>
                  </div>
                </div>
              </div>

              <div className={styles.sceneCard}>
                <div className={styles.cardHead}>
                  <h4>Scene objects vs detector labels (kept distinct)</h4>
                  <span>{`Scale ${(activeGrid.scaleRelativeTo896 * 100).toFixed(1)}%`}</span>
                </div>
                <ul className={styles.sceneList}>
                  {replay.sceneObjects.map((obj) => {
                    const estW = (obj.referenceWidthPx896 * activeGrid.scaleRelativeTo896).toFixed(1);
                    const estH = (obj.referenceHeightPx896 * activeGrid.scaleRelativeTo896).toFixed(1);
                    const sx = obj.centerNorm[0] * activeGrid.width;
                    const sy = obj.centerNorm[1] * activeGrid.height;
                    const matchedBox = activeGrid.detections.find(
                      (d) =>
                        d.label === obj.expectedCocoLabel &&
                        sx >= d.boundsPx[0] &&
                        sx <= d.boundsPx[2] &&
                        sy >= d.boundsPx[1] &&
                        sy <= d.boundsPx[3],
                    );
                    const hit = Boolean(matchedBox);
                    const proposed = hit ? `${matchedBox.label} proposed` : "not proposed";
                    return (
                      <li key={obj.id} data-scene-object={obj.id}>
                        <div className={styles.sceneTop}>
                          <strong>{obj.sceneName}</strong>
                          <span className={hit ? styles.badgeOk : styles.badgeMiss}>
                            {proposed}
                          </span>
                        </div>
                        <small>
                          Expected footprint on {activeGrid.label}: ~{estW} x {estH} px · COCO-80
                          vocabulary term: <code>{obj.expectedCocoLabel}</code>
                        </small>
                      </li>
                    );
                  })}
                </ul>
              </div>
            </div>

            <div className={styles.summaryStrip}>
              {replay.grids.map((g) => (
                <button
                  key={g.id}
                  type="button"
                  className={styles.summaryTile}
                  data-grid-summary={g.id}
                  aria-pressed={g.id === activeGrid.id}
                  onClick={() => setGridId(g.id)}
                >
                  <div className={styles.tileHead}>
                    <strong>{g.label}</strong>
                    <span>{g.role}</span>
                  </div>
                  <p>
                    Ball: ~{g.estimatedBallPx.toFixed(1)} px · Players: ~
                    {g.estimatedFarPlayerHeightPx.toFixed(0)} to{" "}
                    {g.estimatedNearPlayerHeightPx.toFixed(0)} px
                  </p>
                  <p className={styles.tileResult}>
                    {g.detectionCount > 0
                      ? `${g.detectionCount} ${g.detectionCount === 1 ? "proposal" : "proposals"}: ${[...new Set(g.detections.map((d) => d.label))].join(", ")}`
                      : "0 proposals (no class proposed)"}
                  </p>
                </button>
              ))}
            </div>

            <div className={styles.refusalCard}>
              <div className={styles.cardHead}>
                <h4>Native input-size contracts and retained unsupported-size refusals</h4>
                <span>Hard ceilings: 4096 px/axis · 4,194,304 px total · no silent downsampling</span>
              </div>
              <div className={styles.tableWrap}>
                <table className={styles.refTable}>
                  <thead>
                    <tr>
                      <th>Probed size</th>
                      <th>Pixels</th>
                      <th>Contract violated</th>
                      <th>Refusal ID</th>
                      <th>Native verdict</th>
                    </tr>
                  </thead>
                  <tbody>
                    {replay.unsupportedSizeRefusals.map((ref) => (
                      <tr key={ref.id} data-size-refusal={ref.id}>
                        <td>
                          <code>{`${ref.width} x ${ref.height}`}</code>
                        </td>
                        <td>{ref.pixels.toLocaleString("en-US")}</td>
                        <td className={styles.wrapCell}>{ref.reasonSummary}</td>
                        <td>
                          <code className={styles.refCode}>{ref.refusalId}</code>
                        </td>
                        <td className={styles.wrapCell}>
                          <code>{`exit ${ref.exitCode}`}</code> · {ref.stderrFirstLine}
                        </td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            </div>

            <details className={styles.proofDrawer}>
              <summary>Inspect pinned source frame, downsampled grids, native watch reports, and size refusals</summary>
              <p>
                Every downsampled JPEG, nearest-neighbor crop, <code>fss-event watch</code> JSON
                report, and <code>ERR-DECODE-001</code> size refusal below is pinned by SHA-256 in{" "}
                <code>replay.json</code> and checked during static export.
              </p>
              <ul>
                {replay.grids.map((g) => (
                  <li key={g.id}>
                    <strong>{`${g.label} (${g.detectionCount} ${g.detectionCount === 1 ? "proposal" : "proposals"})`}</strong> ·{" "}
                    <a href={BASE + g.watchReportFile}>Native watch report</a> ·{" "}
                    <a href={BASE + g.gridJpgFile}>Input JPEG</a> ·{" "}
                    <a href={BASE + g.cropPngFile}>Nearest crop PNG</a> ·{" "}
                    <a href={BASE + g.importReceiptFile}>Import receipt</a>
                  </li>
                ))}
                <li>
                  <strong>Unsupported-size refusals (ERR-DECODE-001)</strong> ·{" "}
                  {replay.unsupportedSizeRefusals.map((ref, i) => (
                    <span key={ref.id}>
                      {i > 0 ? " · " : ""}
                      <a href={BASE + ref.receiptFile}>{`${ref.width}x${ref.height} refusal`}</a>
                    </span>
                  ))}
                </li>
                <li>
                  <strong>Original frame, summary &amp; manifest</strong> ·{" "}
                  <a href={replay.sourceFrame.path}>Original 896x504 PNG</a> ·{" "}
                  <a href={BASE + "summary.json"}>Recipe &amp; summary JSON</a> ·{" "}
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

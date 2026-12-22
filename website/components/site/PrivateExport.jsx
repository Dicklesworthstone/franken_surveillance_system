"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import styles from "./PrivateExport.module.css";

const base = "/watch/private-export/";

function fmtBytes(n) {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${n.toLocaleString("en-US")} B`;
}

function shortHash(value, chars = 14) {
  if (typeof value !== "string") return String(value);
  if (value.startsWith("sha256:")) return `sha256:${value.slice(7, 7 + chars)}`;
  return value;
}

export default function PrivateExport({ replay }) {
  const [split, setSplit] = useState(50);
  const { x, y, w, h } = replay.maskRect;
  const maskPct = ((replay.pixelAudit.maskedAreaPixels / (replay.width * replay.height)) * 100).toFixed(1);

  return (
    <section
      id="private-export"
      className="section"
      data-private-export-digest={replay.digest}
      aria-labelledby="private-export-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("private-export")}</span>
              <i aria-hidden="true" />
              <span className="micro">Privacy before export</span>
            </p>
            <h3 className="display-3" id="private-export-title">
              <Lit text="A private [evidence export]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Owner-declared privacy masks apply before pixels reach analysis or export. Slide across porch frame{" "}
              {replay.frameSegment} (+{replay.frameSeconds.toFixed(1)} s) to compare the original synthetic picture with
              the masked derivative, inspect the zero-disallowed-pixel audit on the downloaded file, and see what bytes
              and capabilities the receiving agent is actually allowed to touch.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow={`sensor:porch · mask (${x}, ${y}, ${w}x${h})`}
            title="Original synthetic frame vs genuinely masked native export."
            badge={<Badge kind="measured">Native privacy mask</Badge>}
            note="Mask declared via fss-event privacy-mask declare; exported via fss-file export-movie; raw extract refused."
          >
            <div className={styles.compareStage} data-split={split}>
              <div className={styles.wipeFrame}>
                <img
                  loading="lazy"
                  src={base + replay.masked.jpgFile}
                  alt="Masked porch evidence export with owner privacy rectangle redacted"
                  width={replay.width}
                  height={replay.height}
                  className={styles.imgBase}
                />
                <div
                  className={styles.imgOverlayWrap}
                  style={{ clipPath: `inset(0 ${100 - split}% 0 0)` }}
                >
                  <img
                    loading="lazy"
                    src={base + replay.original.jpgFile}
                    alt="Original synthetic porch frame before privacy mask policy"
                    width={replay.width}
                    height={replay.height}
                    className={styles.imgBase}
                  />
                </div>
                <div
                  className={styles.maskOutline}
                  style={{
                    left: `${(x / replay.width) * 100}%`,
                    top: `${(y / replay.height) * 100}%`,
                    width: `${(w / replay.width) * 100}%`,
                    height: `${(h / replay.height) * 100}%`,
                  }}
                  aria-hidden="true"
                >
                  <span>Mask ({w}x{h})</span>
                </div>
                <div className={styles.divider} style={{ left: `${split}%` }} aria-hidden="true" />
                <span className={styles.tagLeft}>Original ({fmtBytes(replay.original.jpgBytes)})</span>
                <span className={styles.tagRight}>Masked ({fmtBytes(replay.masked.jpgBytes)})</span>
              </div>

              <div className={styles.controls}>
                <label className={styles.sliderLabel} htmlFor="private-export-slider">
                  Wipe position: <strong>{split}% original / {100 - split}% masked</strong>
                </label>
                <input
                  id="private-export-slider"
                  type="range"
                  min="0"
                  max="100"
                  value={split}
                  aria-label="Compare original porch frame and masked export"
                  onChange={(e) => setSplit(Number(e.target.value))}
                  className={styles.range}
                />
                <div className={styles.presets} role="group" aria-label="Comparison presets">
                  {[
                    [100, "Original frame"],
                    [50, "Split 50 / 50"],
                    [0, "Masked export"],
                  ].map(([val, label]) => (
                    <button
                      key={val}
                      type="button"
                      aria-pressed={split === val}
                      onClick={() => setSplit(val)}
                    >
                      {label}
                    </button>
                  ))}
                </div>
              </div>
            </div>

            <div className={styles.cards}>
              <div className={styles.card} data-panel="pixel-audit">
                <div className={styles.cardHead}>
                  <h4>Downloaded export audit (masked-20.pgm)</h4>
                  <span className={styles.pillOk}>0 disallowed pixels</span>
                </div>
                <dl className={styles.kvList}>
                  <div className={styles.kvRow}>
                    <dt>Pixels inside mask ({x}, {y}, {w}x{h})</dt>
                    <dd>
                      {replay.pixelAudit.maskedAreaPixels.toLocaleString("en-US")} pixels ({maskPct}% of frame):{" "}
                      {replay.pixelAudit.maskedNonFillInMask} non-fill pixels remain (all equal BT.601 black luma{" "}
                      {replay.fillLuma}; original had{" "}
                      {replay.pixelAudit.originalDistinctFromFillInMask.toLocaleString("en-US")} distinct pixels)
                    </dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Pixels outside mask</dt>
                    <dd>
                      {replay.pixelAudit.outsideMaskPixelDiffs} /{" "}
                      {replay.pixelAudit.outsideAreaPixels.toLocaleString("en-US")} changed (exact luma preserved)
                    </dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Unauthorized source handles inside export files</dt>
                    <dd>
                      {replay.pixelAudit.embeddedSourceHandlesFound} found in masked-20.pgm and masked-20.jpg (no
                      fss:// URI, sensor ID, import digest, or capsule digest embedded)
                    </dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Lossless export vs lossy preview</dt>
                    <dd>
                      Exact pixel proof uses masked-20.pgm ({fmtBytes(replay.masked.pgmBytes)}); masked-20.jpg (
                      {fmtBytes(replay.masked.jpgBytes)}, {replay.masked.jpegByteDelta.toLocaleString("en-US")} B
                      smaller than original JPEG) honestly reports <code>mjpeg_exact_redaction_pixels=false</code>.
                    </dd>
                  </div>
                </dl>
              </div>

              <div className={styles.card} data-panel="agent-permissions">
                <div className={styles.cardHead}>
                  <h4>Bytes &amp; permissions the receiving agent gets</h4>
                  <span className={styles.pillWarn}>Raw extract refused</span>
                </div>
                <dl className={styles.kvList}>
                  <div className={styles.kvRow}>
                    <dt>Receiving agent capabilities (orient)</dt>
                    <dd>{replay.agentPermissions.effectiveCapabilities.join(", ")}</dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Visible vs redacted domains</dt>
                    <dd>
                      Visible: {replay.agentPermissions.visibleDomains.join(", ")} · Redacted:{" "}
                      {replay.agentPermissions.redactedDomains.join(", ")}
                    </dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Raw source extract attempt</dt>
                    <dd>
                      <code>{replay.refusal.refusalId}</code> (exit {replay.refusal.exitCode}, {replay.refusal.outputBytes}{" "}
                      B written; no override capability exists)
                    </dd>
                  </div>
                  <div className={styles.kvRow}>
                    <dt>Delivered masked bytes</dt>
                    <dd>
                      {fmtBytes(replay.masked.pgmBytes)} exact PGM ({shortHash(replay.masked.pgmSha256, 12)}) ·{" "}
                      {fmtBytes(replay.masked.jpgBytes)} preview JPEG ({shortHash(replay.masked.jpgSha256, 12)})
                    </dd>
                  </div>
                </dl>
              </div>
            </div>

            <div className={styles.lineage} data-panel="derivative-lineage">
              <h4>Verified derivative lineage ({replay.masked.lineageDomain})</h4>
              <div className={styles.lineageGrid}>
                <div className={styles.lineageStep}>
                  <span>01 · Policy generation {replay.policyGeneration}</span>
                  <code>{shortHash(replay.policyDigest, 16)}</code>
                  <small>{replay.redactionTransform}</small>
                </div>
                <div className={styles.lineageStep}>
                  <span>02 · Sensor mask binding</span>
                  <code>{shortHash(replay.bindingDigest, 16)}</code>
                  <small>{replay.masked.binding}</small>
                </div>
                <div className={styles.lineageStep}>
                  <span>03 · Unmasked lineage</span>
                  <code>{shortHash(replay.original.lineageDigest, 16)}</code>
                  <small>no_policy_declared (distinct)</small>
                </div>
                <div className={styles.lineageStep}>
                  <span>04 · Masked derivative lineage</span>
                  <code>{shortHash(replay.masked.lineageDigest, 16)}</code>
                  <small>Shared by masked PGM &amp; JPEG</small>
                </div>
              </div>
            </div>

            <details className={styles.receipts}>
              <summary>Inspect all privacy-mask, lineage, and refusal receipts ({replay.receiptFiles.length} files)</summary>
              <p>
                Every export receipt pins the exact <code>privacy_mask_policy</code>,{" "}
                <code>privacy_mask_binding_digest</code>, and <code>movie_output_lineage_sha256</code>. Attempting to
                bypass the policy with <code>fss-file extract</code> fails closed with{" "}
                <code>{replay.refusal.refusalId}</code>.
              </p>
              <ul>
                {replay.receiptFiles.map((file) => (
                  <li key={file.name}>
                    <a href={base + file.name} className={styles.proofLink}>
                      {file.name}
                    </a>
                    <span>· {fmtBytes(file.bytes)}</span>
                    <span>· {shortHash(file.sha256, 12)}</span>
                  </li>
                ))}
                <li>
                  <a href={base + "replay.json"} className={styles.proofLink}>
                    replay.json
                  </a>
                  <span>· SHA-256 manifest</span>
                </li>
              </ul>
            </details>
          </Figure>
        </div>
      </div>
    </section>
  );
}

"use client";

import { useEffect, useRef, useState } from "react";
import { sectionIndex } from "./chapters";
import { useFilm } from "./Feed";
import { Badge, Figure, Lit } from "./ui";
import styles from "./NightDigest.module.css";

const base = "/watch/night-digest/";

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

export default function NightDigest({ replay }) {
  const [selectedId, setSelectedId] = useState("delivery-dropout");
  const [videoOpen, setVideoOpen] = useState(false);
  const videoRef = useRef(null);

  const active = replay.moments.find((m) => m.id === selectedId) ?? replay.moments[0];
  const rawDigest = active.recordingSha256.replace(/^sha256:/, "");
  const { source: verifiedVideo, failure: videoFailure, retry: retryVideo } = useFilm(
    { video: active.recordingUrl, videoDigest: rawDigest },
    videoOpen && !active.hasGap,
  );

  useEffect(() => {
    setVideoOpen(false);
  }, [selectedId]);

  useEffect(() => {
    const el = videoRef.current;
    if (!el || !verifiedVideo) return;
    const seek = () => {
      try {
        el.currentTime = active.sourceSeconds;
      } catch {
        // Ignore seek errors before metadata completes.
      }
    };
    if (el.readyState >= 1) seek();
    else el.addEventListener("loadedmetadata", seek, { once: true });
    return () => el.removeEventListener("loadedmetadata", seek);
  }, [verifiedVideo, active.sourceSeconds]);

  return (
    <section
      id="night-digest"
      className="section"
      data-night-digest={replay.digest}
      aria-labelledby="night-digest-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("night-digest")}</span>
              <i aria-hidden="true" />
              <span className="micro">Morning review</span>
            </p>
            <h3 className="display-3" id="night-digest-title">
              <Lit text="Review a night in [three moments]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              All three staged night encounters land in one unified ledger ending at morning anchor{" "}
              {replay.morningAnchor.sequence}. Read the morning digest with three verified source stills in{" "}
              {fmtBytes(replay.reviewBytes.digestWithStillsBytes)} instead of downloading{" "}
              {fmtBytes(replay.reviewBytes.rawThreeEncountersVideoBytes)} of recordings, open any statement at its exact
              source second, and inspect the two-second porch gap and explicit unknowns.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow={`Morning anchor ${replay.morningAnchor.sequence} · three encounters`}
            title="Three linked statements, one camera dropout gap, one explicit unknown, and exact review bytes."
            badge={<Badge kind="measured">Native morning digest</Badge>}
            note="Compiled from one unified deployment importing after-hours.mp4, delivery-dropout/dropout.mkv, and wildlife.mp4."
          >
            <div className={styles.metrics} data-panel="review-bytes">
              <div className={styles.metricCard}>
                <span>Morning digest + 3 verified stills</span>
                <strong>{fmtBytes(replay.reviewBytes.digestWithStillsBytes)}</strong>
                <small>
                  {fmtBytes(replay.reviewBytes.morningBriefBytes)} native brief +{" "}
                  {fmtBytes(replay.reviewBytes.verifiedStillsBytes)} verified JPEGs
                </small>
              </div>
              <div className={styles.metricCard}>
                <span>All 3 encounter recordings</span>
                <strong>{fmtBytes(replay.reviewBytes.rawThreeEncountersVideoBytes)}</strong>
                <small>{replay.reviewBytes.compressionRatio}x larger than morning digest + stills</small>
              </div>
              <div className={styles.metricCard}>
                <span>Native ledger bytes read</span>
                <strong>{fmtBytes(replay.reviewBytes.nativeLedgerReadBytes)}</strong>
                <small>{replay.morningAnchor.consumedTokens.toLocaleString("en-US")} context tokens (brief view)</small>
              </div>
              <div className={styles.metricCard}>
                <span>Morning anchor &amp; debt</span>
                <strong>Anchor {replay.morningAnchor.sequence}</strong>
                <small>
                  {shortHash(replay.morningAnchor.authorityRoot, 12)} · {replay.morningAnchor.epistemicDebtCount}{" "}
                  epistemic debt items
                </small>
              </div>
            </div>

            <div className={styles.statements} role="list" aria-label="Morning digest statements">
              {replay.moments.map((moment) => {
                const isSelected = moment.id === active.id;
                return (
                  <article
                    key={moment.id}
                    role="listitem"
                    className={isSelected ? styles.statementActive : styles.statement}
                    data-moment-card={moment.id}
                  >
                    <div className={styles.stmtHead}>
                      <span className={styles.clock}>{moment.clock}</span>
                      <span className={moment.hasGap ? styles.stateGap : styles.stateIndeterminate}>
                        {moment.knowledgeState}
                      </span>
                      <span className={styles.anchorPill}>Anchor {moment.anchorSequence}</span>
                    </div>
                    <h4>{moment.title}</h4>
                    <p className={styles.stmtText}>{moment.statement}</p>
                    <div className={styles.stmtMeta}>
                      <span>
                        {moment.camera} · source +{moment.sourceSeconds.toFixed(3)} s ·{" "}
                        {fmtBytes(moment.recordingBytes)} recording
                      </span>
                      <code>{shortHash(moment.anchorDigest, 14)}</code>
                    </div>
                    <div className={styles.stmtActions}>
                      <button
                        type="button"
                        className={styles.openBtn}
                        aria-pressed={isSelected}
                        onClick={() => setSelectedId(moment.id)}
                      >
                        {isSelected
                          ? `Inspecting +${moment.sourceSeconds.toFixed(3)} s`
                          : `Open at +${moment.sourceSeconds.toFixed(3)} s`}
                      </button>
                      <a href={moment.recordingUrl} className={styles.proofLink}>
                        Recording
                      </a>
                      <a href={moment.watchReceipt} className={styles.proofLink}>
                        Anchor receipt
                      </a>
                    </div>
                  </article>
                );
              })}
            </div>

            <div className={styles.unknownBand} data-panel="explicit-unknown">
              <div className={styles.unknownHead}>
                <span className={styles.stateUnknown}>{replay.explicitUnknown.knowledgeState}</span>
                <h4>{replay.explicitUnknown.title}</h4>
                <span className={styles.anchorPill}>Anchor {replay.explicitUnknown.anchorSequence}</span>
              </div>
              <p className={styles.unknownText}>{replay.explicitUnknown.statement}</p>
              <div className={styles.proofBar}>
                <a href={replay.explicitUnknown.proofBriefUrl} className={styles.proofLink}>
                  Morning brief capsule (Anchor {replay.explicitUnknown.anchorSequence})
                </a>
                <a href={replay.explicitUnknown.proofGapUrl} className={styles.proofLink}>
                  Dropout gap coverage receipt
                </a>
                <a href={replay.explicitUnknown.proofWildlifeUrl} className={styles.proofLink}>
                  Unclassified garden watch receipt
                </a>
                <a href={replay.explicitUnknown.recordingUrl} className={styles.proofLink}>
                  Interrupted porch recording
                </a>
              </div>
            </div>

            <div className={styles.inspector} data-inspector-moment={active.id}>
              <div className={styles.inspectorHead}>
                <div>
                  <span className={styles.clock}>
                    {active.clock} · {active.camera} · source +{active.sourceSeconds.toFixed(3)} s
                  </span>
                  <h4>{active.title}</h4>
                </div>
                <span className={styles.anchorPill}>
                  Anchor {active.anchorSequence} · {shortHash(active.anchorDigest, 12)}
                </span>
              </div>

              <div className={styles.inspectorGrid}>
                <div className={styles.mediaPane}>
                  {active.hasGap ? (
                    <>
                      <img
                        loading="lazy"
                        src={active.stillUrl}
                        alt={active.stillCaption}
                        width={640}
                        height={360}
                        className={styles.stillImg}
                      />
                      <div className={styles.gapBarWrap} data-gap-visual="delivery-dropout">
                        <div className={styles.gapLabelRow}>
                          <span>Recording timeline (0.0 s to {active.durationSeconds.toFixed(1)} s)</span>
                          <strong>
                            Missing +{active.gapStartSeconds.toFixed(1)} s to +{active.gapEndSeconds.toFixed(1)} s (
                            {active.missingFrames} frames)
                          </strong>
                        </div>
                        <div className={styles.gapTrack} aria-hidden="true">
                          <i
                            className={styles.gapHole}
                            style={{
                              left: `${(active.gapStartSeconds / active.durationSeconds) * 100}%`,
                              width: `${((active.gapEndSeconds - active.gapStartSeconds) / active.durationSeconds) * 100}%`,
                            }}
                          />
                        </div>
                        <p className={styles.mediaCaption}>
                          {active.stillCaption}. Native watch retained {active.witnessCount} coverage witnesses around
                          the gap and flagged <code>presentation_continuity_unproven</code> across the missing two
                          seconds.{" "}
                          <a href={active.dropoutExhibitHref} className={styles.proofLink}>
                            Compare complete vs interrupted takes in the dropout exhibit
                          </a>
                        </p>
                      </div>
                    </>
                  ) : videoOpen ? (
                    <div className={styles.videoWrap}>
                      {verifiedVideo ? (
                        <video
                          ref={videoRef}
                          src={verifiedVideo}
                          poster={active.stillUrl}
                          controls
                          playsInline
                          preload="auto"
                          className={styles.stillImg}
                          data-source-video={active.id}
                        />
                      ) : videoFailure ? (
                        <div className={styles.videoActions}>
                          <p className={styles.mediaCaption}>{videoFailure}</p>
                          <button type="button" className={styles.playSourceBtn} onClick={retryVideo}>
                            Verify and load recording again
                          </button>
                        </div>
                      ) : (
                        <p className={styles.mediaCaption}>Verifying SHA-256 of recording before playback...</p>
                      )}
                      <p className={styles.mediaCaption}>
                        Opened at source time +{active.sourceSeconds.toFixed(3)} s ({fmtBytes(active.recordingBytes)}{" "}
                        recording, {shortHash(active.recordingSha256, 14)}).
                      </p>
                    </div>
                  ) : (
                    <>
                      <img
                        loading="lazy"
                        src={active.stillUrl}
                        alt={active.stillCaption}
                        width={640}
                        height={360}
                        className={styles.stillImg}
                      />
                      <div className={styles.videoActions}>
                        <button
                          type="button"
                          className={styles.playSourceBtn}
                          onClick={() => setVideoOpen(true)}
                        >
                          Load recording at +{active.sourceSeconds.toFixed(3)} s ({fmtBytes(active.recordingBytes)})
                        </button>
                        <p className={styles.mediaCaption}>
                          {active.stillCaption} ({fmtBytes(active.stillBytes)} verified native JPEG ·{" "}
                          {shortHash(active.stillSha256, 14)}). The full video is not fetched until you ask for it.
                        </p>
                      </div>
                    </>
                  )}
                </div>

                <div className={styles.detailPane}>
                  <h5>Source custody &amp; anchor binding</h5>
                  <dl className={styles.kvList}>
                    <div className={styles.kvRow}>
                      <dt>Recording &amp; verified digest</dt>
                      <dd>
                        {fmtBytes(active.recordingBytes)} · {active.recordingSha256}
                      </dd>
                    </div>
                    <div className={styles.kvRow}>
                      <dt>Native import identity</dt>
                      <dd>{active.importIdentity}</dd>
                    </div>
                    <div className={styles.kvRow}>
                      <dt>Committed anchor &amp; root</dt>
                      <dd>
                        Sequence {active.anchorSequence} · {active.anchorDigest}
                      </dd>
                    </div>
                    <div className={styles.kvRow}>
                      <dt>Verified preview still</dt>
                      <dd>
                        {fmtBytes(active.stillBytes)} JPEG · {active.stillSha256}
                      </dd>
                    </div>
                    {active.eventId && (
                      <div className={styles.kvRow}>
                        <dt>Published event identity</dt>
                        <dd>{active.eventId}</dd>
                      </div>
                    )}
                  </dl>

                  <div className={styles.proofBar}>
                    <a href={active.recordingUrl} className={styles.proofLink}>
                      Download recording
                    </a>
                    <a href={active.importReceipt} className={styles.proofLink}>
                      Import receipt
                    </a>
                    <a href={active.watchReceipt} className={styles.proofLink}>
                      Watch receipt
                    </a>
                    {active.movieReceipt && (
                      <a href={active.movieReceipt} className={styles.proofLink}>
                        Gap interval receipt
                      </a>
                    )}
                    <a href={active.stillReceipt} className={styles.proofLink}>
                      Still export receipt
                    </a>
                  </div>
                </div>
              </div>
            </div>

            <details className={styles.receipts}>
              <summary>Inspect all unified night-digest receipts ({replay.receiptFiles.length} files)</summary>
              <p>
                Every JSON envelope validates against the repository&apos;s Draft 2020-12 schemas. Attempting the
                smaller <code>pulse</code> view failed closed with <code>{replay.morningAnchor.pulseRefusalErrorId}</code>{" "}
                rather than silently dropping epistemic debt; the <code>brief</code> view delivered all three encounters
                and preserved every unknown in {fmtBytes(replay.reviewBytes.morningBriefBytes)}.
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

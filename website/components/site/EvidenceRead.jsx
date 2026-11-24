"use client";

import { useState } from "react";
import { sectionIndex } from "./chapters";
import { Badge, Figure, Lit } from "./ui";
import styles from "./EvidenceRead.module.css";

const base = "/watch/evidence-read/";

function fmtBytes(n) {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB (${n.toLocaleString("en-US")} B)`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB (${n.toLocaleString("en-US")} B)`;
  return `${n.toLocaleString("en-US")} B`;
}

function fmtBytesShort(n) {
  if (n >= 1024 * 1024) return `${(n / (1024 * 1024)).toFixed(2)} MiB`;
  if (n >= 1024) return `${(n / 1024).toFixed(1)} KiB`;
  return `${n.toLocaleString("en-US")} B`;
}

function shortHash(value, chars = 14) {
  if (typeof value !== "string") return String(value);
  if (value.startsWith("sha256:")) return `sha256:${value.slice(7, 7 + chars)}`;
  if (value.startsWith("semantic-handle:sha256:")) {
    return `semantic-handle:sha256:${value.slice(23, 23 + chars)}`;
  }
  if (value.startsWith("fss://proof/sha256:")) {
    return `fss://proof/sha256:${value.slice(19, 19 + chars)}`;
  }
  return value;
}

export default function EvidenceRead({ replay }) {
  const [budgetId, setBudgetId] = useState("tight");
  const [readId, setReadId] = useState("receipt");

  const budget = replay.budgets[budgetId];
  const isTight = budgetId === "tight";
  const order = ["summary", "frame", "receipt"];
  const selected = replay.reads[readId];
  const admitted = isTight ? selected.admittedInTight : selected.admittedInSufficient;

  // Token and byte meters reflect the real native session state for the chosen read.
  let tokenUsed = replay.reads.summary.chargedTokens;
  let tokenAttempted = tokenUsed;
  if (readId === "receipt") {
    tokenAttempted = replay.reads.summary.chargedTokens + replay.reads.receipt.chargedTokens;
    tokenUsed = admitted ? tokenAttempted : replay.reads.summary.chargedTokens;
  }
  const tokenPct = Math.min(100, Math.round((tokenAttempted / budget.tokens) * 100));
  const tokenOver = tokenAttempted > budget.tokens;

  const byteAttempted =
    readId === "frame"
      ? replay.reads.frame.measuredReadBytes
      : replay.reads.summary.measuredMetadataReadBytes;
  const bytePct = Math.min(100, Math.round((byteAttempted / budget.readBytes) * 100));
  const byteOver = byteAttempted > budget.readBytes;

  return (
    <section
      id="evidence-read"
      className="section"
      data-evidence-read-digest={replay.digest}
      aria-labelledby="evidence-read-title"
    >
      <div className="wrap">
        <div className="section__head reveal">
          <div>
            <p className="section__eyebrow">
              <span className="data">{sectionIndex("evidence-read")}</span>
              <i aria-hidden="true" />
              <span className="micro">Priced hydration</span>
            </p>
            <h3 className="display-3" id="evidence-read-title">
              <Lit text="Spend one [evidence read]." />
            </h3>
          </div>
          <div className="section__words">
            <p className="prose">
              Every compact briefing names what it held back and what it costs to open. Pick one of three native reads
              from the Juniper House porch delivery event under a tight or sufficient budget, and compare what the
              runtime charges to verify custody against the bytes it hands back.
            </p>
          </div>
        </div>

        <div className="section__figures">
          <Figure
            as="div"
            className={styles.exhibit}
            eyebrow="Porch courier event · fixed budget"
            title="Summary handle, one verified camera frame, and full receipt under two real budgets."
            badge={<Badge kind="measured">Native hydration receipts</Badge>}
            note="All three objects and both refusals were produced directly by fss, fss-file, and fss-event over complete.mkv."
          >
            <div className={styles.budgetBar} data-budget={budgetId}>
              <div className={styles.budgetHead}>
                <div>
                  <h4>Choose a fixed budget</h4>
                  <p>{budget.summary}</p>
                </div>
                <div className={styles.budgetToggle} role="group" aria-label="Evidence budget">
                  {["tight", "sufficient"].map((id) => {
                    const item = replay.budgets[id];
                    return (
                      <button
                        key={id}
                        type="button"
                        aria-pressed={budgetId === id}
                        onClick={() => setBudgetId(id)}
                      >
                        {item.label}: {item.tokens.toLocaleString("en-US")} tokens · {fmtBytesShort(item.readBytes)}
                      </button>
                    );
                  })}
                </div>
              </div>

              <div className={styles.meterGrid}>
                <div className={styles.meterCard} data-meter="tokens">
                  <div className={styles.meterLabel}>
                    <span>Session token allowance</span>
                    <strong>
                      {tokenAttempted.toLocaleString("en-US")} / {budget.tokens.toLocaleString("en-US")} tokens
                    </strong>
                  </div>
                  <div className={styles.meterTrack} aria-hidden="true">
                    <div
                      className={tokenOver ? styles.meterFillOver : styles.meterFillOk}
                      style={{ width: `${tokenPct}%` }}
                    />
                  </div>
                  <span className={styles.meterSub}>
                    {tokenOver
                      ? `H0 already spent 5,000 tokens (${budget.h0RemainingTokens.toLocaleString("en-US")} left). H1 needs 16,000 and fails closed with 0 extra tokens debited.`
                      : `Durable journal committed ${tokenUsed.toLocaleString("en-US")} tokens; ${(budget.tokens - tokenUsed).toLocaleString("en-US")} remain in ${budget.sessionId}.`}
                  </span>
                </div>

                <div className={styles.meterCard} data-meter="bytes">
                  <div className={styles.meterLabel}>
                    <span>Custody verification read cap</span>
                    <strong>
                      {fmtBytesShort(byteAttempted)} / {fmtBytesShort(budget.readBytes)}
                    </strong>
                  </div>
                  <div className={styles.meterTrack} aria-hidden="true">
                    <div
                      className={byteOver ? styles.meterFillOver : styles.meterFillOk}
                      style={{ width: `${bytePct}%` }}
                    />
                  </div>
                  <span className={styles.meterSub}>
                    {byteOver
                      ? `Delivering a ${fmtBytesShort(replay.reads.frame.deliveredObjectBytes)} frame requires verifying ${fmtBytesShort(replay.reads.frame.measuredReadBytes)} of source custody, exceeding the ${fmtBytesShort(budget.readBytes)} cap.`
                      : `Verified ${fmtBytes(byteAttempted)} inside the ${fmtBytesShort(budget.readBytes)} read allowance.`}
                  </span>
                </div>
              </div>
            </div>

            <div className={styles.readCards} role="group" aria-label="Evidence read options">
              {order.map((id) => {
                const item = replay.reads[id];
                const ok = isTight ? item.admittedInTight : item.admittedInSufficient;
                return (
                  <button
                    key={id}
                    type="button"
                    className={styles.readCard}
                    data-read-card={id}
                    data-read-status={ok ? "admitted" : "refused"}
                    aria-pressed={readId === id}
                    onClick={() => setReadId(id)}
                  >
                    <div className={styles.readCardHead}>
                      <span className={styles.readLevel}>{item.level}</span>
                      <span className={ok ? styles.statusOk : styles.statusRefused}>
                        {ok ? "Admitted" : "Refused"}
                      </span>
                    </div>
                    <h4>{item.title}</h4>
                    <p className={styles.readCardDesc}>{item.shortDesc}</p>
                    <div className={styles.readCardStats}>
                      <span>
                        Delivered object: <strong>{fmtBytesShort(item.deliveredObjectBytes)}</strong>
                      </span>
                      <span>
                        {id === "frame" ? (
                          <>
                            Custody read: <strong>{fmtBytesShort(item.measuredReadBytes)}</strong>
                          </>
                        ) : (
                          <>
                            Native debit: <strong>{item.chargedTokens.toLocaleString("en-US")} tokens</strong>
                          </>
                        )}
                      </span>
                    </div>
                  </button>
                );
              })}
            </div>

            <div className={styles.stage} data-stage-read={readId} data-stage-admitted={String(admitted)}>
              <div className={styles.stageHeader}>
                <div>
                  <h4>{selected.title}</h4>
                  <p>
                    {admitted
                      ? `Admitted under the ${budget.label.toLowerCase()}. Every digest below matches the native receipt on disk.`
                      : `Refused under the ${budget.label.toLowerCase()}. No payload bytes were released and no extra session tokens were charged.`}
                  </p>
                </div>
                <span className={admitted ? styles.statusOk : styles.statusRefused}>
                  {admitted ? "Native read admitted" : "Fail-closed refusal"}
                </span>
              </div>

              {readId === "summary" && (
                <div className={styles.stageGrid}>
                  <div className={styles.box}>
                    <h5>Delivered H0 identity handle</h5>
                    <dl className={styles.kvList}>
                      <div className={styles.kvRow}>
                        <dt>Native hydration handle</dt>
                        <dd>{selected.handleId}</dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Event revision handle</dt>
                        <dd>{replay.eventHandle}</dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Lifecycle &amp; kind</dt>
                        <dd>
                          {selected.eventState} · {selected.eventKind} (single camera cannot corroborate itself)
                        </dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Canonical H0 artifact digest</dt>
                        <dd>{selected.artifactDigest}</dd>
                      </div>
                    </dl>
                  </div>
                  <div className={styles.box}>
                    <h5>Charged vs delivered</h5>
                    <dl className={styles.kvList}>
                      <div className={styles.kvRow}>
                        <dt>Delivered canonical H0 bytes</dt>
                        <dd>{fmtBytes(selected.deliveredObjectBytes)}</dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Signed JSON response envelope</dt>
                        <dd>{fmtBytes(selected.envelopeBytes)}</dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Durable session charge</dt>
                        <dd>
                          {selected.chargedTokens.toLocaleString("en-US")} tokens committed at{" "}
                          {shortHash(isTight ? selected.journalRootTight : selected.journalRootSufficient, 12)}
                        </dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Metadata read vs fixed ceiling</dt>
                        <dd>
                          {fmtBytes(selected.measuredMetadataReadBytes)} read (admission ceiling{" "}
                          {fmtBytesShort(selected.quotedReadCeilingBytes)})
                        </dd>
                      </div>
                    </dl>
                  </div>
                </div>
              )}

              {readId === "frame" && (
                <div className={styles.stageGrid}>
                  {admitted ? (
                    <div className={styles.frameWrap}>
                      <img
                        src={base + selected.imageFile}
                        alt={`Porch camera frame ${replay.frameSegment} at +${replay.frameSeconds.toFixed(1)} s`}
                        width={selected.width}
                        height={selected.height}
                        className={styles.frameImg}
                      />
                      <p className={styles.frameCaption}>
                        Native pure-Rust H.264 decode and JPEG encode of segment {replay.frameSegment} (+
                        {replay.frameSeconds.toFixed(1)} s) · {selected.width}x{selected.height} ·{" "}
                        {shortHash(selected.jpegSha256, 16)}
                      </p>
                    </div>
                  ) : (
                    <div className={styles.refusalBox} data-refusal="frame-bytes">
                      <h5>Refused before any pixel was released</h5>
                      <p className={styles.refusalMsg}>
                        Even though the exported JPEG is only {fmtBytesShort(selected.deliveredObjectBytes)}, verifying
                        the retained Matroska container before decoding segment {replay.frameSegment} reads{" "}
                        {fmtBytesShort(selected.measuredReadBytes)}. With a {fmtBytesShort(budget.readBytes)} cap,{" "}
                        <code>fss-file export-movie</code> exits with code {selected.refusalExitCode} and writes 0 bytes.
                      </p>
                      <code className={styles.refusalCode}>{selected.refusalStderr}</code>
                      <button
                        type="button"
                        className={styles.upgradeBtn}
                        onClick={() => setBudgetId("sufficient")}
                      >
                        Switch to sufficient budget ({fmtBytesShort(replay.budgets.sufficient.readBytes)})
                      </button>
                    </div>
                  )}

                  <div className={styles.box}>
                    <h5>Why one frame costs {selected.readAmplification}x its delivered size</h5>
                    <dl className={styles.kvList}>
                      <div className={styles.kvRow}>
                        <dt>Native source capsule handle</dt>
                        <dd>{selected.handleId}</dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Delivered JPEG / raw H.264 / decoded luma</dt>
                        <dd>
                          {fmtBytesShort(selected.deliveredObjectBytes)} JPEG · {fmtBytesShort(selected.rawH264Bytes)}{" "}
                          H.264 · {fmtBytesShort(selected.decodedLumaBytes)} luma
                        </dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Custody read bytes (decode / extract)</dt>
                        <dd>
                          {fmtBytes(selected.measuredReadBytes)} decode · {fmtBytesShort(selected.extractReadBytes)}{" "}
                          extract
                        </dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Source H.264 packet digest</dt>
                        <dd>{selected.h264Sha256}</dd>
                      </div>
                    </dl>
                  </div>
                </div>
              )}

              {readId === "receipt" && (
                <div className={styles.stageGrid}>
                  {admitted ? (
                    <div className={styles.box}>
                      <h5>Delivered H1 synopsis &amp; full event proof</h5>
                      <dl className={styles.kvList}>
                        <div className={styles.kvRow}>
                          <dt>Progressive H1 escalation handle</dt>
                          <dd>{selected.handleId}</dd>
                        </div>
                        <div className={styles.kvRow}>
                          <dt>Canonical H1 synopsis digest</dt>
                          <dd>{selected.artifactDigest}</dd>
                        </div>
                        <div className={styles.kvRow}>
                          <dt>Durable session charge</dt>
                          <dd>
                            {selected.chargedTokens.toLocaleString("en-US")} tokens committed at{" "}
                            {shortHash(selected.journalRootSufficient, 12)} (
                            {replay.budgets.sufficient.h1RemainingTokens.toLocaleString("en-US")} remaining)
                          </dd>
                        </div>
                        <div className={styles.kvRow}>
                          <dt>Preserved epistemic guard</dt>
                          <dd>
                            Event stays indeterminate; both protected worlds (real activity and benign artifact) stay
                            explicit.
                          </dd>
                        </div>
                      </dl>
                    </div>
                  ) : (
                    <div className={styles.refusalBox} data-refusal="h1-tokens">
                      <h5>Refused by durable session budget ({selected.refusalErrorId})</h5>
                      <p className={styles.refusalMsg}>
                        H0 already spent 5,000 of the 10,000 session tokens, leaving 5,000. Requesting H1 (16,000 tokens
                        quoted) fails closed with <code>outcome: &quot;refused&quot;</code>, <code>payload: null</code>,
                        and 0 additional tokens debited.
                      </p>
                      <code className={styles.refusalCode}>
                        {selected.refusalErrorId}: {selected.refusalWarning}
                      </code>
                      <button
                        type="button"
                        className={styles.upgradeBtn}
                        onClick={() => setBudgetId("sufficient")}
                      >
                        Switch to sufficient budget ({replay.budgets.sufficient.tokens.toLocaleString("en-US")} tokens)
                      </button>
                    </div>
                  )}

                  <div className={styles.box}>
                    <h5>Delivered receipt sizes across layers</h5>
                    <dl className={styles.kvList}>
                      <div className={styles.kvRow}>
                        <dt>Canonical H1 synopsis artifact</dt>
                        <dd>{fmtBytes(selected.deliveredObjectBytes)}</dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Signed H1 JSON envelope</dt>
                        <dd>{fmtBytes(selected.envelopeBytes)}</dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Native explain &amp; watch receipts</dt>
                        <dd>
                          {fmtBytesShort(selected.explainEnvelopeBytes)} explain ·{" "}
                          {fmtBytesShort(selected.watchReceiptBytes)} watch publish
                        </dd>
                      </div>
                      <div className={styles.kvRow}>
                        <dt>Retained canonical spool objects</dt>
                        <dd>
                          {fmtBytes(selected.canonicalEventObjectBytes)} event revision ·{" "}
                          {fmtBytes(selected.eventManifestObjectBytes)} manifest
                        </dd>
                      </div>
                    </dl>
                  </div>
                </div>
              )}

              <div className={styles.proofBar}>
                {readId === "summary" && (
                  <>
                    <a
                      href={base + (isTight ? selected.proofFileTight : selected.proofFileSufficient)}
                      className={styles.proofLink}
                    >
                      Inspect native H0 JSON ({isTight ? "tight" : "sufficient"} session)
                    </a>
                    <a href={base + "query-events.json"} className={styles.proofLink}>
                      Inspect query events handle
                    </a>
                  </>
                )}
                {readId === "frame" && (
                  <>
                    <a
                      href={base + (isTight ? selected.proofFileTight : selected.proofFileSufficient)}
                      className={styles.proofLink}
                    >
                      {isTight ? "Inspect 64 KiB frame refusal JSON" : "Inspect native frame export receipt"}
                    </a>
                    <a href={base + selected.proofFileExtract} className={styles.proofLink}>
                      Inspect raw H.264 extract receipt
                    </a>
                    {admitted && (
                      <a href={base + selected.imageFile} className={styles.proofLink}>
                        Open verified frame JPEG ({fmtBytesShort(selected.deliveredObjectBytes)})
                      </a>
                    )}
                  </>
                )}
                {readId === "receipt" && (
                  <>
                    <a
                      href={base + (isTight ? selected.proofFileTight : selected.proofFileSufficient)}
                      className={styles.proofLink}
                    >
                      {isTight ? "Inspect refused H1 envelope JSON" : "Inspect full H1 hydration JSON"}
                    </a>
                    <a href={base + selected.proofFileExplain} className={styles.proofLink}>
                      Inspect native explain JSON
                    </a>
                    <a href={base + selected.proofFileWatch} className={styles.proofLink}>
                      Inspect watch publish receipt
                    </a>
                  </>
                )}
              </div>
            </div>

            <div className={styles.compareTable} role="table" aria-label="Charged vs delivered bytes">
              <div className={styles.compareHead} role="row">
                <span role="columnheader">Evidence read</span>
                <span role="columnheader">Delivered object</span>
                <span role="columnheader">Charged / verified work</span>
                <span role="columnheader">Tight budget</span>
                <span role="columnheader">Sufficient budget</span>
              </div>
              {[
                {
                  id: "summary",
                  label: "Summary (H0 handle)",
                  sub: `${fmtBytesShort(replay.reads.summary.envelopeBytes)} signed envelope`,
                  delivered: fmtBytesShort(replay.reads.summary.deliveredObjectBytes),
                  charged: `5,000 tokens · ${fmtBytesShort(replay.reads.summary.measuredMetadataReadBytes)} read`,
                  tight: "Admitted (5,000 left)",
                  sufficient: "Admitted (20,000 left)",
                },
                {
                  id: "frame",
                  label: "One camera frame (seg 20)",
                  sub: `${fmtBytesShort(replay.reads.frame.rawH264Bytes)} H.264 · ${fmtBytesShort(replay.reads.frame.decodedLumaBytes)} luma`,
                  delivered: fmtBytesShort(replay.reads.frame.deliveredObjectBytes),
                  charged: `${fmtBytesShort(replay.reads.frame.measuredReadBytes)} custody read (${replay.reads.frame.readAmplification}x)`,
                  tight: "Refused (0 B written)",
                  sufficient: "Admitted (JPEG verified)",
                },
                {
                  id: "receipt",
                  label: "Full receipt & H1 synopsis",
                  sub: `${fmtBytesShort(replay.reads.receipt.envelopeBytes)} H1 + ${fmtBytesShort(replay.reads.receipt.watchReceiptBytes)} watch`,
                  delivered: fmtBytesShort(replay.reads.receipt.deliveredObjectBytes),
                  charged: `16,000 tokens · ${fmtBytesShort(replay.reads.receipt.measuredMetadataReadBytes)} read`,
                  tight: "Refused (ERR-AUTH-DENIED-001)",
                  sufficient: "Admitted (4,000 left)",
                },
              ].map((row) => (
                <div key={row.id} className={styles.compareRow} role="row" data-compare-row={row.id}>
                  <div className={styles.compareCell} role="cell">
                    <strong>{row.label}</strong>
                    <small>{row.sub}</small>
                  </div>
                  <div className={styles.compareCell} role="cell">
                    <span className={styles.mobileLabel}>Delivered object</span>
                    <span className={styles.mono}>{row.delivered}</span>
                  </div>
                  <div className={styles.compareCell} role="cell">
                    <span className={styles.mobileLabel}>Charged / verified work</span>
                    <span className={styles.mono}>{row.charged}</span>
                  </div>
                  <div className={styles.compareCell} role="cell">
                    <span className={styles.mobileLabel}>Tight budget</span>
                    <span className={styles.mono}>{row.tight}</span>
                  </div>
                  <div className={styles.compareCell} role="cell">
                    <span className={styles.mobileLabel}>Sufficient budget</span>
                    <span className={styles.mono}>{row.sufficient}</span>
                  </div>
                </div>
              ))}
            </div>

            <details className={styles.receipts}>
              <summary>Inspect all native hydration, frame, and refusal receipts ({replay.receiptFiles.length} files)</summary>
              <p>
                Every JSON envelope below validates against the repository&apos;s Draft 2020-12 schemas and verifies its{" "}
                <code>payloadDigest</code> verbatim. All reads are bound to the same porch delivery recording (
                <code>{shortHash(replay.sourceMovieSha256, 14)}</code>, {fmtBytes(replay.sourceMovieBytes)}).
              </p>
              <ul>
                {replay.receiptFiles.map((file) => (
                  <li key={file.name}>
                    <a href={base + file.name} className={styles.proofLink}>
                      {file.name}
                    </a>
                    <span>· {fmtBytesShort(file.bytes)}</span>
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

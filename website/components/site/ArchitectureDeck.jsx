"use client";
import { useRef, useState } from "react";
import { Badge, Drawer, Figure, Section } from "./ui";

const substrateStats = ({ verbs, implemented, registered }) => [
  ["4", "outside crates", "Everything else in the program is written in this repository, in Rust with unsafe code forbidden."],
  [String(verbs), "commands", "One fss program, grouped by task. Some hand over to a companion program."],
  ["16x", "faster detector", "Than the plain reference version, on an ordinary CPU, with bit-identical answers."],
  [`${implemented} of ${registered}`, "graph algorithms", "Marked implemented in the registry. None is qualified for release yet."],
];

const PLANES = [
  {
    id: "packet",
    code: "PLANE 01",
    name: "Packet",
    role: "Wire bytes, container framing and source continuity",
    owns: "First-party parsing of RTP/RTCP, RTSP over TCP, HTTP MJPEG, MP4/fMP4, Matroska, MPEG-TS, ONVIF XML, UniFi extended-FLV, TUTK-NEW (0xCC51 with DTLS 1.2) and Tuya 3.4/3.5 LAN frames. Stores exact original bytes under SHA-256 before anything decodes.",
    forbids: "Cannot invent capture timestamps, claim physical continuity after a gap, decode audio by default, or mutate policy or alert state.",
    crates: ["fss-packet", "fss-container", "fss-codec-h264", "fss-codec-h265", "fss-codec-mjpeg", "fss-codec-jpeg-encode", "fss-tutk", "fss-tuya", "fss-provision"],
    binaries: ["fss-capture-rtsp", "fss-capture-tutk", "fss-capture-tuya", "fss-capture-onvif", "fss-discover", "fss-file", "fss-probe"],
    proof: "H.264 (Baseline, Main, High) and H.265 Main decode bit-exact against offline FFmpeg oracle fixtures. Single-threaded, codec only, at 1080p: H.264 at 27.3 fps on a busy test pattern and 39 to 51 fps on a mostly still scene, H.265 at 26.7 fps. Wyze Cam v4 LAN lifecycle live-proven on owner hardware.",
    standing: "runs",
  },
  {
    id: "authority",
    code: "PLANE 02",
    name: "Authority",
    role: "Canonical history, custody, coverage, privacy and deletion",
    owns: "The single ordered EvidenceDeltaBatch history, crash-classifying append journal with torn-tail quarantine, child-first/root-last StagingSpool publication, CoverageWitness records, owner privacy masks, evidence holds, graph-complete deletion closure and fenced recovery backups.",
    forbids: "Never trusts model outputs as ground truth, never exposes uncommitted children through a published root, and never deletes objects locked by an active hold.",
    crates: ["fss-core", "fss-runtime", "fss-ledger", "fss-object", "fss-publication"],
    binaries: ["fss", "fss-custody", "fss-hold", "fss-backup", "fss-archive", "fss-export"],
    proof: "Torn-tail recovery, immutable sealed readers coexisting with active capture writers, graph-complete local deletion closure and irreversible restore fences tested in suite.",
    standing: "runs",
  },
  {
    id: "cognition",
    code: "PLANE 03",
    name: "Cognition",
    role: "Models, 3D geometry, calibrated fusion and graph analysis",
    owns: "Frozen Model IR (v1/v2) + offline ONNX importer, a scalar CPU executor and an optimized one 16x faster and bit-identical to it, YOLOX-Nano COCO-80 package, HOG/Kalman/Hungarian tracking, Schur-complement bundle adjustment, Brown-Conrady/fisheye rectification, FSATLAS1 localization, integer milliban fusion with Wilson/conformal/e-process math, and graph projections for coverage and failure analysis.",
    forbids: "Cognition is strictly derived and rebuildable. No detector score, tracker output, graph cut or VLM summary can alter canonical custody or grant effect authority.",
    crates: ["fss-tensor", "fss-model-ir", "fss-geometry", "fss-twin", "fss-fusion", "fss-graph-algorithms"],
    binaries: ["fss-infer", "fss-event", "fss-fuse", "fss-scene-fuse", "fss-evaluate", "fss-cover", "fss-clock-align"],
    proof: "YOLOX-Nano conforms to ONNX Runtime 1.30.0 (max error 3e-5, 0 ULP scalar-vs-optimized). Real-footage accuracy remains unmeasured.",
    standing: "built",
  },
  {
    id: "effect",
    code: "PLANE 04",
    name: "Effect",
    role: "Capability-scoped, idempotent external actions",
    owns: "Two-phase prepare, revalidate, commit, observe and reconcile lifecycle over durable EffectJournal records with idempotency keys, precondition digests, lease fences and explicit indeterminate states when a remote acknowledgement is lost.",
    forbids: "Never resends an unacknowledged dispatch blindly, never grants ambient credentials, and permanently rules out doors, weapons, pursuit or autonomous drone flight.",
    crates: ["fss-runtime", "fss-reference", "fss-cli"],
    binaries: ["fss-alert", "fss-review", "fss-export-package"],
    proof: "Loopback HTTP webhook relay proves single POST on repeat approval and zero duplicate POSTs when the receiver drops the connection without replying; TLS relays are built and tried only against local servers. Physical actuators are planned.",
    standing: "runs",
  },
  {
    id: "membrane",
    code: "MEMBRANE",
    name: "Agent Operating Layer (fss/1)",
    role: "SituationCapsule, WorldEnvelope, investigations and handoffs",
    owns: "Composes lower planes into anchor-pinned SituationCapsules across 8 token-budgeted views, preserves high-loss possible worlds across compression with SemanticCompressionReceipts, tracks durable InvestigationCases, work claims and shared findings, and writes root-last HandoffCapsules so no critical state lives only in chat.",
    forbids: "Not a fourth truth plane. Cannot strengthen a knowledge state, erase a failure domain, drop a protected warning to fit a token budget, or bypass effect authority.",
    crates: ["fss-core", "fss-reference", "fss-cli"],
    binaries: ["fss", "fss-mcp", "fss-hydration-rehearsal"],
    proof: "CLI and local stdio MCP share the diagnostic implementation. Authenticated remote MCP is built but not yet proven.",
    standing: "runs",
  },
];

const COMPARISON = [
  {
    dim: "The original video",
    nvr: "Usually re-encoded or overwritten on a loop",
    homelab: "Saved as clips, with no way to prove they are unchanged",
    vlm: "A few frames are sent and not kept",
    fss: "Original bytes kept and fingerprinted before anything is decoded",
  },
  {
    dim: "A camera that goes blind",
    nvr: "Often looks the same as a quiet night",
    homelab: "Looks quiet unless you built a check for it",
    vlm: "The model only knows about frames it was given",
    fss: "Recorded as not seen, with the times. Never as nobody there",
  },
  {
    dim: "How sure it is",
    nvr: "A motion trigger, on or off",
    homelab: "One confidence score per camera",
    vlm: "A sentence that sounds confident",
    fss: "A sum you can take apart, with shared faults counted once",
  },
  {
    dim: "What an AI agent gets",
    nvr: "Usually nothing made for one",
    homelab: "Scripts you write around an API",
    vlm: "A prompt, and whatever it remembers",
    fss: "14 set operations, short briefings and written handoffs",
  },
  {
    dim: "Acting on it",
    nvr: "A push message, sent as best it can",
    homelab: "An automation tied straight to the detector",
    vlm: "A tool call that runs at once",
    fss: "Allowed in advance, checked before and after, and not blindly repeated",
  },
  {
    dim: "Privacy and deleting",
    nvr: "You delete clips by hand",
    homelab: "Masks are optional, and cleanup is up to you",
    vlm: "Frames of your home go to someone else's server",
    fss: "Stays on your machine. Masks come first, and deletion follows every copy it tracks",
  },
  {
    dim: "Proven in real homes",
    nvr: "Yes, for years, with many cameras",
    homelab: "Yes, with a large community",
    vlm: "Easy to try today",
    fss: "No. It is unfinished and not qualified for release",
  },
];

const STANDING_LABEL = {
  runs: "Runs in tests",
  built: "Built, not yet proven on real footage",
  planned: "Planned",
};

// On a phone the comparison shows one other setup at a time beside this one.
const AGAINST = [
  ["nvr", "Video recorder"],
  ["homelab", "DIY home lab"],
  ["vlm", "AI on snapshots"],
];

export default function ArchitectureDeck({ counts }) {
  const [activeId, setActiveId] = useState("packet");
  const [against, setAgainst] = useState("nvr");
  const tabRefs = useRef([]);
  const plane = PLANES.find((p) => p.id === activeId) ?? PLANES[0];

  const onTabKeyDown = (event, index) => {
    let next = null;
    if (event.key === "ArrowDown" || event.key === "ArrowRight") next = (index + 1) % PLANES.length;
    else if (event.key === "ArrowUp" || event.key === "ArrowLeft") next = (index - 1 + PLANES.length) % PLANES.length;
    else if (event.key === "Home") next = 0;
    else if (event.key === "End") next = PLANES.length - 1;
    if (next == null) return;
    event.preventDefault();
    setActiveId(PLANES[next].id);
    tabRefs.current[next]?.focus();
  };

  return (
    <Section
      id="architecture"
      eyebrow="Under the hood"
      title="Built like a [flight recorder]."
      words={
        <p className="prose">
          Most setups join a camera app, a video library, a detector and a cloud account with scripts. Here one Rust
          codebase covers the whole path on your own machine, from the first network packet to the last line of the record.
        </p>
      }
    >
        <dl className="substrate reveal" aria-label="The program in numbers">
          {substrateStats(counts).map(([value, label, note]) => (
            <div key={label} className="substrate__item">
              <dt className="substrate__val num">{value}</dt>
              <dd>
                <strong>{label}</strong>
                <span>{note}</span>
              </dd>
            </div>
          ))}
        </dl>

        <Figure
          className="fig--flush compare"
          eyebrow="Beside ordinary setups"
          title="How it differs from what you could run tonight."
          titleId="compare-title"
          badge={<Badge kind="design">Our reading, not a benchmark</Badge>}
          note={
            <p>
              Recorders and home-lab setups are mature and support far more cameras. If you need something tonight, use one
              of those.
            </p>
          }
        >
          <div className="switch compare__pick" role="group" aria-label="Compare with">
            {AGAINST.map(([id, label]) => (
              <button key={id} type="button" aria-pressed={against === id} onClick={() => setAgainst(id)}>
                {label}
              </button>
            ))}
          </div>
          <div className="compare__scroll" tabIndex={0} role="group" aria-label="Comparison table, scrolls sideways">
            <table className="compare__table" data-against={against}>
              <thead>
                <tr>
                  <th scope="col">What matters</th>
                  <th scope="col" className="is-nvr">
                    Video recorder
                  </th>
                  <th scope="col" className="is-homelab">
                    DIY home lab
                  </th>
                  <th scope="col" className="is-vlm">
                    AI on snapshots
                  </th>
                  <th scope="col" className="is-fss">
                    Franken Surveillance
                  </th>
                </tr>
              </thead>
              <tbody>
                {COMPARISON.map((row) => (
                  <tr key={row.dim}>
                    <th scope="row">{row.dim}</th>
                    <td className="is-nvr" data-label="Video recorder">
                      {row.nvr}
                    </td>
                    <td className="is-homelab" data-label="DIY home lab">
                      {row.homelab}
                    </td>
                    <td className="is-vlm" data-label="AI on snapshots">
                      {row.vlm}
                    </td>
                    <td className="is-fss" data-label="Franken Surveillance">
                      {row.fss}
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        </Figure>

        <Drawer kind="layers" detail="The five layers of the program: what each one does, what it may never do, and the crates and tests behind it.">
          <Figure
            className="fig--flush planes"
            eyebrow="Four planes and a membrane"
            title="Each layer has a job, and a line it cannot cross."
            titleId="planes-title"
            badge={<Badge kind="design">From the plan and the workspace</Badge>}
            note={
              <p>
                A decoded frame does not prove source continuity, a model score does not establish a physical fact, and a
                webhook reply does not verify delivery. Each layer states its own boundary.
              </p>
            }
          >
            <div className="planes__layout">
              <div className="planes__tabs" role="tablist" aria-label="Operational planes" aria-orientation="vertical">
                {PLANES.map((item, i) => {
                  const selected = item.id === plane.id;
                  return (
                    <button
                      key={item.id}
                      ref={(el) => { tabRefs.current[i] = el; }}
                      type="button"
                      role="tab"
                      id={`plane-tab-${item.id}`}
                      tabIndex={selected ? 0 : -1}
                      aria-selected={selected}
                      aria-controls={selected ? `plane-panel-${item.id}` : undefined}
                      className={"planes__tab" + (selected ? " is-active" : "")}
                      onKeyDown={(e) => onTabKeyDown(e, i)}
                      onClick={() => setActiveId(item.id)}
                    >
                      <span className="planes__code data">{item.code}</span>
                      <span className="planes__name">{item.name}</span>
                      <span className="planes__role">{item.role}</span>
                    </button>
                  );
                })}
              </div>

              <div
                className="planes__panel"
                role="tabpanel"
                id={`plane-panel-${plane.id}`}
                aria-labelledby={`plane-tab-${plane.id}`}
              >
                <div className="planes__panel-top">
                  <div>
                    <p className="planes__code data">{plane.code}</p>
                    <h4>{plane.name}</h4>
                    <p className="planes__panel-role">{plane.role}</p>
                  </div>
                  <span className={"planes__standing planes__standing--" + plane.standing}>
                    {STANDING_LABEL[plane.standing]}
                  </span>
                </div>

                <dl className="planes__facts">
                  <div>
                    <dt>What it owns</dt>
                    <dd>{plane.owns}</dd>
                  </div>
                  <div className="planes__forbids">
                    <dt>Hard boundary</dt>
                    <dd>{plane.forbids}</dd>
                  </div>
                  <div>
                    <dt>Checked-in crates</dt>
                    <dd className="planes__chips">
                      {plane.crates.map((crateName) => (
                        <span key={crateName} className="chip data">
                          {crateName}
                        </span>
                      ))}
                    </dd>
                  </div>
                  <div>
                    <dt>Key binaries</dt>
                    <dd className="planes__chips">
                      {plane.binaries.map((binName) => (
                        <span key={binName} className="chip chip--bin data">
                          {binName}
                        </span>
                      ))}
                    </dd>
                  </div>
                  <div>
                    <dt>Current evidence</dt>
                    <dd>{plane.proof}</dd>
                  </div>
                </dl>
              </div>
            </div>
          </Figure>
        </Drawer>
    </Section>
  );
}

import { graphStatus } from "../../lib/capability-counts.mjs";
import { Mark, REPO } from "./TopBar";
import { Badge, Figure, Section } from "./ui";

const COLUMNS = [
  [
    "runs",
    "Runs in tests",
    [
      "File import (MP4, fMP4, MKV, MPEG-TS, MJPEG, Annex-B), keeping the original bytes under SHA-256",
      "Live capture over RTSP on TCP and HTTP MJPEG, and from one Wyze Cam v4 on its owner's network",
      "Pure-Rust decoding of baseline JPEG, and of H.264 (Baseline, Main, High) and 8-bit H.265 Main bit-exact against FFmpeg on fixtures",
      "Motion watch, tracking, and matching one person across two cameras",
      "The YOLOX-Nano detector on a CPU executor, 16x faster than the scalar reference and bit-identical to it",
      "Evidence sums in whole millibans, with intervals and a recount without each shared source",
      graphStatus,
      "A crash-safe journal, owner privacy masks, deletion that follows every reference, evidence holds and local backup",
      "One owner alert per corroborated event through an approved local webhook, not blindly resent when the reply is lost",
      "The command line and a local MCP server, with read-only health checks",
    ],
  ],
  [
    "built",
    "Built, not yet proven",
    [
      "Matching across three to eight cameras, and 3D positions of moving points",
      "Camera position solving, lens correction and saved landmark maps",
      "Tuya, ONVIF and UniFi Protect support, and setup plans for cameras whose makers lock them down",
      "10-bit H.265 (Main10) decoding",
      "TLS alert relays, tried only against local test servers",
      "Encrypted archives, S3 upload and restore, and repair codes",
      "MCP over a network with authentication, and a live dashboard",
    ],
  ],
  [
    "planned",
    "Planned",
    [
      "One clock for live streams, worked out from events that two cameras both saw",
      "A live map of covered ground, with walls and trees in the way",
      "Exterior lights, siren and pan-tilt cameras, each behind its own grant",
      "Detection accuracy measured on real camera footage",
      "USB cameras, RTP over UDP, and release qualification",
    ],
  ],
];

const NOT = [
  "A way into cameras, accounts or footage that are not yours.",
  "Covert monitoring or evasion of owner indicators.",
  "Face recognition across properties, or any shared biometric identity network.",
  "A promise that nothing can be missed.",
  "Anything armed, confrontational or pursuing, including drones that fly themselves.",
  "A cloud-required service or a Rust wrapper around FFmpeg and Python.",
];

export default function Status({ measured, films }) {
  return (
    <Section
      id="status"
      eyebrow="Pre-release reference"
      title="What [runs today]."
      words={
        <p className="prose">
          Franken Surveillance is a reference implementation that has not been qualified for release. Its tests use generated
          footage and local test servers, plus one capture from a real Wyze Cam v4. Nobody has yet measured how accurate its
          detection is on real camera footage.
        </p>
      }
    >
      <div className="status__grid reveal">
        {COLUMNS.map(([kind, title, rows]) => (
          <div key={kind} className={"status__col status__col--" + kind}>
            <h4>
              {title}
              <span className="data">{rows.length}</span>
            </h4>
            <ul>
              {rows.map((row) => (
                <li key={row}>{row}</li>
              ))}
            </ul>
          </div>
        ))}
      </div>

      <Figure className="real" eyebrow="This page" title="What is real on this page." titleId="real-title">
        <div className="real__halves">
          <div>
            <Badge kind="staged">Staged</Badge>
            <p>
              The house, which is fictional and rendered. The two people, who are 3D scans of real people moved by motion
              capture. The films, which are renders graded to look like five kinds of camera. The positions outlined in them.
              The agent's calls, the ledger rows, the lights and the gate. They show how the system is designed to behave.
            </p>
            {films?.held > 0 && (
              <p>
                Where nobody is in view, a film holds one rendered picture under fresh sensor noise. That is{" "}
                {films.held.toLocaleString("en")} of the {films.frames.toLocaleString("en")} frames. Over those stretches the
                detector, the motion watch and the coverage watch were looking at a still.
              </p>
            )}
          </div>
          <div>
            <Badge kind="measured">Measured</Badge>
            {measured ?? (
              <p>
                The project's own binaries are being run on these films. Their output will be listed here with the commands
                that produced it.
              </p>
            )}
          </div>
        </div>
      </Figure>

      <Figure className="nots" eyebrow="Scope" title="What it will not be." titleId="not-title">
        <ul>
          {NOT.map((row) => (
            <li key={row}>{row}</li>
          ))}
        </ul>
      </Figure>
    </Section>
  );
}

export function Footer({ credits }) {
  return (
    <footer className="footer" data-outside>
      <div className="wrap footer__grid">
        <div>
          <p className="footer__mark">
            <Mark />
            <span>Franken Surveillance</span>
          </p>
          <p className="footer__line">
            Local first, pure Rust, unsafe code forbidden. Video stays on a machine you own, and the software only talks to cameras and
            accounts that are yours.
          </p>
          <ul className="footer__links">
            <li>
              <a href={REPO}>Source on GitHub</a>
            </li>
            <li>
              <a href={REPO + "/blob/main/ARCHITECTURE.md"}>Architecture</a>
            </li>
            <li>
              <a href={REPO + "/blob/main/DEPENDENCY_CONSTITUTION.md"}>Dependency constitution</a>
            </li>
            <li>
              <a href={REPO + "/blob/main/IMPLEMENTATION_STATUS.md"}>Implementation status</a>
            </li>
            <li>
              <a href={REPO + "/blob/main/COMPREHENSIVE_PLAN_FOR_FRANKEN_SURVEILLANCE_SYSTEM.md"}>The plan</a>
            </li>
          </ul>
        </div>
        <div className="footer__credits" id="credits">
          <h2 className="micro">Scene credits</h2>
          {credits}
        </div>
      </div>
    </footer>
  );
}

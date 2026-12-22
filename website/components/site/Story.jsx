import { join } from "node:path";
import { readDeliveryDropout } from "../../lib/watch/delivery-dropout.mjs";
import { stamp } from "../../lib/watch/take";
import { BeliefSum, ByteCheck, ClockStrip, FusionBench, SeekLink } from "./Benches";
import { CHAPTERS } from "./chapters";
import DeliveryDropout from "./DeliveryDropout";
import FilmFrame from "./FilmFrame";
import LightsWipe from "./LightsWipe";
import { AlertRun, Briefing, CoverageRuns, Custody, Detector, FusionRuns, Matches } from "./Measured";
import { Badge, Chapter, Drawer, Figure, Section, standingLabel } from "./ui";
import ViewZoomBench from "./ViewZoomBench";

// Each state with an example line, and whether it can authorize an action that cannot be undone.
const STATES = [
  ["known", "The gate is open. Two cameras show it.", true],
  ["estimated", "The person is behind the hedge, about here, give or take four metres."],
  ["unknown", "Who they are."],
  ["conflicted", "One camera shows a person at the door. Another with the same view shows nobody."],
  ["stale", "The side-yard camera last reported eleven minutes ago."],
  ["not_observable", "No camera covers the strip behind the garage."],
  ["redacted", "The neighbour's window is inside the frame and masked by your privacy rule."],
  ["indeterminate", "The alert was sent. No acknowledgement came back."],
  ["not_applicable", "Whether the gate is shut, on a property with no gate."],
];

const OPERATIONS = [
  [
    "Open the watch",
    [
      ["session.open", "Start a watch with a stated mission and stated authority."],
      ["session.resume", "Pick up where the last agent stopped, listing invalidated assumptions."],
      ["session.orient", "Get the current SituationCapsule at a chosen token budget."],
      ["session.follow", "Receive meaningful decision-impact deltas and qualified silence."],
    ],
  ],
  [
    "Understand",
    [
      ["query", "Ask for retained events, footage, recordings, tracks, sources, reports and four more kinds of record."],
      ["investigate", "Open a durable case and keep competing hypotheses, claims and findings alive."],
      ["explain", "Answer why, why-not, what-changed and what-if by evidence handles."],
    ],
  ],
  [
    "Act",
    [
      ["plan", "Compile a witnessed contingent plan with cost, risk and invalidators."],
      ["commit", "Carry out one prepared plan by digest, exactly as prepared."],
      ["wait", "Block until an expected proof arrives or a bounded deadline passes."],
      ["cancel", "Request drain, reconciliation and terminalization of owned work."],
    ],
  ],
  [
    "Close out",
    [
      ["handoff", "Publish a root-last continuation graph so nothing critical lives only in chat."],
      ["feedback", "Append an advisory outcome or correction proposal without mutating policy."],
      ["doctor", "Diagnose system, store, coverage, plan and continuity failures."],
    ],
  ],
];

const EFFECTS = [
  ["Alert the owner", "runs", "One alert per corroborated event, through a webhook you approve. Tried only against a receiver on the same machine."],
  ["Exterior lights", "planned", "Off until you grant it. A model cannot switch them directly."],
  ["Siren", "planned", "Off until you grant it. A model cannot sound it directly."],
  ["Point a camera", "planned", "Pan, tilt and zoom on cameras that support it, with lease fences and readback."],
  ["Close the gate", "demo", "Shown in this scene only. It is not in the project plan."],
];

/** A shape for each knowledge state, so no two are told apart by colour alone. */
function StateGlyph({ state }) {
  const ring = <circle cx="16" cy="16" r="11" />;
  const marks = {
    known: <circle cx="16" cy="16" r="11" className="is-solid" />,
    estimated: (
      <>
        <circle cx="16" cy="16" r="4.5" className="is-solid" />
        <circle cx="16" cy="16" r="11" strokeDasharray="3 3" />
      </>
    ),
    unknown: (
      <>
        {ring}
        <path d="M12.6 13.2a3.5 3.5 0 1 1 4.9 3.2c-1 .45-1.5 1-1.5 2.1" />
        <path d="M16 21.6v.1" strokeWidth="2.6" />
      </>
    ),
    conflicted: (
      <>
        <path d="M16 5a11 11 0 0 0 0 22z" className="is-solid" />
        <path d="M16 5a11 11 0 0 1 0 22" />
        <path d="M16 2v28" strokeDasharray="2.5 2.5" />
      </>
    ),
    stale: (
      <>
        {ring}
        <path d="M16 9.5V16l4.5 3" />
      </>
    ),
    not_observable: (
      <>
        <circle cx="16" cy="16" r="11" strokeDasharray="3 3" />
        <path d="M7.5 24.5l17-17" />
      </>
    ),
    redacted: <rect x="5" y="10" width="22" height="12" rx="2" className="is-solid" />,
    indeterminate: (
      <>
        <path d="M16 5a11 11 0 0 1 11 11" />
        <path d="M27 16a11 11 0 0 1-22 0A11 11 0 0 1 16 5" strokeDasharray="1.5 4" />
        <circle cx="16" cy="16" r="2" className="is-solid" />
      </>
    ),
    not_applicable: <path d="M8 16h16" />,
  };
  return (
    <svg viewBox="0 0 32 32" aria-hidden="true">
      {marks[state]}
    </svg>
  );
}

function CalibratedExcerpt({ replay, summary }) {
  const { cluster } = replay;
  return (
    <section className="measured__excerpt" aria-labelledby="calibrated-excerpt">
      <div className="frames frames--pair">
        {replay.cameras.map((source) => {
          const camera = summary.cameras.find((c) => c.id === source.camera);
          const score = (source.score_ppm_outward[0] / 1_000_000).toFixed(3);
          return (
            <FilmFrame
              key={camera.id}
              camera={camera}
              t={(source.source_frame + 0.5) / summary.fps}
              caption={`${camera.name}, frame ${source.source_frame}. Person score ${score}.`}
            />
          );
        })}
      </div>
      <div>
        <h4 id="calibrated-excerpt">Two views of the same person</h4>
        <p>
          The front lawn and porch cameras caught the same staged performer. These are the original frames used in an
          edited {replay.source_frames.length}-frame replay.
        </p>
        <p>
          Both detections use the same model. The fusion engine counts one supporting group and asks for operator
          confirmation. Remove that group and the estimate returns to its prior of{" "}
          {String(cluster.without_cluster_millibans[0]).replace("-", "−")} millibans. The resulting advice is to retain
          the event silently.
        </p>
        <p>
          The calibration uses other frames from this staged take. Its intervals describe this replay. The event policy
          held and the run issued no alert.
        </p>
        <p className="measured__links">
          <a href={`/watch/intrusion/${replay.report.path}`}>Read the native fusion report</a>
          <a href="/watch/intrusion/fusion-replay.json">Inspect the source frames and calibration counts</a>
        </p>
      </div>
    </section>
  );
}

export default function Story({ summary, story, native, architecture, status }) {
  const b = summary.beats;
  const chapter = (id) => CHAPTERS.find((c) => c.id === id);
  const names = Object.fromEntries(summary.cameras.map((cam) => [cam.id, cam.name]));
  const lit = summary.cameras.find((cam) => cam.id === "driveway") ?? summary.cameras[0];
  // The largest disagreement between any two of the cameras' clocks, in seconds.
  const offsets = summary.cameras.map((cam) => cam.offset);
  const skew = Math.max(...offsets) - Math.min(...offsets);
  const lights = story.ledger.find((row) => row.subject.startsWith("Exterior lights"));
  const object = JSON.stringify(
    { seq: lights.seq, at: lights.clock, kind: lights.kind, subject: lights.subject, grant: "night-exterior-lights", plan: "sha256:" + lights.digest.slice(0, 24) },
    null,
    2,
  );
  const when = (t, moment) => (
    <SeekLink t={t} clock={stamp(summary, t)}>
      {moment}
    </SeekLink>
  );
  return (
    <>
      <Chapter chapter={chapter("how")}>
        <Section
          id="inputs"
          eyebrow="Taking video in"
          title="Five makers, [five clocks]."
          when={when(story.first.from, "The first camera sees movement")}
          standing={[
            ["runs", "Capture over RTSP and HTTP, and from one Wyze Cam v4 on its owner's network. H.264, H.265 and JPEG decoding, all in Rust."],
            ["built", "Tuya, ONVIF and UniFi Protect support, and setup plans for cameras whose makers lock them down."],
            ["planned", "One clock for live streams, worked out from events that two cameras both saw. The films here share a synthetic clock."],
          ]}
          words={
            <>
              <p className="prose">
                A cheap camera is built for its maker's app and nothing else. These five are five kinds of product, two of
                them filming in infrared, and their clocks disagree by up to {skew.toFixed(1)} seconds. That is ordinary
                for devices that set the time over Wi-Fi.
              </p>
              <p className="prose">
                Franken Surveillance reads each stream itself and keeps the original bytes before it decodes anything.
              </p>
            </>
          }
        >
          <Figure
            className="inputs reveal"
            eyebrow={`One instant, ${stamp(summary, story.together)} true time`}
            title="Five films, and what each camera thought the time was."
            titleId="inputs-fig"
            badge={<Badge kind="staged">Staged films and offsets</Badge>}
            note="Raw bytes are sealed under SHA-256 before decode. No FFmpeg enters production."
          >
            <div className="frames frames--wall">
              {summary.cameras.map((cam) => (
                <FilmFrame
                  key={cam.id}
                  camera={cam}
                  t={story.together}
                  caption={
                    <>
                      <b>{cam.name}</b> {cam.product}, {cam.mode === "infrared" ? "infrared" : "colour"}
                      {cam.fisheye ? ", fisheye" : ""}
                    </>
                  }
                />
              ))}
            </div>
            <ClockStrip summary={summary} t={story.together} />
          </Figure>
        </Section>

        <Section
          id="fusion"
          eyebrow="Joining the views"
          title="One person, [counted once]."
          when={when(story.corroborated.t, "A second camera picks up the same person")}
          standing={[
            ["runs", "Matching one person across two cameras, with limits on distance and time, and a check that both could see the spot."],
            ["built", "Working out where each camera is, correcting its lens, and matching across three to eight cameras."],
          ]}
          words={
            <>
              <p className="prose">
                Five cameras that each see one man would raise five alerts. Here every view is placed on one map of the
                property, so two sightings of the same spot at the same time become one track.
              </p>
              <p className="prose">
                One camera is good at direction and poor at distance. A second one from another angle fixes that. Drag the
                person around, or switch cameras off, and watch the error change.
              </p>
            </>
          }
        >
          <FusionBench summary={summary} />
          {native && (
            <Drawer detail="Every match the tools made between two cameras, checked against where the staged people really were.">
              <Matches native={native} names={names} staged={story.corroborated.cameras} />
            </Drawer>
          )}
        </Section>
      </Chapter>

      <Chapter chapter={chapter("evidence")}>
        <Section
          id="coverage"
          eyebrow="Coverage"
          title="It says what it [cannot see]."
          when={when(story.unseen?.t ?? b.a_leaves_drive, story.unseen?.moment ?? "The person leaves the drive")}
          standing={[
            ["runs", "The nine states, the watched intervals, and a check for cameras that are frozen, dark or washed out."],
            ["planned", "A live map of the ground each camera covers, with walls and trees in the way."],
          ]}
          words={
            <>
              <p className="prose">
                “The camera saw nobody” and “no camera was looking” are different facts, and a motion log shows both as
                silence. This one only says nobody came when a working camera watched that ground without a gap.
              </p>
              <p className="prose">
                Every fact in the record carries one of nine labels. Only one of them, known, can justify an action that cannot
                be undone.
              </p>
            </>
          }
        >
          <Figure
            className="reveal"
            eyebrow="Nine knowledge states"
            title="No blank is ever read as “nobody there”."
            titleId="states-fig"
            badge={<Badge kind="design">State registry, example lines</Badge>}
          >
            <dl className="states">
              {STATES.map(([state, example, acts]) => (
                <div key={state} className={"states__cell" + (acts ? " states__acts" : "")}>
                  <StateGlyph state={state} />
                  <dt className="data">{state}</dt>
                  <dd>
                    {example}
                    {acts && <em>The only state that can authorize an action that cannot be undone.</em>}
                  </dd>
                </div>
              ))}
            </dl>
          </Figure>
          {native && (
            <Drawer detail="The seconds of each film that one camera decoded without a gap and can vouch for.">
              <CoverageRuns native={native} names={names} />
            </Drawer>
          )}
        </Section>

        <DeliveryDropout
          replay={readDeliveryDropout(
            join(process.cwd(), "public/watch/delivery-dropout"),
            join(process.cwd(), "public/watch/intrusion/scene.json"),
          )}
        />

        <Section
          id="belief"
          eyebrow="Weighing it"
          title="A probability you can [take apart]."
          when={when(b.a_leaves_drive + 2.2, "The agent weighs what this is")}
          standing={[
            ["runs", "The sum, its error bars, and the recount without each shared source. The person detector runs on an ordinary CPU."],
            ["planned", "Measuring how often that detector is right on real camera footage. Nobody has yet."],
          ]}
          words={
            <>
              <p className="prose">
                A conclusion here is a sum. Each sighting adds or takes away a stated amount, so you can see what moved the
                number and take any piece out.
              </p>
              <p className="prose">
                Two cameras using the same detector can be fooled by the same glare, so they do not count as two independent
                witnesses.
              </p>
            </>
          }
        >
          <BeliefSum />
          {native && (
            <Drawer
              count={2}
              detail="The fusion engine on the same films under three declarations, and how often the shipped detector found a person who was there."
            >
              <FusionRuns native={native}>
                {native.fusionReplay && <CalibratedExcerpt replay={native.fusionReplay} summary={summary} />}
              </FusionRuns>
              <Detector native={native} names={names} />
            </Drawer>
          )}
        </Section>
      </Chapter>

      <Chapter chapter={chapter("watch")}>
        <Section
          id="agent"
          eyebrow="The briefing"
          title="A briefing with a [token budget]."
          when={when(story.corroborated.t + 1.8, "The agent asks for the situation")}
          standing={[
            ["runs", "Every question and action by command line or local MCP, with size limits and written handoffs."],
            ["built", "The same over a network with authentication, and a live dashboard for people."],
          ]}
          words={
            <>
              <p className="prose">
                The agent asks what is going on and gets one short briefing: what is known, what is not, what it may do
                next and what each option costs.
              </p>
              <p className="prose">
                Every briefing also lists what it left out and the price of fetching it. When a session ends, the next agent
                picks up from a written handoff.
              </p>
            </>
          }
        >
          {native && <Briefing native={native} />}
          <Drawer
            kind="design"
            count={2}
            detail="The eight views an agent can ask for, sized by token ceiling, and all fourteen operations it can call, the same by command line and by local MCP."
          >
            <ViewZoomBench native={native} />
            <Figure
              eyebrow="The whole grammar"
              title="Fourteen operations, the same by command line and by MCP."
              titleId="operations-fig"
              badge={<Badge kind="design" />}
            >
              <div className="operations">
                {OPERATIONS.map(([group, rows]) => (
                  <div key={group}>
                    <h5 className="micro micro--chapter">{group}</h5>
                    <ul>
                      {rows.map(([name, text]) => (
                        <li key={name}>
                          <span className="data">{name}</span>
                          <span>{text}</span>
                        </li>
                      ))}
                    </ul>
                  </div>
                ))}
              </div>
            </Figure>
          </Drawer>
        </Section>

        <Section
          id="effects"
          eyebrow="Effects"
          title="It can act, inside [what you allowed]."
          when={when(b.lights_on - 0.5, "The lights come on")}
          words={
            <>
              <p className="prose">
                A model can suggest an action. It cannot authorize one. You decide in advance what the agent may do, and each
                action is checked again just before it happens and once more afterwards.
              </p>
              <p className="prose">
                In this scene the owner had allowed two things: alerts, and the outside lights at night. Closing the gate
                needed a yes. If a reply gets lost, the record says so and the action is not blindly sent again.
              </p>
            </>
          }
        >
          <Figure
            className="fig--flush reveal"
            eyebrow={`${lit.name} camera`}
            title="Drag across the moment the lights were committed."
            titleId="lights-fig"
            badge={<Badge kind="staged">Staged effect, rendered films</Badge>}
          >
            <LightsWipe
              camera={lit}
              before={b.lights_on - 1.2}
              after={b.lights_on + 1.6}
              labels={[`${stamp(summary, b.lights_on - 1.2)} before`, `${stamp(summary, b.lights_on + 1.6)} after`]}
            />
          </Figure>
          <ul className="effects reveal" aria-label="Actions and where each stands">
            {EFFECTS.map(([name, kind, text]) => (
              <li key={name} className={"effects__row effects__row--" + kind}>
                <p className="effects__status">{standingLabel(kind)}</p>
                <h4>{name}</h4>
                <p>{text}</p>
              </li>
            ))}
          </ul>
          <p className="effects__never">
            <strong>Ruled out by the project.</strong> Locking or unlocking doors, anything involving a weapon, pursuit,
            autonomous drone flight, or posing as the police. Calling emergency services needs a separate policy that
            does not exist yet.
          </p>
          {native && (
            <Drawer detail="What an approved local receiver got in four cases: a first alert, the same alert again, a lost acknowledgement, and an alert the policy held.">
              <AlertRun native={native} />
            </Drawer>
          )}
        </Section>
      </Chapter>

      <Chapter chapter={chapter("machine")}>
        <Section
          id="record"
          eyebrow="Custody"
          title="Every byte has [a fingerprint]."
          when={when(summary.duration - 2.5, "The session is handed off")}
          standing={[
            ["runs", "The journal and its crash recovery, fingerprints, privacy masks, deletion, evidence holds, and local backup and restore."],
            ["built", "Encrypted archives, off-site copies on S3 storage, and repair codes for damaged ones."],
          ]}
          words={
            <>
              <p className="prose">
                Every clip, sighting, decision and action goes into a record that is only ever added to. Each file is named by
                its own SHA-256 fingerprint, so a changed byte shows. A crash part way through a write leaves the last
                good version in place.
              </p>
              <p className="prose">
                You can mask areas, hold evidence, or delete it along with everything made from it. A correction is a new
                entry and the old one stays.
              </p>
            </>
          }
        >
          <div className="figs-2">
            <ByteCheck text={object} />
            {native && <Custody native={native} names={names} />}
          </div>
        </Section>
        {architecture}
        {status}
      </Chapter>
    </>
  );
}

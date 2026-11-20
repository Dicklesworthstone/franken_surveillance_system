"use client";
import { useEffect, useMemo, useRef, useState } from "react";
import { adapt, boxAt, estimate, stamp } from "../../lib/watch/take";
import { createClock, useFrame } from "./clock";
import Feed from "./Feed";
import SiteTwin from "./SiteTwin";
import Timeline from "./Timeline";
import { AgentLog, LedgerLog } from "./Transcript";

/** The camera with the largest unobstructed view of the first person it can find. */
function bestCamera(take, summary, frame) {
  for (const actor of summary.actors) {
    let best = null;
    for (const cam of summary.cameras) {
      const b = boxAt(take, cam.id, actor.id, frame);
      if (!b) continue;
      const score = (b[2] - b[0]) * (b[3] - b[1]) * b[4];
      if (!best || score > best.score) best = { id: cam.id, score };
    }
    if (best) return best.id;
  }
  return null;
}

const STATE = {
  multi_independent: "Two or more cameras",
  single: "One camera",
  not_observable: "Not observable",
  closed: "Track closed",
};

function Readout({ actor, at, summary, status }) {
  const names = (ids) => ids.map((id) => summary.cameras.find((c) => c.id === id)?.name ?? id).join(", ");
  let state = at ? STATE[at.state] : "Waiting";
  let detail = "Not seen yet.";
  if (status === "loading") [state, detail] = ["Loading", "Positions are loading."];
  else if (status === "failed") [state, detail] = ["Unavailable", "Positions did not load."];
  else if (at?.state === "closed") detail = `No sighting for ${Math.round(at.since)} s. Last seen by ${names(at.lastCameras)}.`;
  else if (at?.state === "not_observable")
    detail = `No camera for ${at.since.toFixed(1)} s. Last seen by ${names(at.lastCameras)}. Could be anywhere within ${at.ellipse.major.toFixed(0)} m of that spot.`;
  else if (at) {
    const bound = at.ellipse ? `Position to within ${Math.max(at.ellipse.major, 0.1).toFixed(1)} m` : "Position bound not available";
    const pace = at.speed == null ? null : at.speed < 0.15 ? "standing still" : `moving at ${at.speed.toFixed(1)} m/s`;
    detail = `${names(at.cameras)}. ${[bound, pace, at.action].filter(Boolean).join(", ")}.`;
  }
  return (
    <div className={"readout readout--" + (at?.state ?? "none")} style={{ "--who": actor.colour }}>
      <p className="readout__head">
        <span className="readout__track">{actor.track}</span>
        <span className="readout__state">{state}</span>
      </p>
      <p className="readout__detail">{detail}</p>
    </div>
  );
}

export default function Console({ summary, story, spans, sceneUrl, boxesUrl }) {
  const clock = useMemo(() => createClock(summary.duration, summary.fps), [summary.duration, summary.fps]);
  useEffect(() => () => clock.stop(), [clock]);
  useEffect(() => {
    // Sections further down the page can move this clock to the moment they describe.
    const seek = (event) => {
      clock.pause();
      clock.seek(event.detail);
    };
    window.addEventListener("fss:seek", seek);
    return () => window.removeEventListener("fss:seek", seek);
  }, [clock]);
  const frame = useFrame(clock);
  const t = frame / summary.fps;

  // Per-frame positions and boxes are fetched once the page is interactive.
  const [take, setTake] = useState(null);
  const [failed, setFailed] = useState(false);
  useEffect(() => {
    let live = true;
    fetch(sceneUrl)
      .then((r) => {
        if (!r.ok) throw Error("Scene unavailable");
        return r.json();
      })
      .then((scene) => live && setTake(adapt(scene)))
      .catch(() => live && setFailed(true));
    return () => {
      live = false;
    };
  }, [sceneUrl]);

  // Films are only fetched once the console is close to the viewport.
  const root = useRef(null);
  const [near, setNear] = useState(false);
  useEffect(() => {
    const watcher = new IntersectionObserver(
      (entries) => entries.some((entry) => entry.isIntersecting) && setNear(true),
      { rootMargin: "600px" },
    );
    watcher.observe(root.current);
    return () => watcher.disconnect();
  }, []);

  // Detector boxes from the project's binaries, when the take has been analysed.
  const [detections, setDetections] = useState(null);
  useEffect(() => {
    if (!boxesUrl || !near) return;
    let live = true;
    fetch(boxesUrl)
      .then((r) => r.json())
      .then((file) => live && setDetections(Object.fromEntries(Object.entries(file.cameras).map(([id, c]) => [id, c.person]))))
      .catch(() => {});
    return () => {
      live = false;
    };
  }, [boxesUrl, near]);

  const [selected, setSelected] = useState(summary.cameras[1]?.id ?? summary.cameras[0].id);
  const [follow, setFollow] = useState(true);
  const [view, setView] = useState("model");
  const pending = useRef({ id: null, frames: 0 });
  useEffect(() => {
    if (!follow || !take) return;
    const best = bestCamera(take, summary, frame);
    if (!best || best === selected) {
      pending.current = { id: null, frames: 0 };
      return;
    }
    // Cut only when another camera has been the better view for half a second.
    const p = pending.current;
    pending.current = p.id === best ? { id: best, frames: p.frames + 1 } : { id: best, frames: 1 };
    const current = summary.actors.some((a) => boxAt(take, selected, a.id, frame));
    if (!current || pending.current.frames >= summary.fps / 2) setSelected(best);
  }, [frame, follow, take, summary, selected]);

  const camera = summary.cameras.find((c) => c.id === selected);
  const people = summary.actors.map((actor) => ({ actor, at: take ? estimate(take, actor.id, frame) : null }));
  const pick = (id) => {
    setFollow(false);
    setSelected(id);
  };
  const skew = camera.offset === 0 ? "on time" : `${Math.abs(camera.offset).toFixed(1)} s ${camera.offset > 0 ? "fast" : "slow"}`;

  return (
    <div className="console" id="console" ref={root}>
      {failed && (
        <p className="console__error" role="alert">
          The positions for this recording did not load, so no tracks or outlines are shown. Reload the page to try
          again.
        </p>
      )}
      <div className="console__stage">
        <div className="console__feeds" role="group" aria-label="Cameras">
          {summary.cameras.map((cam, i) => (
            <Feed
              key={cam.id}
              camera={cam}
              take={take}
              summary={summary}
              clock={clock}
              frame={frame}
              detections={detections?.[cam.id]}
              wanted={near}
              large={cam.id === selected}
              style={cam.id === selected ? { gridColumn: "1 / -1", gridRow: 1 } : { gridColumn: i + 1, gridRow: 3 }}
            />
          ))}
          <p className="console__caption">
            <span>
              <strong>{camera.name}.</strong> {camera.product}, {camera.mode === "infrared" ? "infrared night mode" : "colour night mode"}. Its clock
              reads <span className="data">{stamp(summary, t, camera.offset)}</span>, {skew}.
            </span>
            <label className="console__follow">
              <input type="checkbox" checked={follow} onChange={(e) => setFollow(e.target.checked)} />
              Follow the person between cameras
            </label>
          </p>
          {summary.cameras.map((cam, i) => {
            const seen = take ? summary.actors.filter((a) => boxAt(take, cam.id, a.id, frame)) : [];
            return (
              <button
                key={cam.id}
                type="button"
                className={"slot" + (cam.id === selected ? " is-selected" : "")}
                style={{ gridColumn: i + 1 }}
                aria-pressed={cam.id === selected}
                aria-label={`Show the ${cam.name.toLowerCase()} camera`}
                onClick={() => pick(cam.id)}
              >
                <span className="slot__frame">{cam.id === selected && <span>On the main screen</span>}</span>
                <span className="slot__name">
                  {cam.name}
                  {seen.map((a) => (
                    <i key={a.id} style={{ background: a.colour }} />
                  ))}
                </span>
              </button>
            );
          })}
        </div>
        <div className="console__readouts">
          {people.map((p) => (
            <Readout key={p.actor.id} {...p} summary={summary} status={take ? "ready" : failed ? "failed" : "loading"} />
          ))}
        </div>
        <div className="console__site">
          <SiteTwin summary={summary} take={take} frame={frame} selected={selected} onSelect={pick} mode={view} />
          {summary.twin.front && (
            <div className="console__view" role="group" aria-label="View of the site">
              <button type="button" aria-pressed={view === "model"} onClick={() => setView("model")}>
                Model
              </button>
              <button type="button" aria-pressed={view === "plan"} onClick={() => setView("plan")}>
                Plan
              </button>
            </div>
          )}
        </div>
      </div>

      <Timeline summary={summary} spans={spans} markers={story.markers} belief={story.belief} clock={clock} frame={frame} />

      <div className="console__logs">
        <section aria-labelledby="agent-log">
          <h3 id="agent-log" className="console__heading">
            The agent
          </h3>
          <AgentLog rows={story.agent} t={t} clock={clock} />
        </section>
        <section aria-labelledby="ledger-log">
          <h3 id="ledger-log" className="console__heading">
            The ledger
          </h3>
          <LedgerLog rows={story.ledger} t={t} clock={clock} />
        </section>
      </div>
    </div>
  );
}

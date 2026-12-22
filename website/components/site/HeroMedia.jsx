"use client";
import { Pause, Play } from "lucide-react";
import { useCallback, useEffect, useRef, useState } from "react";
import { stamp } from "../../lib/watch/take";
import { TILE } from "../../lib/watch/wall";
import { Badge, Reticle } from "./ui";

/** Puts a box, in fractions of the picture, on an element that outlines it. No box hides it. */
function outline(node, box) {
  if (!node) return;
  node.style.opacity = box ? "1" : "0";
  if (!box) return;
  const [left, top, width, height] = box;
  node.style.left = left * 100 + "%";
  node.style.top = top * 100 + "%";
  node.style.width = width * 100 + "%";
  node.style.height = height * 100 + "%";
}
const boxStyle = (box) =>
  box
    ? { left: box[0] * 100 + "%", top: box[1] * 100 + "%", width: box[2] * 100 + "%", height: box[3] * 100 + "%" }
    : { opacity: 0 };
const onScreen = (row, cam, person) => row.find(([c, a]) => c === cam && a === person)?.slice(2) ?? null;

/**
 * The security room: one large film of the house, five small screens showing what each of its cameras
 * recorded in the same ten seconds, and a readout of what the script says about the man in them.
 *
 * Stills of one instant are always there. When the visitor has not asked for reduced motion, the film
 * covers its still once it plays, and the small screens follow: they are one file with five pictures
 * side by side (scripts/make-wall.mjs), fetched only after the film is running, and copied to five
 * canvases as each picture of it is shown. Every outline, lamp and number is written for the picture
 * that is on that screen, and nothing fades: a readout over a blend of two moments would match neither.
 *
 * Those change with every frame, so they are written to the page directly. React only ever renders the
 * stills' own moment.
 */
export default function HeroMedia({ video, still, stillFrame, alt, truth, take, wall }) {
  const film = useRef(null);
  const strip = useRef(null);
  const [calm, setCalm] = useState(true);
  const [playing, setPlaying] = useState(false);
  const [running, setRunning] = useState(false); // the film has played, so the small screens may be fetched
  // What the visitor wants. Scrolling away pauses the films without changing it.
  const wanted = useRef(true);
  const shown = useRef(-1);
  const el = useRef({});
  const set = (name) => (node) => {
    el.current[name] = node;
  };

  useEffect(() => {
    if (!video) return;
    const query = window.matchMedia("(prefers-reduced-motion: reduce)");
    const update = () => setCalm(query.matches);
    update();
    query.addEventListener("change", update);
    return () => query.removeEventListener("change", update);
  }, [video]);
  const moving = Boolean(video) && !calm;

  const show = useCallback(
    (frame) => {
      const index = Math.max(0, Math.min(truth.frames.length - 1, frame));
      if (index === shown.current) return;
      shown.current = index;
      const row = truth.frames[index];
      const t = truth.start + index / truth.fps;
      const { box, clock, lights, action, count } = el.current;
      outline(box, row.box);
      const text = (node, value) => {
        if (node && node.textContent !== value) node.textContent = value;
      };
      text(clock, stamp(take, t, 0, true));
      text(lights, t >= truth.lights ? "On" : "Off");
      lights?.toggleAttribute("data-on", t >= truth.lights);
      text(action, row.action ?? "Out of the scene");
      text(count, String(row.seen.length));
    },
    [truth, take],
  );
  /** Lights the small screens and outlines who is on each, for one picture of the strip. */
  const showWall = useCallback(
    (index) => {
      const row = truth.wall.boxes[index];
      [...(el.current.wall?.children ?? [])].forEach((tile, cam) => {
        take.actors.forEach((actor, person) => {
          const box = onScreen(row, cam, person);
          tile.toggleAttribute("data-" + actor.id, Boolean(box));
          outline(tile.querySelector(".hero__mark--" + actor.id), box);
        });
      });
    },
    [truth, take],
  );
  const restWall = Math.floor((stillFrame / truth.fps) * truth.wall.fps + 0.001);

  // Without the films the stills are on screen, so everything says what the stills show.
  useEffect(() => {
    if (moving) return;
    setPlaying(false);
    setRunning(false);
    show(stillFrame);
    showWall(restWall);
  }, [moving, show, showWall, stillFrame, restWall]);

  const frameAt = useCallback((seconds) => Math.floor(seconds * truth.fps + 0.001), [truth]);
  useEffect(() => {
    const v = film.current;
    if (!moving || !v) return;
    let request;
    // Frames decoded before the film covers the still are not on screen.
    const present = (seconds) => v.hasAttribute("data-shown") && show(frameAt(seconds));
    if (v.requestVideoFrameCallback) {
      const next = (_, meta) => {
        present(meta.mediaTime);
        request = v.requestVideoFrameCallback(next);
      };
      request = v.requestVideoFrameCallback(next);
      return () => v.cancelVideoFrameCallback(request);
    }
    const tick = () => {
      present(v.currentTime);
      request = requestAnimationFrame(tick);
    };
    request = requestAnimationFrame(tick);
    return () => cancelAnimationFrame(request);
  }, [moving, show, frameAt]);

  // The small screens. The strip's own picture decides what is drawn and what is said about it.
  const live = moving && running && Boolean(wall);
  useEffect(() => {
    const s = strip.current;
    const v = film.current;
    const tiles = [...(el.current.wall?.children ?? [])].map((tile) => tile.querySelector("canvas"));
    if (!live || !s || !v || !tiles.length) return;
    const pens = tiles.map((canvas) => canvas.getContext("2d", { alpha: false }));
    const last = truth.wall.boxes.length - 1;
    let request;
    const draw = (seconds) => {
      if (s.readyState < 2 || s.seeking) return;
      pens.forEach((pen, i) =>
        pen.drawImage(s, i * TILE.width, 0, TILE.width, TILE.height, 0, 0, TILE.width, TILE.height),
      );
      for (const canvas of tiles) canvas.setAttribute("data-shown", "");
      showWall(Math.max(0, Math.min(last, Math.floor(seconds * truth.wall.fps + 0.001))));
      // Both loop over the same ten seconds. One that has slipped is put back beside the film, except
      // around the loop's own seam, where one has started again just before the other.
      const slip = Math.abs(s.currentTime - v.currentTime);
      if (slip > 0.2 && slip < v.duration - 0.5 && !v.seeking) s.currentTime = v.currentTime;
    };
    if (s.requestVideoFrameCallback) {
      const next = (_, meta) => {
        draw(meta.mediaTime);
        request = s.requestVideoFrameCallback(next);
      };
      request = s.requestVideoFrameCallback(next);
    } else {
      const tick = () => {
        draw(s.currentTime);
        request = requestAnimationFrame(tick);
      };
      request = requestAnimationFrame(tick);
    }
    const start = () => {
      s.currentTime = v.currentTime;
      if (!v.paused) s.play().catch(() => {});
    };
    if (s.readyState >= 1) start();
    else s.addEventListener("loadedmetadata", start, { once: true });
    const play = () => s.play().catch(() => {});
    const pause = () => s.pause();
    v.addEventListener("play", play);
    v.addEventListener("pause", pause);
    return () => {
      if (s.requestVideoFrameCallback) s.cancelVideoFrameCallback(request);
      else cancelAnimationFrame(request);
      s.removeEventListener("loadedmetadata", start);
      v.removeEventListener("play", play);
      v.removeEventListener("pause", pause);
      for (const canvas of tiles) canvas.removeAttribute("data-shown");
    };
  }, [live, showWall, truth]);

  // It plays while it is on screen; a loop nobody can see does not need to decode.
  useEffect(() => {
    const v = film.current;
    if (!moving || !v) return;
    const observer = new IntersectionObserver((entries) => {
      if (!entries.at(-1).isIntersecting) v.pause();
      else if (wanted.current) v.play().catch(() => {});
    });
    observer.observe(v);
    return () => observer.disconnect();
  }, [moving]);

  const first = truth.frames[stillFrame];
  const firstWall = truth.wall.boxes[restWall];
  const at = truth.start + stillFrame / truth.fps;
  return (
    <div className="hero__screens">
      <div className="hero__plate">
        <div className="hero__frame">
          <img src={still} alt={alt} fetchPriority="high" />
          {moving && (
            <video
              ref={film}
              src={video}
              onPlaying={(event) => {
                const v = event.currentTarget;
                // After this the readout only follows frames that were presented; a stall ends here too, and shows nothing new.
                if (!v.hasAttribute("data-shown")) {
                  v.setAttribute("data-shown", "");
                  show(frameAt(v.currentTime));
                }
                setPlaying(true);
                setRunning(true);
              }}
              onPause={() => setPlaying(false)}
              muted
              loop
              playsInline
              preload="auto"
              aria-hidden="true"
              tabIndex={-1}
            />
          )}
          <span className="hero__box" ref={set("box")} aria-hidden="true" style={boxStyle(first.box)}>
            <b>{truth.track}</b>
          </span>
        </div>
        <Reticle className="hero__reticle" />
        <p className="hero__credit">
          <Badge kind="staged">Rendered scene, fictional house, staged positions</Badge>
        </p>
      </div>
      <div className="hero__bank">
        <ol className="hero__wall" ref={set("wall")} aria-hidden="true">
          {take.cameras.map((cam, i) => (
            <li
              key={cam.id}
              {...Object.fromEntries(
                take.actors.map((actor, person) => ["data-" + actor.id, onScreen(firstWall, i, person) ? "" : undefined]),
              )}
            >
              <span className="hero__shot">
                <img src={`/watch/wall/${cam.id}.webp`} width={TILE.width} height={TILE.height} alt="" loading="lazy" decoding="async" />
                <canvas width={TILE.width} height={TILE.height} />
                {take.actors.map((actor, person) => (
                  <i key={actor.id} className={"hero__mark hero__mark--" + actor.id} style={boxStyle(onScreen(firstWall, i, person))} />
                ))}
              </span>
              <span className="hero__cam">{cam.name}</span>
            </li>
          ))}
        </ol>
        {live && (
          <video ref={strip} className="hero__strip" src={wall} muted loop playsInline preload="auto" aria-hidden="true" tabIndex={-1} />
        )}
        <div className="hero__hud">
          <dl>
            <div className="hero__clock">
              <dt className="micro">Scene clock</dt>
              <dd className="data" ref={set("clock")}>
                {stamp(take, at, 0, true)}
              </dd>
            </div>
            <div>
              <dt>Floodlights</dt>
              <dd className="hero__lights" ref={set("lights")} data-on={at >= truth.lights ? "" : undefined}>
                {at >= truth.lights ? "On" : "Off"}
              </dd>
            </div>
            <div className="hero__who">
              <dt>{truth.track}</dt>
              <dd className="hero__action" ref={set("action")}>
                {first.action ?? "Out of the scene"}
              </dd>
            </div>
            <div>
              <dt>Held by</dt>
              <dd>
                <span ref={set("count")}>{first.seen.length}</span> of {take.cameras.length}
                <span className="hero__unit"> cameras</span>
              </dd>
            </div>
          </dl>
          {moving && (
            <button
              type="button"
              className="hero__pause"
              onClick={() => {
                const v = film.current;
                if (!v) return;
                wanted.current = v.paused;
                if (v.paused) v.play().catch(() => {});
                else v.pause();
              }}
              aria-label={playing ? "Pause the films" : "Play the films"}
            >
              {playing ? <Pause aria-hidden="true" /> : <Play aria-hidden="true" />}
            </button>
          )}
        </div>
      </div>
    </div>
  );
}

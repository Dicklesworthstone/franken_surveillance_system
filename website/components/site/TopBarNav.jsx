"use client";
import { ArrowUpRight, Bot, ClipboardList, Layers, Play, Scale } from "lucide-react";
import { useEffect, useRef, useState } from "react";
import { CHAPTERS } from "./chapters";

const ICONS = { minute: Play, how: Layers, evidence: Scale, watch: Bot, machine: ClipboardList };

/**
 * The page's chrome. Wide screens: a floating pill with the five chapters, the
 * one in view marked, and a hairline that fills as the page is read. Phones:
 * the name and the source at the top, and the chapters in a dock at the bottom.
 * With `dockWaits`, the dock stays below the screen until the element marked
 * `data-dock-after` has scrolled up past the top bar.
 */
export default function TopBarNav({ repo, home = "#top", mark, dockWaits = false }) {
  const [scrolled, setScrolled] = useState(false);
  const [current, setCurrent] = useState(null);
  const [waiting, setWaiting] = useState(dockWaits);
  const bar = useRef(null);

  // The progress bar is written directly, never through a React render.
  useEffect(() => {
    let raf = 0;
    const update = () => {
      raf = 0;
      const doc = document.documentElement;
      const room = doc.scrollHeight - window.innerHeight;
      const done = room > 0 ? Math.min(1, Math.max(0, window.scrollY / room)) : 0;
      if (bar.current) bar.current.style.transform = `scaleX(${done})`;
      setScrolled(window.scrollY > 24);
    };
    const schedule = () => {
      if (!raf) raf = requestAnimationFrame(update);
    };
    update();
    window.addEventListener("scroll", schedule, { passive: true });
    window.addEventListener("resize", schedule, { passive: true });
    return () => {
      if (raf) cancelAnimationFrame(raf);
      window.removeEventListener("scroll", schedule);
      window.removeEventListener("resize", schedule);
    };
  }, []);

  // The chapter crossing the middle of the window is the one in view. The hero and the footer are in none.
  useEffect(() => {
    const observer = new IntersectionObserver(
      (entries) => {
        for (const entry of entries)
          if (entry.isIntersecting) setCurrent(entry.target.getAttribute("data-chapter"));
      },
      { rootMargin: "-46% 0px -53% 0px" },
    );
    for (const el of document.querySelectorAll("[data-chapter], [data-outside]")) observer.observe(el);
    return () => observer.disconnect();
  }, []);

  // The dock waits while its cue is in view or still below, and rises once the cue is above the top bar.
  useEffect(() => {
    const cue = dockWaits && document.querySelector("[data-dock-after]");
    if (!cue) return;
    const observer = new IntersectionObserver(
      (entries) => {
        const entry = entries[entries.length - 1];
        setWaiting(entry.isIntersecting || entry.boundingClientRect.top > (entry.rootBounds?.top ?? 0));
      },
      { rootMargin: "-72px 0px 0px 0px" },
    );
    observer.observe(cue);
    return () => observer.disconnect();
  }, [dockWaits]);

  const link = (chapter) => ({
    href: "#" + chapter.id,
    className: current === chapter.id ? "is-current" : undefined,
    "aria-current": current === chapter.id ? "location" : undefined,
    style: { "--sphere": `var(--${chapter.light})` },
  });
  return (
    <>
      <header className={"topbar" + (scrolled ? " is-scrolled" : "")}>
        <div className="topbar__pill">
          <a className="wordmark" href={home}>
            {mark}
            <span>Franken Surveillance</span>
          </a>
          <nav className="topbar__nav" aria-label="Chapters">
            <ul>
              {CHAPTERS.map((chapter) => (
                <li key={chapter.id}>
                  <a {...link(chapter)}>
                    <span className="sphere" aria-hidden="true" />
                    <span className="data" aria-hidden="true">
                      {chapter.number}
                    </span>
                    {chapter.label}
                  </a>
                </li>
              ))}
            </ul>
          </nav>
          <a className="topbar__source" href={repo}>
            GitHub <ArrowUpRight aria-hidden="true" />
          </a>
          <span className="topbar__progress" aria-hidden="true">
            <i ref={bar} />
          </span>
        </div>
      </header>
      {/* Without scripts nothing would ever raise the dock, so it is shown from the start. The
          selector repeats the one that lowers it, and wins by coming later in the page. */}
      {dockWaits && (
        <noscript>
          <style>{".dock.is-waiting:not(:focus-within) ul{transform:none;opacity:1}"}</style>
        </noscript>
      )}
      <nav className={"dock" + (waiting ? " is-waiting" : "")} aria-label="Chapters, quick jump">
        <ul className="glass">
          {CHAPTERS.map((chapter) => {
            const Icon = ICONS[chapter.id];
            return (
              <li key={chapter.id}>
                <a {...link(chapter)}>
                  <Icon aria-hidden="true" />
                  {chapter.short}
                </a>
              </li>
            );
          })}
        </ul>
      </nav>
    </>
  );
}

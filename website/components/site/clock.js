"use client";
import { useSyncExternalStore } from "react";

/** One clock for the whole console. Time is in seconds from the start of the take. */
export function createClock(duration, fps) {
  let time = 0;
  let playing = false;
  let last = 0;
  let raf = 0;
  const listeners = new Set();
  // Keep both the sampled clock and media synchronization bounded after a hidden tab resumes.
  const position = (tick) => Math.min(duration, time + Math.min(Math.max(0, tick - last), 1000) / 1000);
  const emit = () => {
    // Decoders advance while a paint is queued. Sample once on delivery so
    // an expensive listener cannot give later cameras a different target.
    const target = playing ? position(performance.now()) : time;
    listeners.forEach((fn) => fn(target));
  };
  const step = (now) => {
    // A queued frame can carry a timestamp earlier than the click that started playback.
    const tick = Math.max(last, now);
    time = position(tick);
    last = tick;
    if (time >= duration) {
      time = duration;
      playing = false;
    }
    emit();
    if (playing) raf = requestAnimationFrame(step);
  };
  return {
    duration,
    fps,
    time: () => time,
    frame: () => Math.min(Math.round(duration * fps) - 1, Math.floor(time * fps + 1e-6)),
    playing: () => playing,
    subscribe(fn) {
      listeners.add(fn);
      return () => listeners.delete(fn);
    },
    play() {
      if (playing) return;
      if (time >= duration - 0.05) time = 0;
      playing = true;
      last = performance.now();
      raf = requestAnimationFrame(step);
      emit();
    },
    pause() {
      if (!playing) return;
      playing = false;
      cancelAnimationFrame(raf);
      emit();
    },
    seek(t) {
      if (!Number.isFinite(t)) return;
      time = Math.max(0, Math.min(duration, t));
      emit();
    },
    stop() {
      playing = false;
      cancelAnimationFrame(raf);
      listeners.clear();
    },
  };
}

/** Re-renders at the film's frame rate, not the display's. */
export const useFrame = (clock) =>
  useSyncExternalStore(clock.subscribe, clock.frame, () => 0);
export const usePlaying = (clock) =>
  useSyncExternalStore(clock.subscribe, clock.playing, () => false);

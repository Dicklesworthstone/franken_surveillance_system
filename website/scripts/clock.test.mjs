import assert from "node:assert/strict";
import test from "node:test";
import { createClock } from "../components/site/clock.js";

test("a late paint does not send advancing decoders back to the previous clock sample", (t) => {
  let now = 1000;
  let next;
  t.mock.method(performance, "now", () => now);
  const previous = globalThis.requestAnimationFrame;
  globalThis.requestAnimationFrame = (callback) => {
    next = callback;
    return 1;
  };
  t.after(() => {
    if (previous) globalThis.requestAnimationFrame = previous;
    else delete globalThis.requestAnimationFrame;
  });
  const clock = createClock(8, 24);
  const deliveries = [];
  clock.subscribe((at) => {
    deliveries.push(at);
    // Rendering the first feed may take appreciable time.
    now += 50;
  });
  clock.subscribe((at) => deliveries.push(at));
  clock.seek(2);
  assert.deepEqual(deliveries, [2, 2]);
  clock.play();
  now = 1300;
  next(1000);
  assert.equal(clock.time(), 2);
  assert.deepEqual(deliveries.slice(-2), [2.25, 2.25]);
  next(1300);
  assert.deepEqual(deliveries.slice(-2), [2.3, 2.3]);
  now += 5000;
  next(1300);
  assert.deepEqual(deliveries.slice(-2), [3.25, 3.25]);
  clock.seek(7.75);
  next(now);
  assert.equal(clock.playing(), false);
  assert.deepEqual(deliveries.slice(-2), [8, 8]);
});

test("a queued animation timestamp cannot move the console back before its play command", (t) => {
  let next;
  const original = globalThis.requestAnimationFrame;
  globalThis.requestAnimationFrame = callback => {
    next = callback;
    return 1;
  };
  t.after(() => {
    if (original) globalThis.requestAnimationFrame = original;
    else delete globalThis.requestAnimationFrame;
  });

  const clock = createClock(8, 24);
  const queued = performance.now() - 100;
  clock.play();
  next(queued);
  assert.equal(clock.time(), 0);
  assert.equal(clock.frame(), 0);
  const delivered = performance.now() + 200;
  next(delivered);
  const forward = clock.time();
  assert.ok(forward > 0);
  next(delivered - 25);
  assert.equal(clock.time(), forward);

  clock.seek(Number.NaN);
  assert.equal(clock.time(), forward);
  clock.seek(8);
  assert.equal(clock.time(), 8);
  assert.equal(clock.frame(), 191);
});

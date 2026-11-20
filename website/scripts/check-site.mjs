// Checks a running copy of the site in a real browser.
//
//   node scripts/check-site.mjs http://127.0.0.1:8000
//
// Set FSS_SITE_SCREENSHOTS to a directory to keep a screenshot of each width.
import assert from "node:assert/strict";
import { existsSync } from "node:fs";
import { mkdir } from "node:fs/promises";
import { join } from "node:path";
import { fileURLToPath } from "node:url";
import { chromium } from "playwright-core";

const origin = process.argv[2];
if (!origin) throw Error("Pass the URL of a running copy of the site.");
const shots = process.env.FSS_SITE_SCREENSHOTS;
if (shots) await mkdir(shots, { recursive: true });
const take = fileURLToPath(new URL("../public/watch/intrusion/", import.meta.url));
const absolute = (path) => new URL(path, origin).href;
const WIDTHS = [1440, 768, 390, 320];
const RETIRED = ["/incidents/after-hours/", "/exhibits/camera-wall/", "/v2/"];

const browser = await chromium.launch({
  executablePath: process.env.CHROME_BIN || "/usr/bin/google-chrome",
  args: ["--no-sandbox", "--disable-dev-shm-usage", "--autoplay-policy=no-user-gesture-required"],
});
const done = [];
const pass = (text) => done.push(text);

async function open(context) {
  const page = await context.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push("page error: " + e.message));
  page.on("crash", () => errors.push("the browser tab crashed"));
  page.on("console", (m) => m.type() === "error" && errors.push("console: " + m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(r.status() + " " + r.url()));
  const response = await page.goto(absolute("/"), { waitUntil: "networkidle" });
  assert.equal(response.status(), 200, "home page status");
  return { page, errors };
}

const films = (page) =>
  page.evaluate(() =>
    [...document.querySelectorAll(".console video")].map((v) => ({
      t: v.currentTime,
      ready: v.readyState,
      paused: v.paused,
      blob: v.src.startsWith("blob:"),
    })),
  );
const clockText = (page) => page.locator(".timeline__now .data").textContent();

try {
  // The page at each width: one headline, nothing wider than the window, no failed request.
  for (const width of WIDTHS) {
    const context = await browser.newContext({
      viewport: { width, height: width < 600 ? 844 : 900 },
      deviceScaleFactor: width < 600 ? 2 : 1,
      isMobile: width < 600,
      hasTouch: width < 600,
    });
    const { page, errors } = await open(context);
    assert.equal(await page.locator("h1").count(), 1, `one h1 at ${width}`);
    assert.ok(await page.locator("h1").isVisible(), `h1 visible at ${width}`);
    for (const id of ["minute", "how", "inputs", "fusion", "coverage", "belief", "agent", "effects", "record", "status"])
      assert.equal(await page.locator("#" + id).count(), 1, `section #${id}`);
    await page.evaluate(async () => {
      for (let y = 0; y < document.documentElement.scrollHeight; y += 700) {
        scrollTo(0, y);
        await new Promise((r) => setTimeout(r, 60));
      }
    });
    await page.waitForLoadState("networkidle");
    const extra = await page.evaluate(() => document.documentElement.scrollWidth - document.documentElement.clientWidth);
    assert.equal(extra, 0, `no sideways scroll at ${width}`);
    if (width < 600) {
      // On a touch screen a tap on the fusion plan places the person there.
      const plan = page.locator(".bench__plan");
      await plan.scrollIntoViewIfNeeded();
      const where = () => page.locator(".bench__handle").getAttribute("aria-valuetext");
      const was = await where();
      const box = await plan.boundingBox();
      await page.touchscreen.tap(box.x + box.width * 0.8, box.y + box.height * 0.3);
      await page.waitForFunction((old) => document.querySelector(".bench__handle").getAttribute("aria-valuetext") !== old, was);
      assert.notEqual(await where(), was, `tap moves the person at ${width}`);
    }
    assert.deepEqual([...new Set(errors)], [], `no errors at ${width}`);
    if (shots) await page.screenshot({ path: join(shots, `home-${width}.png`) });
    await context.close();
  }
  pass(`Home page renders at ${WIDTHS.join(", ")} px with no sideways scroll and no failed request.`);

  const context = await browser.newContext({ viewport: { width: 1440, height: 900 } });
  const { page, errors } = await open(context);

  // Copy rules the owner set: no estate name, no dash punctuation in prose.
  const text = await page.evaluate(() => document.body.innerText);
  assert.ok(!/alder/i.test(text), "estate name absent");
  assert.ok(!/[—–]/.test(text), "no em or en dash in the page text");
  assert.match(await page.title(), /^Franken Surveillance/);
  pass("Page text has no estate name and no dash punctuation.");

  // Every picture and film the page names is served.
  const media = await page.evaluate(() => [
    ...new Set(
      [...document.querySelectorAll("img[src], video[poster], image")]
        .flatMap((el) => [el.getAttribute("src"), el.getAttribute("poster"), el.getAttribute("href")])
        .filter((u) => u && !u.startsWith("blob:") && !u.startsWith("data:")),
    ),
  ]);
  const scene = await (await page.request.get(absolute("/watch/intrusion/scene.json"))).json();
  for (const url of [...media, ...scene.cameras.map((c) => c.video), "/opengraph-image.jpg", "/twitter-image.jpg", "/watch/intrusion/CREDITS.txt"]) {
    const status = (await page.request.get(absolute(url))).status();
    assert.equal(status, 200, url);
  }
  assert.equal(scene.cameras.length, 5, "five cameras");
  pass(`${media.length} pictures and ${scene.cameras.length} films are served.`);

  // The console: films load into memory, play together, pause, and follow the keyboard.
  await page.locator("#minute").scrollIntoViewIfNeeded();
  await page.waitForFunction(() => {
    const list = [...document.querySelectorAll(".console video")];
    return list.length === 5 && list.every((v) => v.readyState >= 2 && v.src.startsWith("blob:"));
  });
  await page.getByRole("button", { name: "Play" }).click();
  await page.waitForTimeout(3500);
  let state = await films(page);
  assert.ok(state.every((v) => !v.paused && v.t > 1), "all five films are playing");
  assert.ok(Math.max(...state.map((v) => v.t)) - Math.min(...state.map((v) => v.t)) < 0.35, "films within 0.35 s of each other while playing");
  await page
    .getByRole("button", { name: "Pause" })
    .click({ timeout: 5000 })
    .catch(async (error) => {
      const seen = await page.evaluate(() => ({
        label: document.querySelector(".timeline__play")?.getAttribute("aria-label"),
        clock: document.querySelector(".timeline__now .data")?.textContent,
        films: [...document.querySelectorAll(".console video")].map((v) => v.currentTime.toFixed(1) + (v.paused ? " paused" : "")),
        address: location.href,
        text: document.body.innerText.slice(0, 160),
      }));
      throw Error("Pause button not found: " + JSON.stringify({ ...seen, errors }), { cause: error });
    });
  const slider = page.getByRole("slider", { name: "Time in the recording" });
  await slider.focus();
  await page.keyboard.press("Home");
  for (let i = 0; i < 100; i++) await page.keyboard.press("ArrowRight");
  await page.waitForFunction(() => [...document.querySelectorAll(".console video")].every((v) => !v.seeking));
  state = await films(page);
  const at = +(await slider.inputValue());
  assert.ok(at > 20, "keyboard moved the clock");
  assert.ok(state.every((v) => v.paused && Math.abs(v.t - at) < 0.06), "paused films sit on the clock");
  pass(`Five films play in step and follow the keyboard (checked at ${at.toFixed(2)} s).`);

  // The staged account and the console agree: at the marker for the first two-camera
  // agreement, the console itself shows two cameras on the first track.
  await page.getByRole("button", { name: "Two cameras agree" }).click();
  await page.waitForFunction(() => /Two or more cameras/.test(document.querySelector(".readout")?.textContent ?? ""));
  pass("The marker for the first two-camera agreement lands where the console shows two cameras.");

  // Choosing a camera, and switching the site view.
  const gate = page.getByRole("button", { name: "Show the gate camera" });
  await gate.click();
  assert.equal(await gate.getAttribute("aria-pressed"), "true");
  const backdrop = () => page.locator(".console__site image").first().getAttribute("href");
  const model = await backdrop();
  await page.getByRole("button", { name: "Plan", exact: true }).click();
  assert.notEqual(await backdrop(), model, "plan backdrop differs from model backdrop");
  await page.getByRole("button", { name: "Model", exact: true }).click();
  assert.equal(await backdrop(), model);
  pass("Camera selection and the model and plan views switch.");

  // A time in the walk-through moves the console and brings it into view.
  const before = await clockText(page);
  await page.locator("#effects .seek").click();
  await page.waitForFunction((old) => document.querySelector(".timeline__now .data")?.textContent !== old, before);
  // The page scrolls smoothly, so wait for it to come to rest with the console just under the top edge.
  await page.waitForFunction(() => {
    const top = document.querySelector("#console").getBoundingClientRect().top;
    const still = window.__lastTop === top;
    window.__lastTop = top;
    return still && top >= 0 && top < 120;
  }, null, { polling: 250 });
  pass(`A walk-through time moved the clock from ${before} to ${await clockText(page)}.`);

  // Measured panels appear only when the project's own output is published.
  const measured = await page.locator(".measured").count();
  if (existsSync(join(take, "native.json"))) assert.ok(measured >= 5, "measured panels present");
  else assert.equal(measured, 0, "no measured panel without native output");
  pass(measured ? `${measured} measured panels are shown.` : "No measured output is published, and no measured panel is shown.");

  // The interactive figures respond.
  const plan = page.locator(".bench__plan");
  await plan.scrollIntoViewIfNeeded();
  const person = () => page.locator(".bench__handle").getAttribute("aria-valuetext");
  const stood = await person();
  const frame = await plan.boundingBox();
  await page.mouse.move(frame.x + frame.width * 0.3, frame.y + frame.height * 0.4);
  await page.mouse.down();
  await page.mouse.move(frame.x + frame.width * 0.7, frame.y + frame.height * 0.6, { steps: 4 });
  await page.mouse.up();
  assert.notEqual(await person(), stood, "dragging on the fusion plan moves the person");
  const verdict = page.locator(".bench__verdict .data");
  for (const name of ["Gate", "Driveway", "Front door", "Porch", "Front lawn"])
    await page.locator(".bench__cameras").getByLabel(name, { exact: true }).uncheck();
  assert.equal(await verdict.textContent(), "not_observable");
  const sum = page.locator(".belief__total strong");
  const whole = await sum.textContent();
  await page.locator(".belief__rows input:not([disabled])").first().uncheck();
  assert.notEqual(await sum.textContent(), whole, "removing evidence changes the sum");
  await page.locator("#bytes-object").press("End");
  await page.locator("#bytes-object").pressSequentially(" ");
  await page.waitForFunction(() => /No match/.test(document.querySelector(".bytes__verdict").textContent));
  pass("The fusion bench, the evidence sum and the byte check respond.");

  assert.deepEqual([...new Set(errors)], [], "no errors during the console checks");
  await context.close();

  // Both a readable film from the wrong camera and a temporary outage can be retried in place.
  const recordedGate = scene.cameras.find((camera) => camera.id === "gate");
  const driveway = scene.cameras.find((camera) => camera.id === "driveway");
  for (const fault of ["wrong film", "unavailable"]) {
    const faultPage = await browser.newPage();
    const wrongFilm = await faultPage.request.get(absolute(driveway.video));
    let recover = false;
    await faultPage.route(absolute(recordedGate.video), (route) => {
      if (recover) return route.continue();
      if (fault === "wrong film") return route.fulfill({ response: wrongFilm });
      return route.fulfill({ status: 503, body: "Temporary outage" });
    });
    await faultPage.goto(absolute("/"));
    await faultPage.locator("#minute").scrollIntoViewIfNeeded();
    await faultPage.getByRole("button", { name: "Show the gate camera" }).click();
    const feed = faultPage.locator(".feed--large");
    const retry = feed.getByRole("button", { name: "Load this film again" });
    await retry.waitFor();
    // Frame 34 contains a staged person in the retained gate recording.
    await faultPage.evaluate((t) => window.dispatchEvent(new CustomEvent("fss:seek", { detail: t })), 34 / scene.clock.fps);
    assert.equal(await feed.locator("video").getAttribute("src"), null, fault);
    assert.equal(await feed.locator("svg rect,.feed__label").count(), 0, fault);
    await faultPage.waitForFunction(() => [...document.querySelectorAll(".console video")].filter((v) => v.readyState >= 2).length === 4);
    recover = true;
    await retry.click();
    await feed.locator(".feed__label").first().waitFor();
    const verified = await feed.locator("video").evaluate(async (v) => {
      const bytes = await (await fetch(v.currentSrc)).arrayBuffer();
      return [...new Uint8Array(await crypto.subtle.digest("SHA-256", bytes))]
        .map((n) => n.toString(16).padStart(2, "0")).join("");
    });
    assert.equal(verified, recordedGate.video_sha256, fault + " recovered the captured gate film");
    await faultPage.close();
  }
  pass("A film swapped for another camera and a film that fails to load both hide their outlines while the other four play, and loading again restores the right film.");

  // Reduced motion: the still stays and no loop is started.
  const calm = await browser.newContext({ viewport: { width: 1440, height: 900 }, reducedMotion: "reduce" });
  const quiet = await open(calm);
  await quiet.page.waitForTimeout(600);
  assert.equal(await quiet.page.locator(".hero__plate video").count(), 0, "no hero loop under reduced motion");
  assert.equal(await quiet.page.locator(".hero__plate img").count(), 1, "hero still present");
  await calm.close();
  pass("Reduced motion shows the still and starts no loop.");

  // Retired addresses are gone.
  const probe = await browser.newContext();
  for (const path of RETIRED) {
    const status = (await probe.request.get(absolute(path))).status();
    assert.equal(status, 404, path);
  }
  await probe.close();
  pass(`${RETIRED.length} retired addresses return 404.`);

  console.log(done.map((line) => "ok  " + line).join("\n"));
} finally {
  await browser.close();
}

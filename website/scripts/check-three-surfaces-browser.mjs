#!/usr/bin/env node
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkThreeSurfaces(browser, origin) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto(origin + "/#three-surfaces", { waitUntil: "networkidle" });
  const sec = page.locator("#three-surfaces");
  await sec.waitFor({ state: "visible" });

  // 1. Verify pinned digest, visible coefficients, and 3 reference image cards with settings.
  const digest = await sec.getAttribute("data-three-surfaces-digest");
  assert.ok(digest && digest.length === 16, `expected 16-char digest, got ${digest}`);
  const text = await sec.innerText();
  assert.match(text, /e = 0\.82/);
  assert.match(text, /e = 0\.62/);
  assert.match(text, /e = 0\.39/);
  assert.equal(await sec.locator("[data-surface-ref]").count(), 3, "expected 3 reference plates");

  // 2. Verify keyboard comparison (ArrowLeft / ArrowRight + 1/2/3) agrees with no-WebGL side elevation
  //    AND synchronized contact/miss film strips at each cue!
  const deck = sec.locator('[data-keyboard-deck="true"]');
  await deck.focus();

  const checkAgreement = async () => {
    const state = await sec.evaluate(() => {
      const hardElev = document.querySelector('#three-surfaces [data-elev-ball="hard"]')?.getAttribute("data-elev-y");
      const turfElev = document.querySelector('#three-surfaces [data-elev-ball="turf"]')?.getAttribute("data-elev-y");
      const hardStrip = document.querySelector('#three-surfaces [data-sync-strip="hard"]')?.getAttribute("data-strip-y");
      const turfStrip = document.querySelector('#three-surfaces [data-sync-strip="turf"]')?.getAttribute("data-strip-y");
      const cue = document.querySelector("#three-surfaces [data-active-cue]")?.getAttribute("data-active-cue");
      const focus = document.querySelector("#three-surfaces [data-focused-surface]")?.getAttribute("data-focused-surface");
      return { hardElev, turfElev, hardStrip, turfStrip, cue, focus };
    });
    assert.equal(state.hardElev, state.hardStrip, `hard elevation vs strip mismatch at cue ${state.cue}`);
    assert.equal(state.turfElev, state.turfStrip, `turf elevation vs strip mismatch at cue ${state.cue}`);
    return state;
  };

  // Initial cue is "arrival" (catch plane); check agreement!
  const s0 = await checkAgreement();
  assert.equal(s0.cue, "arrival");

  // Press ArrowLeft -> moves to "turf-2nd" (soft turf 2nd contact before catch plane).
  await page.keyboard.press("ArrowLeft");
  await page.waitForFunction(() =>
    document.querySelector("#three-surfaces [data-active-cue]")?.getAttribute("data-active-cue") === "turf-2nd",
  );
  const s1 = await checkAgreement();
  assert.equal(s1.turfElev, "0.119", "turf ball must sit on floor radius 0.119 m at 2nd contact");

  // Press "3" -> focuses Soft turf (e=0.39).
  await page.keyboard.press("3");
  await page.waitForFunction(() =>
    document.querySelector("#three-surfaces [data-focused-surface]")?.getAttribute("data-focused-surface") === "turf",
  );
  assert.match(await sec.locator('[data-elev-readout="true"]').innerText(), /Soft turf \(e = 0\.39\)/);

  // Press ArrowRight -> returns to "arrival".
  await page.keyboard.press("ArrowRight");
  await page.waitForFunction(() =>
    document.querySelector("#three-surfaces [data-active-cue]")?.getAttribute("data-active-cue") === "arrival",
  );
  await checkAgreement();

  // 3. Load synchronized WebCrypto-verified MP4 film strips (one contact + catch vs miss).
  await sec.locator('[data-toggle-strip-video="true"]').click();
  await page.waitForFunction(() => {
    const vids = [...document.querySelectorAll("#three-surfaces video")];
    return vids.length === 2 && vids.every((v) => v.src && v.src.startsWith("blob:") && v.readyState >= 1);
  });

  // 4. Verify every surface's settings JSON link returns HTTP 200 with authoredRestitution!
  for (const sid of ["hard", "rubber", "turf"]) {
    const href = await sec.locator(`a[data-surface-settings="${sid}"]`).getAttribute("href");
    assert.ok(href && href.includes(sid), `missing settings link for ${sid}`);
    const resp = await ctx.request.get(origin + href);
    assert.equal(resp.status(), 200, `settings JSON failed: ${href}`);
    const data = await resp.json();
    assert.equal(data.surfaceId, sid);
    assert.ok(typeof data.authoredRestitution === "number");
  }

  // 5. Verify zero horizontal overflow at 320 px mobile width.
  await page.setViewportSize({ width: 320, height: 800 });
  const overflow = await page.evaluate(() => ({
    docDiff: document.documentElement.scrollWidth - window.innerWidth,
  }));
  assert.ok(overflow.docDiff <= 1, `320px overflow: ${JSON.stringify(overflow)}`);
  assert.equal(errors.length, 0, `page errors: ${errors.join("; ")}`);

  await ctx.close();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const origin = process.argv[2] ?? "http://127.0.0.1:8000";
  const browser = await chromium.launch({ executablePath: "/usr/bin/google-chrome" });
  try {
    await checkThreeSurfaces(browser, origin);
    console.log(
      "ok  Three-surfaces exhibit aligns keyboard comparison, no-WebGL side elevation, synced contact/miss strips, and per-surface settings.",
    );
  } finally {
    await browser.close();
  }
}

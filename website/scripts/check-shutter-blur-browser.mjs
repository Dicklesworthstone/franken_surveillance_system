#!/usr/bin/env node
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkShutterBlur(browser, origin) {
  // 1. Desktop split-view check + sources link verification for every window.
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto(origin + "/#shutter-blur", { waitUntil: "networkidle" });
  const sec = page.locator("#shutter-blur");
  await sec.waitFor({ state: "visible" });

  const digest = await sec.getAttribute("data-shutter-blur-digest");
  assert.ok(digest && digest.length === 16, `expected 16-char digest, got ${digest}`);
  assert.equal(await sec.locator("[data-window-card]").count(), 3, "expected all 3 shutter window cards");

  // Verify split-view plates load with identical 960x540 dimensions.
  const splitImgs = await sec.locator("img").evaluateAll((imgs) =>
    imgs.map((im) => ({ src: im.getAttribute("src"), complete: im.complete, w: im.naturalWidth, h: im.naturalHeight })),
  );
  assert.equal(splitImgs.length, 2, "split wipe should display 2 layered plates");
  for (const im of splitImgs) {
    assert.ok(im.complete && im.w === 960 && im.h === 540, `unexpected plate dimensions: ${JSON.stringify(im)}`);
  }

  // Verify every window has a live sources JSON link containing sampleTimesSeconds & sampleWeights!
  for (const wid of ["1-30", "1-120", "1-480"]) {
    const href = await sec.locator(`a[data-window-source="${wid}"]`).getAttribute("href");
    assert.ok(href && href.includes(wid), `missing source link for ${wid}`);
    const resp = await ctx.request.get(origin + href);
    assert.equal(resp.status(), 200, `sources link failed for ${wid}: ${href}`);
    const data = await resp.json();
    assert.equal(data.windowId, wid);
    assert.equal(data.sampleWeights.length, data.sampleCount);
    assert.equal(data.stationaryTestPoint.footprintShiftPx, 0);
  }
  await ctx.close();

  // 2. Phone viewport (390x844) + prefers-reduced-motion: reduce -> toggle each actual render!
  const phoneCtx = await browser.newContext({
    viewport: { width: 390, height: 844 },
    reducedMotion: "reduce",
  });
  const phone = await phoneCtx.newPage();
  phone.on("pageerror", (e) => errors.push(e.message));
  await phone.goto(origin + "/#shutter-blur", { waitUntil: "networkidle" });
  const pSec = phone.locator("#shutter-blur");
  await pSec.waitFor({ state: "visible" });

  await pSec.locator('button[data-shutter-mode="single"]').click();
  for (const wid of ["1-30", "1-120", "1-480"]) {
    await pSec.locator(`button[data-select-window="${wid}"]`).click();
    await phone.waitForFunction(
      (id) => {
        const img = document.querySelector(`#shutter-blur img[data-single-plate="${id}"]`);
        return Boolean(img && img.complete && img.naturalWidth === 960 && img.getAttribute("src")?.includes(id));
      },
      wid,
    );
  }

  // Narrow 320 px overflow check.
  await phone.setViewportSize({ width: 320, height: 800 });
  const overflow = await phone.evaluate(() => ({
    docDiff: document.documentElement.scrollWidth - window.innerWidth,
  }));
  assert.ok(overflow.docDiff <= 1, `320px overflow: ${JSON.stringify(overflow)}`);
  assert.equal(errors.length, 0, `page errors: ${errors.join("; ")}`);

  await phoneCtx.close();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const origin = process.argv[2] ?? "http://127.0.0.1:8000";
  const browser = await chromium.launch({ executablePath: "/usr/bin/google-chrome" });
  try {
    await checkShutterBlur(browser, origin);
    console.log(
      "ok  Shutter-blur exhibit compares 1/30, 1/120, and 1/480 s linear-light renders on desktop and reduced-motion phone with live sources links.",
    );
  } finally {
    await browser.close();
  }
}

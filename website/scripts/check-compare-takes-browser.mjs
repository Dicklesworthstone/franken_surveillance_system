#!/usr/bin/env node
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkCompareTakes(browser, origin) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto(origin + "/#compare-takes", { waitUntil: "networkidle" });
  const sec = page.locator("#compare-takes");
  await sec.waitFor({ state: "visible" });

  // 1. Verify digest pin & initial paused stop at 1.75 s (seg 7) showing both takes side-by-side.
  const digest = await sec.getAttribute("data-compare-takes-digest");
  assert.ok(digest && digest.length === 16, `expected 16-char digest, got ${digest}`);
  assert.equal(
    await sec.locator("[data-compare-segment]").getAttribute("data-compare-segment"),
    "7",
    "must start paused at 1.75 s (seg 7)",
  );
  assert.equal(
    await sec.locator("[data-compare-paused]").getAttribute("data-compare-paused"),
    "true",
    "must start paused",
  );

  // Verify independent import identities & bicycle proposal ONLY on earlier take at 1.75 s!
  const earlierImport = await sec.locator('[data-take-card="earlier"]').getAttribute("data-take-import");
  const currentImport = await sec.locator('[data-take-card="current"]').getAttribute("data-take-import");
  assert.ok(earlierImport && currentImport && earlierImport !== currentImport, "takes must have distinct imports");

  const earlierEv7 = await sec.locator('[data-take-evidence="earlier"]').innerText();
  const currentEv7 = await sec.locator('[data-take-evidence="current"]').innerText();
  assert.match(earlierEv7, /bicycle/i);
  assert.doesNotMatch(currentEv7, /bicycle/i);
  assert.match(currentEv7, /skipped segment 7/i);

  // 2. Toggle "Motion-triggered watch only" -> current take shows 0 detections & explicit missing motion sample!
  await sec.locator('[data-toggle-requested="true"]').click();
  const currentWatchOnly7 = await sec.locator('[data-take-evidence="current"]').innerText();
  assert.match(currentWatchOnly7, /No motion-triggered sample at segment 7/i);
  assert.match(currentWatchOnly7, /Zero detections attached/i);
  // Restore requested inspections.
  await sec.locator('[data-toggle-requested="true"]').click();

  // 3. Switch to 1.00 s (seg 4): earlier has missing motion sample (0 dets), current has requested seg-4 detections!
  await sec.locator('button[data-cue-segment="4"]').click();
  await page.waitForFunction(() =>
    document.querySelector("#compare-takes [data-compare-segment]")?.getAttribute("data-compare-segment") === "4",
  );
  const earlierEv4 = await sec.locator('[data-take-evidence="earlier"]').innerText();
  const currentEv4 = await sec.locator('[data-take-evidence="current"]').innerText();
  assert.match(earlierEv4, /No motion-triggered sample at segment 4/i);
  assert.match(currentEv4, /requested-frame package-detect \(seg 4\)/i);
  assert.doesNotMatch(currentEv4, /bicycle/i);

  // 4. Return to 1.75 s (seg 7) and exercise "Switch while paused" single-frame A/B toggle!
  await sec.locator('button[data-cue-segment="7"]').click();
  await sec.locator('button[data-layout="single"]').click();
  await page.waitForFunction(() =>
    document.querySelectorAll("#compare-takes [data-take-card]").length === 1 &&
    Boolean(document.querySelector('#compare-takes [data-take-card="earlier"]')),
  );
  assert.match(await sec.locator('[data-take-evidence="earlier"]').innerText(), /bicycle/i);

  // Switch to current take while remaining paused at 1.75 s!
  await sec.locator('button[data-switch-take="current"]').click();
  await page.waitForFunction(() =>
    document.querySelectorAll("#compare-takes [data-take-card]").length === 1 &&
    Boolean(document.querySelector('#compare-takes [data-take-card="current"]')),
  );
  assert.equal(
    await sec.locator("[data-compare-paused]").getAttribute("data-compare-paused"),
    "true",
    "must remain paused when switching takes",
  );
  assert.doesNotMatch(await sec.locator('[data-take-evidence="current"]').innerText(), /bicycle/i);

  // Switch back to side-by-side and load synchronized WebCrypto-verified MP4 films!
  await sec.locator('button[data-layout="split"]').click();
  await sec.locator('button[data-action="sync-films"]').click();
  await page.waitForFunction(() => {
    const vids = [...document.querySelectorAll("#compare-takes video")];
    return vids.length === 2 && vids.every((v) => v.src && v.src.startsWith("blob:") && v.readyState >= 1);
  });

  // 5. Verify all proof links return HTTP 200.
  const hrefs = await sec.locator("a[href^='/watch/compare-takes/']").evaluateAll((els) =>
    [...new Set(els.map((a) => a.getAttribute("href")))],
  );
  assert.ok(hrefs.length >= 8, `expected >= 8 proof links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await ctx.request.get(origin + href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // 6. Verify zero horizontal overflow at 320 px mobile width.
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
    await checkCompareTakes(browser, origin);
    console.log(
      "ok  Compare-takes exhibit stops at 1.75 s, isolates earlier bicycle proposal vs current take, exercises paused switching, and exposes missing motion samples.",
    );
  } finally {
    await browser.close();
  }
}

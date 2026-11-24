#!/usr/bin/env node
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkWildlifeUnclassified(browser, origin) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto(origin + "/#wildlife-unclassified", { waitUntil: "networkidle" });
  const sec = page.locator("#wildlife-unclassified");
  await sec.waitFor({ state: "visible" });

  // 1. Verify pinned digest attribute & separated Scene Label vs unchanged 0 confirmed tracks.
  const digest = await sec.getAttribute("data-wildlife-unclassified-digest");
  assert.ok(digest && digest.length === 16, `expected 16-char digest attribute, got ${digest}`);

  const sceneBanner = await sec.locator('[data-scene-label="separate"]').innerText();
  assert.match(sceneBanner, /Raccoon/i);
  assert.match(sceneBanner, /Authored scene label/i);

  const nativeBanner = await sec.locator('[data-native-result="unchanged-zero-tracks"]').innerText();
  assert.match(nativeBanner, /0 confirmed tracks/i);
  assert.match(nativeBanner, /unclassified \/ indeterminate/i);
  assert.match(nativeBanner, /absence_certifiable:\s*false/i);

  // 2. At initial segment 14 (+3.50 s), verify unassociated background bird readout.
  const initReadout = await sec.locator('[data-model-readout="true"]').innerText();
  assert.match(initReadout, /bird/i);
  assert.match(initReadout, /no_association/i);

  // 3. Click "Advance to best available record" -> jumps to seg 29 (+7.25 s) without guessing class.
  await sec.locator('[data-action="advance-best-record"]').click();
  await page.waitForFunction(() => {
    const el = document.querySelector('#wildlife-unclassified [data-active-segment="29"]');
    return Boolean(el);
  });

  const bestReadout = await sec.locator('[data-model-readout="true"]').innerText();
  assert.match(bestReadout, /MOD-YOLOXNANO-001/i);
  assert.match(bestReadout, /0 detections/i);
  assert.match(bestReadout, /no class guessed/i);

  const bestStillSrc = await sec.locator("img").first().getAttribute("src");
  assert.equal(bestStillSrc, "/watch/wildlife-unclassified/seg-29.jpg");

  // 4. Switch to verified source film mode and verify <video> loads from a WebCrypto blob: URL.
  await sec.getByRole("button", { name: "Source film (768x432)" }).click();
  await page.waitForFunction(() => {
    const v = document.querySelector("#wildlife-unclassified video");
    return v && v.src && v.src.startsWith("blob:") && v.readyState >= 1;
  });

  // Switch back to imported JPEG plate.
  await sec.getByRole("button", { name: "Imported JPEG plate" }).click();
  await page.waitForFunction(() => Boolean(document.querySelector("#wildlife-unclassified img")));

  // 5. Verify all proof links return HTTP 200.
  const hrefs = await sec.locator("a[href^='/watch/wildlife-unclassified/']").evaluateAll((els) =>
    els.map((a) => a.getAttribute("href")),
  );
  assert.ok(hrefs.length >= 6, `expected >= 6 proof links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await ctx.request.get(origin + href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // 6. Verify zero horizontal overflow at 320 px mobile width.
  await page.setViewportSize({ width: 320, height: 800 });
  const overflow = await page.evaluate(() => {
    const secEl = document.getElementById("wildlife-unclassified");
    return {
      docDiff: document.documentElement.scrollWidth - window.innerWidth,
      secRight: secEl ? secEl.getBoundingClientRect().right : 0,
      inner: window.innerWidth,
    };
  });
  assert.ok(overflow.docDiff <= 1, `320px overflow: ${JSON.stringify(overflow)}`);
  assert.equal(errors.length, 0, `page errors: ${errors.join("; ")}`);

  await ctx.close();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const origin = process.argv[2] ?? "http://127.0.0.1:8000";
  const browser = await chromium.launch({ executablePath: "/usr/bin/google-chrome" });
  try {
    await checkWildlifeUnclassified(browser, origin);
    console.log(
      "ok  Wildlife unclassified exhibit pairs scripted path with unchanged 0-track canonical watch and YOLOX-Nano probes.",
    );
  } finally {
    await browser.close();
  }
}

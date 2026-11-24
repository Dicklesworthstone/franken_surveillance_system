import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkNightDigest(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#night-digest", { waitUntil: "domcontentloaded" });
  const section = page.locator("#night-digest");
  await section.waitFor();

  // All 3 encounter cards + explicit unknown panel + review-bytes strip render.
  assert.equal(await section.locator("[data-moment-card]").count(), 3, "3 night encounter statements");
  await section.locator('[data-panel="explicit-unknown"]').waitFor();
  await section.locator('[data-panel="review-bytes"]').waitFor();

  // Default moment: delivery-dropout with visible 2.0s camera gap and verified pre-gap still.
  assert.equal(
    await section.locator("[data-inspector-moment]").getAttribute("data-inspector-moment"),
    "delivery-dropout",
  );
  await section.locator('[data-gap-visual="delivery-dropout"]').waitFor();
  const gapImg = section.locator('img[src="/watch/night-digest/delivery-before-gap.jpg"]');
  await gapImg.waitFor();
  const gapDims = await gapImg.evaluate((el) => ({ complete: el.complete, w: el.naturalWidth, h: el.naturalHeight }));
  assert.ok(gapDims.complete && gapDims.w === 640 && gapDims.h === 360, `gap still dims: ${JSON.stringify(gapDims)}`);

  // Open after-hours at source time +7.000 s and load the video on demand.
  await section.locator('[data-moment-card="after-hours"] button').click();
  assert.equal(
    await section.locator("[data-inspector-moment]").getAttribute("data-inspector-moment"),
    "after-hours",
  );
  await section.getByRole("button", { name: /Load recording at \+7\.000 s/ }).click();
  const ahVid = section.locator('video[data-source-video="after-hours"]');
  await ahVid.waitFor();
  await page.waitForFunction(() => {
    const v = document.querySelector('video[data-source-video="after-hours"]');
    return v && v.readyState >= 1 && Math.abs(v.currentTime - 7.0) < 0.25;
  });

  // Open wildlife at source time +1.250 s and check verified still loads.
  await section.locator('[data-moment-card="wildlife"] button').click();
  assert.equal(
    await section.locator("[data-inspector-moment]").getAttribute("data-inspector-moment"),
    "wildlife",
  );
  const wlImg = section.locator('img[src="/watch/night-digest/wildlife-still.jpg"]');
  await wlImg.waitFor();
  const wlDims = await wlImg.evaluate((el) => ({ complete: el.complete, w: el.naturalWidth, h: el.naturalHeight }));
  assert.ok(wlDims.complete && wlDims.w === 640 && wlDims.h === 360, `wildlife still dims: ${JSON.stringify(wlDims)}`);

  // Verify every linked recording & native receipt returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 14, `expected >= 14 receipt/media links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Mobile 320px width must have zero sideways overflow.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "night-digest section overflows horizontally at 320px",
  );
  assert.deepEqual(errors, [], `unexpected browser errors: ${errors.join("; ")}`);
  await page.close();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const url = process.argv[2];
  if (!url) throw Error("Supply the origin of the exported site.");
  const browser = await chromium.launch({
    executablePath: process.env.CHROME_BIN || "/usr/bin/google-chrome",
    args: ["--no-sandbox", "--disable-dev-shm-usage"],
  });
  try {
    await checkNightDigest(browser, url);
    console.log(
      "ok  Night digest exhibit links all three encounters, dropout gap, explicit unknown, and measured review bytes.",
    );
  } finally {
    await browser.close();
  }
}

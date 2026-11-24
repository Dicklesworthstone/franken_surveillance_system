import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkInferenceBudget(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#inference-budget", { waitUntil: "domcontentloaded" });
  const section = page.locator("#inference-budget");
  await section.waitFor();

  // Default state: Budget 2 (2 inferences, segment 19 newly evaluated).
  assert.equal(await section.locator("[data-selected-budget]").getAttribute("data-selected-budget"), "2");
  assert.equal(
    await section.locator('[data-segment="18"]').getAttribute("data-disposition"),
    "inferred",
  );
  assert.equal(
    await section.locator('[data-segment="19"]').getAttribute("data-disposition"),
    "newly_inferred",
  );
  assert.equal(await section.locator('[data-banner="budget-skipped"]').count(), 0);

  // Both evaluated frame JPEGs load cleanly at 640x360.
  for (const src of ["/watch/inference-budget/frame-18.jpg", "/watch/inference-budget/frame-19.jpg"]) {
    const img = section.locator(`img[src="${src}"]`);
    await img.waitFor();
    const dims = await img.evaluate((el) => ({ complete: el.complete, w: el.naturalWidth, h: el.naturalHeight }));
    assert.ok(dims.complete && dims.w === 640 && dims.h === 360, `unexpected dims for ${src}: ${JSON.stringify(dims)}`);
  }

  // Switch to Budget 1 -> segment 19 becomes budget_skipped with ERR-DETECTOR-CASCADE-BUDGET-001.
  await section.getByRole("button", { name: /Budget 1: 1 inference/ }).click();
  assert.equal(await section.locator("[data-selected-budget]").getAttribute("data-selected-budget"), "1");
  assert.equal(
    await section.locator('[data-segment="19"]').getAttribute("data-disposition"),
    "budget_skipped",
  );
  await section.locator('[data-banner="budget-skipped"]').waitFor();
  assert.ok(await section.getByText(/ERR-DETECTOR-CASCADE-BUDGET-001/).first().isVisible());

  // Switch back to Budget 2.
  await section.getByRole("button", { name: /Budget 2: 2 inferences/ }).click();
  assert.equal(await section.locator("[data-selected-budget]").getAttribute("data-selected-budget"), "2");

  // Verify every linked native watch report and receipt returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/inference-budget/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 8, `expected >= 8 receipt links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Mobile 320px width must have zero sideways overflow.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "inference-budget section overflows horizontally at 320px",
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
    await checkInferenceBudget(browser, url);
    console.log(
      "ok  Inference budget exhibit compares charged MACs, newly evaluated segment, and native YOLOX-Nano watch reports.",
    );
  } finally {
    await browser.close();
  }
}

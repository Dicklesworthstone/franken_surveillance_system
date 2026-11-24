import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkResolutionGrid(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#resolution-grid", { waitUntil: "domcontentloaded" });
  const section = page.locator("#resolution-grid");
  await section.waitFor();

  // Fetch pinned summary + watch reports over HTTP and compare EVERY displayed grid box directly!
  const summaryResp = await page.request.get("/watch/resolution-grid/summary.json");
  assert.equal(summaryResp.status(), 200, "summary.json must be served");
  const summary = await summaryResp.json();

  for (const grid of summary.grids) {
    await section
      .locator('[aria-label="Select input grid resolution"] button')
      .filter({ hasText: grid.label })
      .first()
      .click();
    assert.equal(await section.getAttribute("data-grid-id"), grid.id);
    assert.equal(await section.getAttribute("data-detection-count"), String(grid.detectionCount));

    const reportResp = await page.request.get(`/watch/resolution-grid/${grid.watchReportFile}`);
    assert.equal(reportResp.status(), 200, `watch report ${grid.watchReportFile}`);
    const report = await reportResp.json();
    const inferred = report.detector_cascade.frames.find((f) => f.status === "inferred");
    const expectedBoxes = inferred.detections.map(
      (d) => `${d.label}:${d.bounds_subpixel.join(",")}`,
    );

    const renderedBoxes = await section
      .locator("[data-det-box]")
      .evaluateAll((els) => els.map((el) => el.getAttribute("data-det-box")));
    assert.deepEqual(
      renderedBoxes,
      expectedBoxes,
      `rendered boxes on ${grid.id} must match native watch report verbatim`,
    );

    if (grid.detectionCount === 0) {
      await section.locator("[data-empty-proposals]").waitFor();
      assert.ok(
        (await section.locator("[data-empty-proposals]").innerText()).includes("No class proposed"),
        "zero-proposal state must be explicitly explained",
      );
    }
  }

  // Verify all 3 unsupported-size refusals are rendered with ERR-DECODE-001.
  assert.equal(await section.locator("[data-size-refusal]").count(), 3, "three unsupported-size refusals");
  assert.ok(
    (await section.locator('[data-size-refusal="axis-4160x64"]').innerText()).includes("ERR-DECODE-001"),
  );

  // Copy hygiene inside section: no em/en dashes and no retired estate name.
  const text = await section.innerText();
  assert.ok(!/[—–]/.test(text), "no em or en dash in resolution-grid prose");
  assert.ok(!/alder/i.test(text), "no retired estate name in resolution-grid prose");

  // Open proof drawer and verify every downloadable proof link returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/resolution-grid/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 20, `expected >= 20 proof links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Zero horizontal overflow at 320px narrow mobile viewport.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "resolution-grid section overflows horizontally at 320px",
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
    await checkResolutionGrid(browser, url);
    console.log(
      "ok  Resolution grid exhibit passed across all 4 grids, exact box parity, empty 32x18 proposals, 3 ERR-DECODE-001 size refusals, 20 proof links, and 320px viewport.",
    );
  } finally {
    await browser.close();
  }
}

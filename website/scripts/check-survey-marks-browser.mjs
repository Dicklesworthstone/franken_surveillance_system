import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkSurveyMarks(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#survey-marks", { waitUntil: "domcontentloaded" });
  const section = page.locator("#survey-marks");
  await section.waitFor();
  const map = section.locator('svg[aria-label^="Metric twin ground plane"]');
  await map.scrollIntoViewIfNeeded();
  await map.locator("image").waitFor({ state: "attached" });
  await page.waitForFunction(() =>
    performance.getEntriesByType("resource").some((entry) => entry.name.endsWith("/twin/front_lit.jpg")),
  );

  // Default state: M1 selected, Compare both mode, Focus on marks view, 4 fixture points rendered.
  assert.equal(await section.getAttribute("data-mark-id"), "walk-inner");
  assert.equal(await section.getAttribute("data-generation-mode"), "compare");
  assert.equal(await section.getAttribute("data-twin-view"), "focus");
  assert.equal(await section.locator("[data-mark-row]").count(), 4, "four survey mark rows");
  assert.equal(await section.locator("[data-twin-mark]").count(), 4, "four survey marks on metric twin");
  assert.equal(await section.locator("[data-generation-card]").count(), 2, "two retained generations");

  const baseMm = Number(await section.getAttribute("data-residual-baseline-mm"));
  const pertMm = Number(await section.getAttribute("data-residual-perturbed-mm"));
  assert.ok(baseMm < 1.0, `baseline residual expected < 1 mm, got ${baseMm}`);
  assert.ok(pertMm > 250.0, `perturbed residual expected > 250 mm, got ${pertMm}`);

  // Cycle through all 4 fixture points and confirm each updates residuals cleanly.
  for (const [id, code] of [
    ["walk-bend", "M2"],
    ["west-apron", "M3"],
    ["east-lawn", "M4"],
    ["walk-inner", "M1"],
  ]) {
    await section.getByRole("button", { name: new RegExp(`^${code}\\b`) }).click();
    assert.equal(await section.getAttribute("data-mark-id"), id);
    const b = Number(await section.getAttribute("data-residual-baseline-mm"));
    const p = Number(await section.getAttribute("data-residual-perturbed-mm"));
    assert.ok(b < 1.0 && p > 250.0, `${id} residuals out of expected range: base=${b}, pert=${p}`);
  }

  // Toggle between Baseline (gen 1), Perturbed (gen 2), and Compare both.
  await section.getByRole("button", { name: "Baseline (gen 1)" }).click();
  assert.equal(await section.getAttribute("data-generation-mode"), "baseline");
  assert.ok((await section.locator("[data-mode-banner]").innerText()).includes("BASELINE GEN 1"));

  await section.getByRole("button", { name: "Perturbed (gen 2)" }).click();
  assert.equal(await section.getAttribute("data-generation-mode"), "perturbed");
  assert.ok((await section.locator("[data-mode-banner]").innerText()).includes("PERTURBED GEN 2"));

  await section.getByRole("button", { name: "Compare both" }).click();
  assert.equal(await section.getAttribute("data-generation-mode"), "compare");

  // Toggle twin framing between Focus on marks and Show cameras.
  await section.getByRole("button", { name: "Show cameras" }).click();
  assert.equal(await section.getAttribute("data-twin-view"), "full");
  await section.getByRole("button", { name: "Focus on marks" }).click();
  assert.equal(await section.getAttribute("data-twin-view"), "focus");

  // Copy hygiene inside section: no em/en dashes and no retired estate name.
  const sectionText = await section.innerText();
  assert.ok(!/[—–]/.test(sectionText), "no em or en dash in survey-marks prose");
  assert.ok(!/alder/i.test(sectionText), "no retired estate name in survey-marks prose");

  // Open proof drawer and verify every downloadable proof link returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/survey-marks/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 12, `expected >= 12 proof links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Zero horizontal overflow at 320px narrow mobile viewport.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "survey-marks section overflows horizontally at 320px",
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
    await checkSurveyMarks(browser, url);
    console.log(
      "ok  Survey marks calibration exhibit passed across 4 fixture points, baseline vs perturbed generations, 12 proof links, and 320px viewport.",
    );
  } finally {
    await browser.close();
  }
}

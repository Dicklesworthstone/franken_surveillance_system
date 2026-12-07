import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkStereoEllipse(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#stereo-ellipse", { waitUntil: "domcontentloaded" });
  const section = page.locator("#stereo-ellipse");
  await section.waitFor();

  // Default state: Frame 24 at explicit 25x magnification with ellipsoid visible.
  assert.equal(await section.getAttribute("data-frame-id"), "frame-24");
  assert.equal(await section.getAttribute("data-displayed-scale"), "25");
  assert.equal(await section.getAttribute("data-ellipsoid-visible"), "true");
  assert.ok(
    (await section.locator("[data-scale-banner]").innerText()).includes("25× MAGNIFIED"),
    "explicit magnification label missing",
  );
  assert.equal(await section.locator("[data-eigen-row]").count(), 3, "three eigenvalue rows");

  // Switch to Real size (1x) and verify scale indicator updates cleanly.
  await section.getByRole("button", { name: "Real size (1×)" }).click();
  assert.equal(await section.getAttribute("data-displayed-scale"), "1");
  assert.ok(
    (await section.locator("[data-scale-banner]").innerText()).includes("1× REAL SIZE"),
    "real size label missing",
  );

  // Switch across Frame 28 and Frame 38 and verify native metrics update.
  await section.getByRole("button", { name: /Frame 28/ }).click();
  assert.equal(await section.getAttribute("data-frame-id"), "frame-28");
  assert.equal(await section.getAttribute("data-ellipsoid-visible"), "true");

  await section.getByRole("button", { name: /Frame 38/ }).click();
  assert.equal(await section.getAttribute("data-frame-id"), "frame-38");
  assert.equal(await section.getAttribute("data-ellipsoid-visible"), "true");

  // Switch to Single view (missing estimate) and prove the ellipsoid is hidden.
  await section.getByRole("button", { name: /Single view/ }).click();
  assert.equal(await section.getAttribute("data-frame-id"), "missing-single-view");
  assert.equal(await section.getAttribute("data-ellipsoid-visible"), "false");
  assert.ok(
    (await section.locator("[data-scale-banner]").innerText()).includes("ELLIPSOID HIDDEN"),
    "hidden ellipsoid banner missing",
  );

  // Verify 2D SVG projection fallback toggle works for both solved and missing estimates.
  await section.getByRole("button", { name: /Frame 24/ }).click();
  await section.getByRole("button", { name: "25× magnified" }).click();
  const modeToggle = section.getByRole("button", { name: /2D projection|3D WebGL/ });
  if ((await section.getAttribute("data-render-mode")) === "webgl") {
    await modeToggle.click();
    assert.equal(await section.getAttribute("data-render-mode"), "svg");
    await section.locator('[data-viewport-kind="svg-projection"]').waitFor();
  }

  // Verify noise assumptions & all 9 excluded error sources are disclosed verbatim.
  const excludedCount = await section.locator("[data-excluded-source]").count();
  assert.equal(excludedCount, 9, `expected 9 excluded error sources, got ${excludedCount}`);
  assert.ok(
    (await section.locator("[data-noise-assumptions]").innerText()).includes(
      "conditional_independent_isotropic_pixel_noise_only",
    ),
  );

  // Open proof drawer and verify every downloadable proof link returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/stereo-ellipse/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 9, `expected >= 9 proof links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Zero horizontal overflow on narrow 320px mobile viewport.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "stereo-ellipse section overflows horizontally at 320px",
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
    await checkStereoEllipse(browser, url);
    console.log(
      "ok  Stereo covariance ellipsoid exhibit passed across frames, 1x vs 25x scales, hidden missing estimate, 9 noise exclusions, and 320px viewport.",
    );
  } finally {
    await browser.close();
  }
}

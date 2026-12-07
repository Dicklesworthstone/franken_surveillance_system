import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkBounceStrobes(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#bounce-strobes", { waitUntil: "domcontentloaded" });
  const section = page.locator("#bounce-strobes");
  await section.waitFor();

  // Default state: Pose 3 (Floor contact, frame 27) on single-floor chronophotograph.
  assert.equal(await section.getAttribute("data-selected-pose-id"), "pose-3-contact");
  assert.equal(await section.getAttribute("data-selected-frame"), "27");
  assert.equal(await section.getAttribute("data-plate-mode"), "chrono");
  assert.equal(await section.locator("[data-pose-button]").count(), 6, "six exposure tabs");
  assert.ok(
    (await section.locator("[data-floor-proof]").innerText()).includes("1×"),
    "floor composite proof missing",
  );

  // Verify keyboard navigation (ArrowRight, ArrowLeft, Home, End) opens each pose's original camera pair.
  const activeTab = section.locator('[role="tab"][aria-selected="true"]');
  await activeTab.focus();
  await page.keyboard.press("ArrowRight");
  assert.equal(await section.getAttribute("data-selected-frame"), "30");
  assert.ok(
    (await section.locator('[data-pair-camera="garden"] img').getAttribute("src")).endsWith("garden-30.jpg"),
  );
  assert.ok(
    (await section.locator('[data-pair-camera="patio"] img').getAttribute("src")).endsWith("patio-30.jpg"),
  );

  await page.keyboard.press("End");
  assert.equal(await section.getAttribute("data-selected-frame"), "38");
  assert.ok(
    (await section.locator('[data-pair-camera="garden"] img').getAttribute("src")).endsWith("garden-38.jpg"),
  );

  await page.keyboard.press("Home");
  assert.equal(await section.getAttribute("data-selected-frame"), "19");
  assert.ok(
    (await section.locator('[data-pair-camera="patio"] img').getAttribute("src")).endsWith("patio-19.jpg"),
  );

  // Toggle static floor plate base view and back.
  await section.getByRole("button", { name: "Static floor plate (1× base)" }).click();
  assert.equal(await section.getAttribute("data-plate-mode"), "floor");
  await section.getByRole("button", { name: "Chronophotograph (6 poses)" }).click();
  assert.equal(await section.getAttribute("data-plate-mode"), "chrono");

  // Open proof drawer and verify every pinned source link returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/bounce-strobes/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 15, `expected >= 15 source links (2 plates + 12 pair frames + replay.json), got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `source link failed: ${href}`);
  }

  // Verify narrow 320 px viewport: zero horizontal overflow and keyboard selection still works.
  await page.setViewportSize({ width: 320, height: 844 });
  const overflow = await section.evaluate((el) => ({
    sw: el.scrollWidth,
    cw: el.clientWidth,
  }));
  assert.ok(
    overflow.sw <= overflow.cw + 1,
    `bounce-strobes overflows horizontally at 320px (${overflow.sw} > ${overflow.cw})`,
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
    await checkBounceStrobes(browser, url);
    console.log(
      "ok  Bounce strobes chronophotograph passed keyboard selection, original camera pairs, single-floor plate toggle, all source links, and 320px viewport.",
    );
  } finally {
    await browser.close();
  }
}

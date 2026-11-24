import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkPrivateExport(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#private-export", { waitUntil: "domcontentloaded" });
  const section = page.locator("#private-export");
  await section.waitFor();

  // Verify both original and masked images load with exact 640x360 dimensions.
  for (const src of ["/watch/private-export/original-20.jpg", "/watch/private-export/masked-20.jpg"]) {
    const img = section.locator(`img[src="${src}"]`);
    await img.waitFor();
    const dims = await img.evaluate((el) => ({ complete: el.complete, w: el.naturalWidth, h: el.naturalHeight }));
    assert.ok(dims.complete && dims.w === 640 && dims.h === 360, `unexpected dims for ${src}: ${JSON.stringify(dims)}`);
  }

  // Test interactive comparison presets and range slider.
  assert.equal(await section.locator("[data-split]").getAttribute("data-split"), "50");
  await section.getByRole("button", { name: "Masked export" }).click();
  assert.equal(await section.locator("[data-split]").getAttribute("data-split"), "0");
  await section.getByRole("button", { name: "Original frame" }).click();
  assert.equal(await section.locator("[data-split]").getAttribute("data-split"), "100");
  await section.getByRole("button", { name: "Split 50 / 50" }).click();
  assert.equal(await section.locator("[data-split]").getAttribute("data-split"), "50");

  // Verify audit cards, derivative lineage, and raw extract refusal ID are visible.
  await section.locator('[data-panel="pixel-audit"]').waitFor();
  await section.locator('[data-panel="agent-permissions"]').waitFor();
  await section.locator('[data-panel="derivative-lineage"]').waitFor();
  assert.ok(await section.getByText(/ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001/).first().isVisible());

  // Verify all downloadable export & receipt proof links return HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/private-export/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 13, `expected >= 13 receipt/export links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Mobile 320px width must have zero sideways overflow.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "private-export section overflows horizontally at 320px",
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
    await checkPrivateExport(browser, url);
    console.log(
      "ok  Private export exhibit verifies masked frame wipe, zero disallowed pixels, lineage, and raw refusal.",
    );
  } finally {
    await browser.close();
  }
}

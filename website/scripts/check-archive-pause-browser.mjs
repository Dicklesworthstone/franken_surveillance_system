import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkArchivePause(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#archive-pause", { waitUntil: "domcontentloaded" });
  const section = page.locator("#archive-pause");
  await section.waitFor();

  // Default state: Step 2 (paused after 1st child object): old root readable, new root refused, 1 unreferenced.
  assert.equal(await section.getAttribute("data-stage-id"), "paused");
  assert.equal(await section.getAttribute("data-doctor-verdict"), "attention_required");
  assert.equal(await section.getAttribute("data-visible-roots"), "1");
  assert.equal(await section.getAttribute("data-unreferenced-objects"), "1");
  assert.equal(await section.getAttribute("data-old-root-readable"), "true");
  assert.equal(await section.getAttribute("data-new-root-readable"), "false");

  // Resume publication -> Step 3: healthy, 2 visible roots, 0 unreferenced, both roots readable.
  await section.getByRole("button", { name: "Resume publication" }).click();
  assert.equal(await section.getAttribute("data-stage-id"), "resumed");
  assert.equal(await section.getAttribute("data-doctor-verdict"), "healthy");
  assert.equal(await section.getAttribute("data-visible-roots"), "2");
  assert.equal(await section.getAttribute("data-unreferenced-objects"), "0");
  assert.equal(await section.getAttribute("data-old-root-readable"), "true");
  assert.equal(await section.getAttribute("data-new-root-readable"), "true");

  // Test duplicate retry -> Step 4: idempotent, still 2 visible roots, healthy.
  await section.getByRole("button", { name: "Test duplicate retry" }).click();
  assert.equal(await section.getAttribute("data-stage-id"), "retried");
  assert.equal(await section.getAttribute("data-doctor-verdict"), "healthy");
  assert.equal(await section.getAttribute("data-visible-roots"), "2");
  assert.ok((await section.locator('[data-probe="root2"]').innerText()).includes("idempotent_existing"));

  // Step 1 (baseline) button works cleanly too.
  await section.getByRole("button", { name: "1. Root 1 committed" }).click();
  assert.equal(await section.getAttribute("data-stage-id"), "baseline");
  assert.equal(await section.getAttribute("data-doctor-verdict"), "healthy");
  assert.equal(await section.getAttribute("data-visible-roots"), "1");

  // Verify crash-matrix rows rendered.
  assert.ok((await section.locator("[data-cut-point]").count()) >= 6, "six crash-matrix publish/cancel rows");

  // Copy hygiene inside section: no em/en dashes and no retired estate name.
  const text = await section.innerText();
  assert.ok(!/[—–]/.test(text), "no em or en dash in archive-pause prose");
  assert.ok(!/alder/i.test(text), "no retired estate name in archive-pause prose");

  // Open proof drawer and verify every downloadable proof link returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/archive-pause/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 15, `expected >= 15 proof links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Zero horizontal overflow at 320px narrow mobile viewport.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "archive-pause section overflows horizontally at 320px",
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
    await checkArchivePause(browser, url);
    console.log(
      "ok  Archive pause exhibit passed across all 4 stages, mid-write old-root verification, idempotent retry, 15 proof links, and 320px viewport.",
    );
  } finally {
    await browser.close();
  }
}

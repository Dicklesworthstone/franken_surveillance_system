import assert from "node:assert/strict";
import { readFile } from "node:fs/promises";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

// Subscribe before navigation. A second GET could return the correct JPEG
// even though the first response showed the operator a different image.
export function observeEvidenceStills(page) {
  const images = [];
  page.on("response", (response) => {
    if (response.request().resourceType() === "image") images.push(response);
  });
  return async function checkEvidenceStill(section, src) {
    // The reserved layout is visible before a lazy image has loaded.
    const image = section.locator(`img[src="${src}"]`);
    await image.waitFor();
    await image.scrollIntoViewIfNeeded();
    const handle = await image.elementHandle();
    await page.waitForFunction((el) => el.complete, handle, { timeout: 15_000 });
    const dimensions = await handle.evaluate(async (el) => {
      await el.decode();
      return { url: el.currentSrc, width: el.naturalWidth, height: el.naturalHeight, attached: el.isConnected };
    });
    const url = new URL(src, page.url()).href;
    assert.deepEqual(dimensions, { url, width: 640, height: 360, attached: true });

    const served = images.filter((response) => response.url() === url);
    assert.ok(served.length, `no browser image response for ${src}`);
    const expected = await readFile(new URL(`../public${src}`, import.meta.url));
    for (const response of served) {
      assert.equal(response.status(), 200, src);
      assert.match(response.headers()["content-type"] ?? "", /^image\/jpeg(?:;|$)/i, src);
      assert.ok((await response.body()).equals(expected), `served still differs from ${src}`);
    }
  };
}

export async function checkEvidenceRead(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const checkEvidenceStill = observeEvidenceStills(page);
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#evidence-read", { waitUntil: "domcontentloaded" });
  const section = page.locator("#evidence-read");
  await section.waitFor();

  // Default state: tight budget (10,000 tokens / 64 KiB) with Full receipt (H1) refused.
  assert.equal(await section.locator("[data-budget]").getAttribute("data-budget"), "tight");
  assert.equal(
    await section.locator('[data-read-card="summary"]').getAttribute("data-read-status"),
    "admitted",
  );
  assert.equal(
    await section.locator('[data-read-card="frame"]').getAttribute("data-read-status"),
    "refused",
  );
  assert.equal(
    await section.locator('[data-read-card="receipt"]').getAttribute("data-read-status"),
    "refused",
  );
  await section.locator('[data-refusal="h1-tokens"]').waitFor();
  assert.ok(await section.getByText(/ERR-AUTH-DENIED-001/).first().isVisible());

  // Pick camera frame under tight budget -> refused at 64 KiB cap.
  await section.locator('[data-read-card="frame"]').click();
  await section.locator('[data-refusal="frame-bytes"]').waitFor();
  assert.ok(await section.getByText(/writes 0 bytes/).isVisible());

  // Pick summary under tight budget -> admitted.
  await section.locator('[data-read-card="summary"]').click();
  assert.equal(
    await section.locator("[data-stage-read]").getAttribute("data-stage-admitted"),
    "true",
  );

  // Switch to sufficient budget -> all three reads admitted, real native frame JPEG loads!
  await section.getByRole("button", { name: /Sufficient budget/ }).click();
  assert.equal(await section.locator("[data-budget]").getAttribute("data-budget"), "sufficient");
  for (const id of ["summary", "frame", "receipt"]) {
    assert.equal(
      await section.locator(`[data-read-card="${id}"]`).getAttribute("data-read-status"),
      "admitted",
      `${id} must be admitted in sufficient budget`,
    );
  }
  await section.locator('[data-read-card="frame"]').click();
  await checkEvidenceStill(section, "/watch/evidence-read/frame-20.jpg");

  // Inspect H1 full synopsis under sufficient budget.
  await section.locator('[data-read-card="receipt"]').click();
  assert.equal(
    await section.locator("[data-stage-read]").getAttribute("data-stage-admitted"),
    "true",
  );

  // Verify every linked native receipt returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/evidence-read/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 13, `expected >= 13 receipt links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Mobile 320px width must have zero sideways overflow.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "evidence-read section overflows horizontally at 320px",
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
    await checkEvidenceRead(browser, url);
    console.log(
      "ok  Evidence read exhibit compares charged vs delivered bytes across sufficient and exhausted budgets.",
    );
  } finally {
    await browser.close();
  }
}

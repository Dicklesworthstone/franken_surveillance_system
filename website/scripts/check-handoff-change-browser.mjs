import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkHandoffChange(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#handoff-change", { waitUntil: "domcontentloaded" });
  const section = page.locator("#handoff-change");
  await section.waitFor();

  // Default view shows only changed fields plus the usable vs invalidated split.
  const diffPanel = section.locator('[data-panel="changed-fields"]');
  await diffPanel.waitFor();
  const changedCount = await diffPanel.locator("[data-changed-field]").count();
  assert.ok(changedCount >= 6, `expected >= 6 changed fields, got ${changedCount}`);
  assert.ok(
    (await section.locator('[data-column="usable"] li').count()) >= 4,
    "preserved items listed",
  );
  const invItems = section.locator('[data-column="invalidated"] li');
  assert.ok((await invItems.count()) >= 6, "native invalidations listed");
  assert.equal(
    await section.locator('[data-invalidation-id="assumption:anchor-current"]').count(),
    1,
    "assumption:anchor-current invalidation rendered",
  );
  assert.equal(
    await section.locator('[data-invalidation-id="claim:deployment:imports"]').count(),
    1,
    "claim:deployment:imports change rendered",
  );

  // Switch to Agent 1 (anchor 3, unchanged) and verify zero invalidations shown.
  await section.getByRole("button", { name: /Agent 1: anchor 3/ }).click();
  const beforePanel = section.locator('[data-panel="agent-before"]');
  await beforePanel.waitFor();
  assert.ok(await beforePanel.getByText("No rebase needed").isVisible());

  // Switch to Agent 2 (anchor 6, changed) and verify warning + rebase shown.
  await section.getByRole("button", { name: /Agent 2: anchor 6/ }).click();
  const afterPanel = section.locator('[data-panel="agent-after"]');
  await afterPanel.waitFor();
  assert.ok(await afterPanel.getByText("Rebased once onto head").isVisible());
  assert.ok(await afterPanel.getByText(/Native resume warning:/).isVisible());

  // Switch back to changed fields and verify all downloadable receipt proof links return HTTP 200.
  await section.getByRole("button", { name: "Changed fields only" }).click();
  await diffPanel.waitFor();
  const details = section.locator("details");
  await details.locator("summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/handoff-change/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 10, `expected >= 10 receipt links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Mobile 320px width must have zero sideways overflow.
  await page.setViewportSize({ width: 320, height: 844 });
  assert.ok(
    await section.evaluate((el) => el.scrollWidth <= el.clientWidth + 1),
    "handoff-change section overflows horizontally at 320px",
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
    await checkHandoffChange(browser, url);
    console.log("ok  Handoff change exhibit renders changed fields, invalidations, and valid proof links across viewports.");
  } finally {
    await browser.close();
  }
}

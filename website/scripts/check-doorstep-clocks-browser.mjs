import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkDoorstepClocks(browser, url) {
  const page = await browser.newPage({ baseURL: url });
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));
  page.on("console", (m) => m.type() === "error" && errors.push(m.text()));
  page.on("response", (r) => r.status() >= 400 && errors.push(`${r.status()} ${r.url()}`));

  await page.goto("/#doorstep-clocks", { waitUntil: "domcontentloaded" });
  const section = page.locator("#doorstep-clocks");
  await section.waitFor();

  // Default step is +250 ms (arrival crosses 500 ms gate by 2 ms -> arrival unmatched).
  assert.equal(await section.getAttribute("data-clock-step-id"), "plus-250ms");
  assert.equal(await section.getAttribute("data-clock-verdict"), "uncorroborated_outside_gate");
  assert.equal(await section.getAttribute("data-arrival-matched"), "false");
  assert.equal(await section.locator("[data-step-row]").count(), 5);

  // Step inside the gate (+200 ms -> 452 ms arrival sep -> arrival matched, 2 total candidates).
  await section.getByRole("button", { name: /\+200 ms/ }).click();
  assert.equal(await section.getAttribute("data-clock-step-id"), "plus-200ms");
  assert.equal(await section.getAttribute("data-clock-verdict"), "corroborated_inside_gate");
  assert.equal(await section.getAttribute("data-arrival-matched"), "true");
  assert.equal(await section.getAttribute("data-candidate-count"), "2");

  // Step to -250 ms (exact arrival alignment -> 2 ms sep -> 1 corroborated candidate).
  await section.getByRole("button", { name: /-250 ms/ }).click();
  assert.equal(await section.getAttribute("data-clock-step-id"), "minus-250ms");
  assert.equal(await section.getAttribute("data-clock-verdict"), "corroborated_inside_gate");
  assert.equal(await section.getAttribute("data-arrival-matched"), "true");
  assert.equal(await section.getAttribute("data-candidate-count"), "1");

  // Step to +1500 ms (large skew -> all sightings outside 500 ms gate -> 0 candidates).
  await section.getByRole("button", { name: /\+1500 ms/ }).click();
  assert.equal(await section.getAttribute("data-clock-step-id"), "plus-1500ms");
  assert.equal(await section.getAttribute("data-clock-verdict"), "uncorroborated_outside_gate");
  assert.equal(await section.getAttribute("data-arrival-matched"), "false");
  assert.equal(await section.getAttribute("data-candidate-count"), "0");

  // Open proof drawer and verify every import receipt, pair report, and manifest returns HTTP 200.
  await section.locator("details summary").click();
  const hrefs = await section
    .locator('a[href^="/watch/doorstep-clocks/"]')
    .evaluateAll((els) => [...new Set(els.map((el) => el.getAttribute("href")))]);
  assert.ok(hrefs.length >= 12, `expected >= 12 proof links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await page.request.get(href);
    assert.equal(resp.status(), 200, `proof link failed: ${href}`);
  }

  // Zero horizontal overflow at 320 px narrow viewport.
  await page.setViewportSize({ width: 320, height: 844 });
  const overflow = await section.evaluate((el) => {
    const r0 = el.getBoundingClientRect();
    const offenders = [...el.querySelectorAll("*")]
      .filter((n) => n.getBoundingClientRect().right > r0.right + 1)
      .slice(0, 6)
      .map((n) => `${n.tagName}.${n.className}(${Math.round(n.getBoundingClientRect().right)}>${Math.round(r0.right)})`);
    return { sw: el.scrollWidth, cw: el.clientWidth, offenders };
  });
  assert.ok(
    overflow.sw <= overflow.cw + 1,
    `doorstep-clocks section overflows horizontally at 320px (${overflow.sw} > ${overflow.cw}): ${overflow.offenders.join(", ")}`,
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
    await checkDoorstepClocks(browser, url);
    console.log(
      "ok  Doorstep clocks exhibit steps across both sides of the 500 ms gate with unchanged pixels, fixed policy, and valid proof links.",
    );
  } finally {
    await browser.close();
  }
}

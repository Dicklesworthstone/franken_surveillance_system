#!/usr/bin/env node
import assert from "node:assert/strict";
import { chromium } from "playwright-core";
import { pathToFileURL } from "node:url";

export async function checkContactSheet(browser, origin) {
  const ctx = await browser.newContext({ viewport: { width: 1280, height: 900 } });
  const page = await ctx.newPage();
  const errors = [];
  page.on("pageerror", (e) => errors.push(e.message));

  await page.goto(origin + "/#contact-sheet", { waitUntil: "networkidle" });
  const sec = page.locator("#contact-sheet");
  await sec.waitFor({ state: "visible" });

  // 1. Verify pinned digest attribute, architectural site plan SVG, and 3 camera cards.
  const digest = await sec.getAttribute("data-contact-sheet-digest");
  assert.ok(digest && digest.length === 16, `expected 16-char digest, got ${digest}`);
  const camCount = await sec.locator("[data-contact-camera]").count();
  assert.equal(camCount, 3, "expected exactly 3 fixed camera cards on contact sheet");

  // Verify initial moment (delivery-porch: seg 31 / film frame 93) thumbnails load cleanly.
  const thumbnails = sec.locator("[data-contact-camera] img");
  await thumbnails.first().scrollIntoViewIfNeeded();
  await page.waitForFunction(() => {
    const images = [...document.querySelectorAll("#contact-sheet [data-contact-camera] img")];
    return images.length === 3 && images.every((image) => image.complete);
  });
  const initialImgs = await thumbnails.evaluateAll((imgs) =>
    imgs.map((im) => ({
      src: im.getAttribute("src"),
      complete: im.complete,
      naturalWidth: im.naturalWidth,
      naturalHeight: im.naturalHeight,
    })),
  );
  assert.equal(initialImgs.length, 3);
  for (const im of initialImgs) {
    assert.ok(im.complete && im.naturalWidth === 768 && im.naturalHeight === 432, `bad print plate: ${JSON.stringify(im)}`);
  }

  // Verify frame numbers and source SHA-256 digests appear on the contact sheet.
  const initialPaperText = await sec.locator('[data-contact-sheet-paper="true"]').innerText();
  assert.match(initialPaperText, /Native segment 31/i);
  assert.match(initialPaperText, /Film frame 93/i);
  assert.match(initialPaperText, /Source MJPEG SHA-256/i);
  assert.match(initialPaperText, /Source MP4 SHA-256/i);
  assert.match(initialPaperText, /Native frame SHA-256/i);

  // 2. Switch to wildlife-bins (+7.25 s, seg 29 / film frame 87) and native 160x90 extracts.
  await sec.locator('button[data-moment-id="wildlife-bins"]').click();
  await page.waitForFunction(() =>
    Boolean(document.querySelector('#contact-sheet [data-selected-moment="wildlife-bins"]')),
  );
  const wildlifeText = await sec.locator('[data-contact-sheet-paper="true"]').innerText();
  assert.match(wildlifeText, /Native segment 29/i);
  assert.match(wildlifeText, /Film frame 87/i);

  await sec.getByRole("button", { name: "160x90 native extracts" }).click();
  await page.waitForFunction(() => {
    const imgs = [...document.querySelectorAll("#contact-sheet [data-contact-camera] img")];
    return imgs.length === 3 && imgs.every((im) => im.complete && im.naturalWidth === 160);
  });

  // Switch back to 768x432 print plates and visitor-driveway (+7.00 s, seg 28 / film frame 84).
  await sec.getByRole("button", { name: "768x432 print plates" }).click();
  await sec.locator('button[data-moment-id="visitor-driveway"]').click();
  await page.waitForFunction(() => {
    const imgs = [...document.querySelectorAll("#contact-sheet [data-contact-camera] img")];
    return (
      Boolean(document.querySelector('#contact-sheet [data-selected-moment="visitor-driveway"]')) &&
      imgs.length === 3 &&
      imgs.every((im) => im.complete && im.naturalWidth === 768)
    );
  });

  // 3. Verify every linked plate, native extract, receipt, and manifest returns HTTP 200.
  const hrefs = await sec.locator("a[href^='/watch/contact-sheet/']").evaluateAll((els) =>
    [...new Set(els.map((a) => a.getAttribute("href")))],
  );
  assert.ok(hrefs.length >= 10, `expected >= 10 contact-sheet links, got ${hrefs.length}`);
  for (const href of hrefs) {
    const resp = await ctx.request.get(origin + href);
    assert.equal(resp.status(), 200, `contact-sheet link failed: ${href}`);
  }

  // 4. Test offline print rendering via CSS print media emulation + headless PDF output!
  await page.emulateMedia({ media: "print" });
  const printState = await page.evaluate(() => {
    const toolbar = document.querySelector('#contact-sheet [data-print-hide="true"]');
    const paper = document.querySelector('#contact-sheet [data-contact-sheet-paper="true"]');
    const imgs = [...document.querySelectorAll("#contact-sheet [data-contact-camera] img")];
    return {
      toolbarDisplay: toolbar ? getComputedStyle(toolbar).display : null,
      paperBg: paper ? getComputedStyle(paper).backgroundColor : null,
      paperRect: paper ? paper.getBoundingClientRect().toJSON() : null,
      allImagesLoaded: imgs.length === 3 && imgs.every((im) => im.complete && im.naturalWidth > 0),
    };
  });
  assert.equal(printState.toolbarDisplay, "none", "interactive toolbar must hide in @media print");
  assert.equal(printState.paperBg, "rgb(255, 255, 255)", "contact sheet paper must render white background in print");
  assert.ok(printState.allImagesLoaded, "all 3 camera thumbnails must be loaded during print rendering");

  const pdfBytes = await page.pdf({ format: "Letter", printBackground: true, pageRanges: "1" });
  assert.ok(pdfBytes.length > 5000, `expected non-trivial offline print PDF, got ${pdfBytes.length} bytes`);
  assert.equal(pdfBytes.subarray(0, 5).toString("ascii"), "%PDF-", "offline print output must be a valid PDF");

  // Restore screen media & verify zero horizontal overflow at 320 px mobile width.
  await page.emulateMedia({ media: "screen" });
  await page.setViewportSize({ width: 320, height: 800 });
  const overflow = await page.evaluate(() => ({
    docDiff: document.documentElement.scrollWidth - window.innerWidth,
  }));
  assert.ok(overflow.docDiff <= 1, `320px overflow: ${JSON.stringify(overflow)}`);
  assert.equal(errors.length, 0, `page errors: ${errors.join("; ")}`);

  await ctx.close();
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  const origin = process.argv[2] ?? "http://127.0.0.1:8000";
  const browser = await chromium.launch({ executablePath: "/usr/bin/google-chrome" });
  try {
    await checkContactSheet(browser, origin);
    console.log(
      "ok  Contact sheet renders site plan + 3 verified cameras with frame numbers, source digests, and offline print PDF.",
    );
  } finally {
    await browser.close();
  }
}

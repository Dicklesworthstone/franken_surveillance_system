#!/usr/bin/env node
import { join } from "node:path";
import { readContactSheet } from "../lib/watch/contact-sheet.mjs";

const dir = process.argv[2] ?? join(process.cwd(), "public/watch/contact-sheet");
const evidenceDir = process.argv[3] ?? join(process.cwd(), "public/evidence");
const filmsDir = process.argv[4] ?? join(process.cwd(), "public/films");

const sheet = readContactSheet(dir, evidenceDir, filmsDir);
const plateCount = sheet.moments.reduce((n, m) => n + m.cameras.length, 0);
const maxMae = Math.max(...sheet.moments.flatMap((m) => m.cameras.map((c) => c.sourceCheckLumaMae)));

console.log(
  `Verified contact-sheet exhibit (${sheet.site}): ` +
    `${sheet.moments.length} moments x 3 cameras = ${plateCount} verified plates, ` +
    `max print-vs-native MAE=${maxMae.toFixed(3)}, digest=${sheet.digest}`,
);

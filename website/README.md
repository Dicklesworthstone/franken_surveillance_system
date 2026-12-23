# Franken Surveillance website

One page at [franken-surveillance.com](https://franken-surveillance.com/). It plays a staged one-minute intrusion at a fictional house as five camera films on one clock, beside a model of the site with the tracked people, a chart of which camera saw whom, the agent's calls and the ledger rows. Five chapters explain each capability and state what runs today, what is built but unproven and what is planned. The top of the page is a wall of screens: one large film of the house and five small ones showing what each camera recorded in the same ten seconds.

Figures carry one of four marks that say where their contents come from. Staged figures come from the scene script. Measured figures are output of the repository's own binaries run over the five film files. Browser figures are computed on the page from the scene's camera geometry. Design figures list what the project's registries and plan define, or are our own comparison and say so.

## Layout

| Path | Holds |
|---|---|
| `app/page.jsx`, `app/layout.jsx`, `app/styles/` | The route, its metadata and its styles. |
| `components/site/` | The page. `chapters.js` names the chapters and their sections; `ui.jsx` holds the shared parts (headings, chapters, sections, framed figures, provenance badges). |
| `lib/watch/` | Reading the take, the geometry, the staged account and the reducer for measured output. See its README. |
| `public/watch/intrusion/` | The films, `scene.json`, site backdrops, hero loop, stills and credits. |
| `art/estate/` | The Blender source for the house, the people and the films. See its README. |
| `public/watch/wall/` | The five small screens at the top of the page: one film with the five pictures side by side, a still for each camera, and `wall.json` with the SHA-256 of every source and output. |
| `scripts/make-wall.mjs` | Cuts those small screens from the camera films. Run it again after the films or the crops in `lib/watch/wall.js` change; the build refuses a wall cut from other films. |
| `scripts/watch-evidence.py` | Runs the FSS binaries over the films and writes `native.json` and `native-boxes.json`. |
| `scripts/check-site.mjs` | Browser check of a running copy of the site. |
| `scripts/make-plates.mjs` | Resizes renders already in the repository into `public/watch/plates/`. It uses the copy of `sharp` that Next.js installs. |
| `scripts/make-share-cards.mjs` | Draws `app/opengraph-image.jpg` and `app/twitter-image.jpg` in the page's own type and colours. |
| `scripts/test-hero-truth.mjs` | Checks the outlines over the hero loop and over the small screens against the scene file, the loop's lens and the crops. Run it with `node --test`. |

## Design

The page is dark throughout, because night footage is only readable against a dark surround. `app/styles/tokens.css` explains the roles: `ink` is the ground, `lamp` is for actions and the one lit phrase in a heading, and each chapter wears one kind of light a night camera has to deal with (sodium, moonlight, infrared, phosphor, dawn). Chapter colours are for numerals, eyebrows and frames. Data colours (`--track-a`, `--track-b`, `--seen`) mean the same thing everywhere and are used for nothing else.

Five films can play at once, so the page adds nothing over them that the browser would have to work out again per frame: no grain layer, no mask on a playing video, no rounded clip round the console, and no blur behind the readout over the hero loop. Over a console film there are only its outlines and their labels. The header and the phone dock are blurred glass and do pass over the films while the page scrolls.

Type is Inter with its optical sizes and JetBrains Mono, both self-hosted from Fontsource through `next/font/local`.

## Build and check

Run from this directory with Bun, Node.js and FFmpeg's `ffprobe` on PATH. The static export checks each imported camera film’s stream, frame count and duration against its displayed measurements.

```sh
bun install --frozen-lockfile
bun run build
bun run preview
bun run check:site http://127.0.0.1:8000
```

`bun run build` exports static HTML to `out/` and keeps only what the page plays from `public/watch`. The check loads the page at four widths, plays and scrubs the five films, uses each interactive figure and confirms that retired addresses return 404. A part name after the address runs that part alone; the names are at the top of the script, and the parts can run side by side. Set `CHROME_BIN` if Google Chrome is not at `/usr/bin/google-chrome`.

The delivery replay at `/#delivery-dropout` plays a complete porch recording beside a copy missing two seconds. Both use the night film’s fictional house. Pick the last frame before the gap or the first frame after it to inspect where the native reader can place a picture. The receipts below the player link to both recordings, their presentation times and the intervals covered by a watch. Run `node scripts/check-delivery-dropout-browser.mjs http://127.0.0.1:8000` to exercise the controls and media recovery.

## Regenerate the films and the measured output

The films are path-traced in Blender from a frozen copy of the estate, with scanned people driven by motion capture. The steps and the asset licences are in `art/estate/README.md`, under Films. `camera_looks.py` grades and encodes each camera and writes `scene.json`.

After the films change, run the project's binaries over them. `FSS_BIN_DIR` is the directory holding the release binaries.

```sh
FSS_BIN_DIR=/path/to/target/release python3 -B scripts/watch-evidence.py public/watch/intrusion
```

The script imports the film bytes into a private deployment and runs custody, motion watch, detection, tracking, two-camera corroboration and fusion. For a corroborated event it exercises the alert workflow against its own loopback relay. New recordings count relay requests separately for dispatch and retry. The original take retained one aggregate request count. The page shows refusals and missing observations alongside successful results.

The original `native.json` includes an author’s note that understates coverage. Each retained watch report states whether its pipeline recorded an interval without a confirmed foreground-track entry into the watched zone. The page reads those reports directly. A gap between witnesses can contain a recorded entry.

## Reproduce the edited two-camera fusion excerpt

For an exact match, use the [recorded build](#replay-the-recorded-generation).
To evaluate another revision, [stage its evidence separately](#test-a-new-build-against-its-own-evidence).

From the repository root, run the following with the release binaries and FFmpeg installed. The work directory must be new.

```sh
python3 scripts/check_residential_class_fusion.py --bins target/release --work /tmp/fss-residential-replay
cmp /tmp/fss-residential-replay/fusion-replay.json website/public/watch/intrusion/fusion-replay.json
diff -qr /tmp/fss-residential-replay/fusion-replay website/public/watch/intrusion/fusion-replay
```

The replay holds frame 240 seven times and then uses frames 343 through 347 from both films. The script checks the model scores, the held-out calibration bins, the common-cause group and the result of removing the group. If you publish a new qualified excerpt, update its digest in `lib/watch/fusion-excerpt.mjs` together with both generated files.

## Reproduce the notification comparison

Use the same generation of the tools and the fusion report. The
[generation guide](#choose-the-evidence-generation) covers a mismatch.

From the repository root, run the same camera excerpt through a private loopback HTTP receiver. Choose a new directory for the run.

```sh
python3 -B scripts/check_residential_relay.py --bins /path/to/target/release --work /tmp/fss-relay-example
```

The receiver counts every POST and retains its body. One branch returns HTTP 200. A second reads the same request and closes the connection before acknowledging it. Inspect `relay-replay.json` in the run directory for the native outcome of each approval, retry and inspection. The held event exercises the earlier policy decision. The website displays one pinned run. A fresh run can have different timestamps and a different loopback port.

## Choose the evidence generation

An unchanged film and model package can produce the same scores while
the executable model identity changes. The model binds implementation
bytes in [rgb_inference.rs](../crates/fss-reference/src/ingest/rgb_inference.rs).
If `cmp` fails, keep both generations. The relay check compares the fresh held
event with the recorded report before opening its loopback receiver.

### Replay the recorded generation

For a byte comparison, build the five tools from
`5b9df94c0a429ddca283350df3d8478066303075`, the commit that recorded the
notification comparison. Use FFmpeg, the pinned `nightly-2026-08-31` and
the locked dependencies. These commands leave the current checkout and
its build outputs intact. Start at the repository root.

```sh
set -eu
revision=5b9df94c0a429ddca283350df3d8478066303075
lab=$(mktemp -d)
mkdir "$lab/source"
git archive -o "$lab/source.tar" "$revision"
tar -xf "$lab/source.tar" -C "$lab/source"
(
  cd "$lab/source"
  export CARGO_TARGET_DIR="$lab/build" CARGO_BUILD_BUILD_DIR="$lab/build"
  cargo build --locked --release -p fss-cli --bin fss --bin fss-file \
    --bin fss-event --bin fss-fuse --bin fss-fusion-profile
  python3 -B scripts/check_residential_class_fusion.py \
    --bins "$lab/build/release" --work "$lab/recorded"
  take=website/public/watch/intrusion
  cmp "$lab/recorded/fusion-replay.json" "$take/fusion-replay.json"
  diff -qr "$lab/recorded/fusion-replay" "$take/fusion-replay"
  python3 -B scripts/check_residential_relay.py \
    --bins "$lab/build/release" --work "$lab/relay"
)
```

The recorded fusion summary has SHA-256
`26ccb9d4ecf0f711a1d68e3134084a8a162107b35b5601d55d1764983e4833d7`.
The relay uses a fresh loopback address and measures elapsed time. Verify
the new index against its own objects. Follow every `path` from
`relay-replay.json` relative to the index, hash the file and compare it
with its paired `sha256`. Check each listener's observations against the
ordered native steps and compare the two sent bodies and idempotency keys
within the run. The [audit](../docs/REALITY_CHECK_BRIDGE_PLAN.md#does-the-new-page-reproduce-the-incident)
records the results of both comparisons.

### Test a new build against its own evidence

Use an empty staging area. Export just the demonstration inputs and the two
checkers from the commit that produced the chosen tools. Keep the historical
fusion files in the checkout. Install the new pair only into the private
fixture. This checks the live path, with no claim of reproducing the old bytes.
Run from the repository root with `FSS_BIN_DIR` set to an absolute path.

```sh
set -eu
revision=$(git rev-parse HEAD)
lab=$(mktemp -d)
take=website/public/watch/intrusion
mkdir "$lab/source"
git archive -o "$lab/demo.tar" "$revision" -- scripts/check_residential_class_fusion.py \
  scripts/check_residential_relay.py models/yolox-nano/yolox_nano.fmpk "$take" \
  ":(exclude)$take/fusion-replay" ":(exclude)$take/fusion-replay.json"
tar -xf "$lab/demo.tar" -C "$lab/source"
python3 -B "$lab/source/scripts/check_residential_class_fusion.py" \
  --bins "$FSS_BIN_DIR" --work "$lab/current"
test ! -e "$lab/source/$take/fusion-replay"
test ! -e "$lab/source/$take/fusion-replay.json"
cp -R "$lab/current/fusion-replay" "$lab/current/fusion-replay.json" "$lab/source/$take/"
python3 -B "$lab/source/scripts/check_residential_relay.py" \
  --bins "$FSS_BIN_DIR" --work "$lab/relay"
```

Keep both generated summaries and their content-addressed reports. The
three branches must record zero, one and one POSTs. Neither retry may add a
POST. A closed connection after the receiver reads the body leaves the client
with an indeterminate outcome. A 200 response means adapter acceptance.
Neither result verifies what a human received.

## Recorded exhibits that no page shows

The sixteen exhibits below were built for the home page and are kept in the repository: their recordings and receipts under `public/watch/`, their components, and their readers and tests. The page does not import them, and `scripts/finish-night-export.mjs` keeps their files out of `out/`, so the addresses and browser checks named here only work after a page mounts the component again. The `node --test` checks run as they are.

The handoff comparison at `/#handoff-change` hands two agents the exact same root-last `fss session handoff` capsule created after importing `gate.mp4`, then adds one authorized `porch.mp4` import between the two native `fss session resume` runs. Regenerate the schema-validated receipts with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/handoff-change.py public/watch/handoff-change` (into a new directory) and run `node --test scripts/handoff-change.test.mjs` and `node scripts/check-handoff-change-browser.mjs http://127.0.0.1:8000` to verify the changed-fields diff, invalidations and proof links.

The evidence-read budget exhibit at `/#evidence-read` runs native `fss query --target evidence-hydration` (H0 summary handle and progressive H1 semantic synopsis) plus single-frame `fss-file extract` and `export-movie` over the retained porch delivery movie (`complete.mkv`) under both a tight budget (10,000 tokens, 64 KiB read cap) and a sufficient budget (25,000 tokens, 8 MiB read cap). Regenerate the schema-validated receipts and verified JPEG frame with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/evidence-read.py public/watch/evidence-read` (into a new directory) and verify with `node --test scripts/evidence-read.test.mjs` and `node scripts/check-evidence-read-browser.mjs http://127.0.0.1:8000`.

The morning digest at `/#night-digest` imports all three Juniper House night encounters (`after-hours.mp4`, `delivery-dropout/dropout.mkv` with its 2.0-second camera dropout, and `wildlife.mp4`) into one unified deployment, runs native `fss-event watch`, `fss-file export-movie`, and `fss orient` (`brief` succeeding and `pulse` failing closed rather than dropping epistemic debt), links every summary statement to its recording, source time, and anchor, preserves explicit unknowns, and measures the exact review bytes vs raw recordings. Regenerate with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/night-digest.py public/watch/night-digest` and verify with `node --test scripts/night-digest.test.mjs` and `node scripts/check-night-digest-browser.mjs http://127.0.0.1:8000`.

The privacy-masked export exhibit at `/#private-export` declares an owner privacy mask on `sensor:porch` via `fss-event privacy-mask declare`, compares the original porch frame against the masked derivative exported via `fss-file export-movie` (`masked-20.pgm` and `masked-20.jpg`), proves zero disallowed pixels and zero unauthorized source handles inside the downloaded export, verifies derivative lineage (`fss.file_movie_output.v2`), and proves raw `fss-file extract` fails closed with `ERR-PRIVACY-UNMASKED-ACCESS-REFUSED-001`. Regenerate with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/private-export.py public/watch/private-export` and verify with `node --test scripts/private-export.test.mjs` and `node scripts/check-private-export-browser.mjs http://127.0.0.1:8000`.

The two-budget detector cascade exhibit at `/#inference-budget` runs pure-Rust `MOD-YOLOXNANO-001` (`models/yolox-nano/yolox_nano.fmpk`) through `fss-event watch` over segments 16 to 27 of `complete.mkv` under `--detector-max-inferences 1` vs `2` (`--detector-frames-per-track 2`), exporting both native watch reports, charged multiply-accumulates (`1,216,897,006` MACs per inference), newly evaluated segment 19, and verified JPEG frames. Regenerate with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/inference-budget.py public/watch/inference-budget` and verify with `node --test scripts/inference-budget.test.mjs` and `node scripts/check-inference-budget-browser.mjs http://127.0.0.1:8000`.

The stereo uncertainty ellipsoid exhibit at `/#stereo-ellipse` overlays the native `fss-scene-fuse` 3×3 pixel-noise covariance matrix onto the reconstructed basketball across frames 24, 28, and 38 using an exact right-handed `RH_Z_UP` → Three.js `RH_Y_UP` basis transform (`det = +1`), compares true 1σ size (`1×`) against an explicitly labelled `25×` magnification, hides the ellipsoid when an estimate is missing (single-camera view), and discloses `conditional_independent_isotropic_pixel_noise_only` along with all nine excluded error sources. Verify the bundle and replay check with `python3 -B scripts/stereo-ellipse.py --overwrite`, `node --test scripts/stereo-ellipse.test.mjs`, `node scripts/check-stereo-ellipse.mjs`, and `node scripts/check-stereo-ellipse-browser.mjs http://127.0.0.1:8000`.

The bounce strobes chronophotograph at `/#bounce-strobes` layers six articulated player and basketball exposures (`frames 19, 23, 27, 30, 34, 38`) from release through floor contact to capture in linear light over a single static courtyard floor plate (`plate-floor.png`), verifying `0` RGB channel drift on three static floor control patches so the floor is never composited repeatedly, matching every timestamp against both `ffprobe` film PTS and `lib/pass.js`, and opening each pose’s original Garden and Patio camera pair with keyboard or pointer selection. Regenerate and verify with `node scripts/bounce-strobes.mjs --overwrite`, `node --test scripts/bounce-strobes.test.mjs`, `node scripts/check-bounce-strobes.mjs`, and `node scripts/check-bounce-strobes-browser.mjs http://127.0.0.1:8000`.

The doorstep clocks exhibit at `/#doorstep-clocks` runs native `fss-file import` and `fss-event corroborate` over the exact same driveway and porch MJPEG recordings across five explicit capture-clock steps (`-250`, `0`, `+200`, `+250`, `+1500` ms) spanning both sides of the unchanged 500 ms live corroboration gate, pinning every import generation, capture interval, invariant pixel digest, invariant `policy_digest`, and verdict. Regenerate and verify with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/doorstep-clocks.py --overwrite`, `node --test scripts/doorstep-clocks.test.mjs`, and `node scripts/check-doorstep-clocks-browser.mjs http://127.0.0.1:8000`.

The survey marks calibration exhibit at `/#survey-marks` builds a real `FSSTWIN1` metric twin and `FSATLAS1` surveyed landmark atlas for the Juniper House front walk and lawn, runs native `fss-event calibrate` twice to retain both an aligned baseline (`gen 1`) and a deliberately perturbed entry-camera mount bump (`gen 2`, `+3.4°` yaw, `+1.8°` pitch droop, `[+0.16, +0.08, -0.05] m` slip) as immutable `FSSCAL01` records, and projects four authored ground survey marks visible in both `porch.jpg` and `entry.jpg` onto the metric twin to compare every residual against the reference projection. Regenerate and verify with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/survey-marks.py --overwrite`, `node --test scripts/survey-marks.test.mjs`, `node scripts/check-survey-marks.mjs`, and `node scripts/check-survey-marks-browser.mjs http://127.0.0.1:8000`.

The paused archive publication exhibit at `/#archive-pause` creates a disposable archive with Root 1 committed via `fss-file import`, pauses Root 2 after staging only its first verified child payload object, proves via `fss doctor`, `fss-file verify`, and `fss query --target footage` that Root 1 stays readable while the incomplete object set cannot expose Root 2, resumes publication to commit one audited Root 2 with zero unreferenced objects, confirms an idempotent duplicate retry (`operation=idempotent_existing`), and attaches the six native `fss-lab crash-matrix` publication/cancel cut points. Regenerate and verify with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/archive-pause.py --overwrite`, `node --test scripts/archive-pause.test.mjs`, `node scripts/check-archive-pause.mjs`, and `node scripts/check-archive-pause-browser.mjs http://127.0.0.1:8000`.

The resolution grid exhibit at `/#resolution-grid` pins `garden-24.png` (`896x504`), resamples it with an explicit `BILINEAR` recipe onto three downsampled 16:9 grids (`192x108`, `48x27`, `32x18`), renders nearest-neighbor magnified crops alongside exact pure-Rust `MOD-YOLOXNANO-001` (`yolox_nano.fmpk`) report boxes (`4 -> 2 -> 1 -> 0` proposals), separates authored scene object names from COCO-80 detector labels, explicitly renders the zero-proposal inference at `32x18`, and retains three real `ERR-DECODE-001` unsupported-size refusals (`4160x64` axis ceiling, `2560x1680` pixel ceiling, and `896x504` under `--max-dimension 512`). Regenerate and verify with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/resolution-grid.py --overwrite`, `node --test scripts/resolution-grid.test.mjs`, `node scripts/check-resolution-grid.mjs`, and `node scripts/check-resolution-grid-browser.mjs http://127.0.0.1:8000`.

- **Why the raccoon went unclassified** (`#wildlife-unclassified`, `public/watch/wildlife-unclassified/`): pairs the authored garden animal path (shown strictly separate from native FSS evidence) with the current 48-frame `public/evidence/wildlife.mjpeg` import's unchanged zero confirmed zone-track canonical watch result (`0` foreground boxes, `0` confirmed tracks, `0` detector runs, `absence_certifiable: false`) and two read-only diagnostic sensitivity probes with pure-Rust `MOD-YOLOXNANO-001` (`0` detections on best-record segment 29 at `+7.25 s`; unassociated background `bird` box on segment 14; no `raccoon` class in COCO-80). Regenerate with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/wildlife-unclassified.py public/watch/wildlife-unclassified` and verify with `node --test scripts/wildlife-unclassified.test.mjs` and `node scripts/check-wildlife-unclassified-browser.mjs http://127.0.0.1:8000`.

- **Print the property contact sheet** (`#contact-sheet`, `public/watch/contact-sheet/`): composes a reproducible, `@media print`-styled Juniper House contact sheet pairing the architectural site plan with all three fixed cameras (Porch, Garden, Driveway) across four selectable moments (`delivery` +7.75 s and +3.00 s, `wildlife` +7.25 s, `visitor` +7.00 s). Every plate carries exact native segment and source film frame numbers, SHA-256 digests, byte-exact `fss-file extract` native JPEGs, and verified 768x432 print thumbnails (max print-vs-native luma MAE < 2.0). Regenerate with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/contact-sheet.py public/watch/contact-sheet` and verify with `node --test scripts/contact-sheet.test.mjs` and `node scripts/check-contact-sheet-browser.mjs http://127.0.0.1:8000` (includes offline PDF rendering).

- **Compare two performances of the same pass** (`#compare-takes`, `public/watch/compare-takes/`): synchronizes the retained earlier garden take (`public/court/earlier/garden.{mp4,mjpeg,json}`) and the improved arm-animation take (`public/court/garden.{mp4,mjpeg,json}`) at identical camera poses, pausing at `1.75 s` (`seg 7`) and `1.00 s` (`seg 4`). Exposes each independent import's motion-triggered watch status (missing motion-triggered samples on `earlier` seg 4 and `current` segs 4 & 7), the earlier take's `bicycle (0.386)` proposal, and `current`'s requested seg-4 and extended seg-7 pure-Rust `MOD-YOLOXNANO-001` inspections without ever transferring labels between takes. Regenerate with `FSS_BIN_DIR=/path/to/target/debug python3 -B scripts/compare-takes.py public/watch/compare-takes` and verify with `node --test scripts/compare-takes.test.mjs` and `node scripts/check-compare-takes-browser.mjs http://127.0.0.1:8000`.

- **Expose a moving ball for longer** (`#shutter-blur`, `public/watch/shutter-blur/`): freezes the skinned Three.js bounce pass at the exact release instant (`t = 0.80 s`) and integrates 17 temporal samples per window in IEC 61966-2-1 linear scene light for `1/30 s`, `1/120 s`, and `1/480 s` shutters at identical framing (`960x540`). Stores exact sample timestamps, unit-sum weights, stationary architectural test-point stability (`0.00 px` shift), and measured ball blur extent/direction vs projected physical velocity, with a split wipe, reduced-motion phone toggles, and per-window source receipts. Regenerate with `node scripts/render-shutter.mjs public/watch/shutter-blur` and verify with `node --test scripts/shutter-blur.test.mjs` and `node scripts/check-shutter-blur-browser.mjs http://127.0.0.1:8000`.

- **One pass on three surfaces** (`#three-surfaces`, `public/watch/three-surfaces/`): holds release (`0.80 s`), speed (`4.8 m/s`), spacing (`4.2 m`), passer height (`1.8 m`), and courtyard camera geometry fixed while comparing three authored floor restitution coefficients (`e = 0.82` hard court catch, `e = 0.62` damped rubber low miss, `e = 0.39` soft turf double-bounce miss). Verifies all contact times against free-flight kinematics, pairs keyboard cue/surface comparison with a synchronized no-WebGL side-elevation SVG, offers synchronized cue stills and WebCrypto-verified MP4 strips for the catch vs miss, and attaches per-surface settings JSON to every reference plate. Regenerate with `node scripts/render-surfaces.mjs public/watch/three-surfaces` and verify with `node --test scripts/three-surfaces.test.mjs` and `node scripts/check-three-surfaces-browser.mjs http://127.0.0.1:8000`.

## Credits

The house is fictional and modelled for this project. The two people are Renderpeople scans published under CC BY 4.0, moved by clips from the CMU motion capture database. `public/watch/intrusion/CREDITS.txt` lists every third-party asset, its licence and what was changed, and ships with the site.

## Deploy

The pinned Cloudflare CLI deploys `out/` as static assets. It reads the custom domain and Worker name from `wrangler.jsonc`.

```sh
bun run deploy
```

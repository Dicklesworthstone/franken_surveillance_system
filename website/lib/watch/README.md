# The watch page

The home page plays one staged take on a single clock: the camera films, a model of the site with the tracked people, a chart of which camera saw whom, the agent's calls and the ledger rows.

## Files

| File | Purpose |
|---|---|
| `take.js` | Turns a take's `scene.json` into the shape the components use, and derives sightings, per-frame estimates and trails. Runs at build time and in the browser. |
| `geometry.js` | Lens projection, ground footprints, and the position bound a set of cameras supports. |
| `story.js` | The staged account: agent calls, ledger rows, timeline markers and the running assessment, timed from the take's own beats. |
| `evidence.js` | The weights behind the staged assessment. |
| `native.js` | Reduces `native.json` to the figures the measured panels print. |
| `load.js` | Server side. Reads the published take at build time. |

Components are in `components/site/`, styles in `app/styles/`.

## Data

Everything for the take is in `public/watch/intrusion/`.

`scene.json` (`fss.website.watch.v1`) comes from the film renderer in `art/estate/`. It holds the clock, each camera's calibration, look and film path, the scripted ground track of each person, each person's box in each camera per frame, the scripted effects, and the mapping from plan metres onto each site backdrop. Everything in it is scripted.

`twin/twin.json` lists the site backdrops and their mappings. The loader lays it over the `twin` block in `scene.json`, so a backdrop rendered after the films does not require rewriting the scene file. `front` is the tilted view the console opens on; `plan` looks straight down.

`native.json` (`fss.website.watch_native.v1`) and `native-boxes.json` are the output of the project's own binaries run on the film files by `scripts/watch-evidence.py`, with the tools' own reports beside them in `native/objects/`. The page marks anything from these files as measured. Without them the measured panels are left out.

Two facts are read from the tools' reports directly, because the published `native.json` was written by an earlier driver that got them wrong: whether absence is certified inside the coverage witnesses, and the ledger's position at the end of the run. The driver has since been corrected and a new run carries both itself.

The tools do not know where the staged people were. `load.js` compares every cross-camera match with the scripted positions, using the tools' own distance gate, and the page says for each match whether it landed on a person. A match on nobody within a second and a half of the floodlights coming on is reported as the lights.

`hero.mp4` is the loop behind the headline and `hero-still.jpg` the frame shown before it plays and when the visitor asks for reduced motion. `plates/` holds the wide still between the console and the walk-through, cut from `stills/floods.jpg`. `CREDITS.txt` lists every third-party asset, its licence and what was changed.

## Sources of each figure

The page uses three marks. Staged: positions, agent calls, ledger rows and effects, which come from the script. Measured: output of the FSS binaries. Computed in the browser: the position bounds, which are derived from camera geometry while you watch, and the SHA-256 in the byte check.

## Playback

Each film is fetched whole and played from an object URL, because the static host does not serve byte ranges and the console seeks constantly. Before a film is shown its bytes are hashed and compared with the `video_sha256` that `scene.json` records, so a stale or swapped film cannot sit under outlines made for another one. A film that fails the check or does not load shows a message and a button that fetches it again, and its outlines stay hidden. A browser that cannot hash, which is the case for a page served over plain HTTP, plays the film unchecked. One `<video>` exists per camera; the selected camera's element is moved into the large slot, so a cut never reloads a film.

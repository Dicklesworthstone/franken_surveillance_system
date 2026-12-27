# FSS Observatory

Use `fss-dashboard` to inspect retained evidence or watch the local daemon. The
installed Rust program embeds the HTML, styles, scripts, icons and demonstration
data. The viewer is read-only and runs on this machine.

## Launch

[Install the CLI and its companion commands](../README.md#install-the-command-line-tools-locally)
and put the new directory on `PATH`. The installer links `fss-dashboard` to `fss`.
Start with an isolated demonstration.

```sh
fss-dashboard --demo
```

Open the numeric loopback address printed by the binary. The default page
shows the [property scene](dashboard_spatial.md). Visit `/sensors` for the sensor
wall or `/evidence` for the event explorer. The synthetic demonstration reads
no deployment and provides no custody or detection evidence.

For an existing deployment, name its absolute root and exact site lineage.

```sh
fss-dashboard \
  --root /absolute/path/to/deployment \
  --site site:your-site \
  --allow-local-metadata yes
```

Use an analysis deployment containing `LAYOUT`, its authority/effect journals,
and retained event metadata, not a standalone capture archive or pin journal.
The site must match `LAYOUT`; the dashboard never initializes a missing root.
The acknowledgement permits disclosure of operator-local metadata, including
identifiers, zone names, uncertainty text and evidence references, **without a
privacy/redaction transform**. This is not an approved evidence export.

`--port 0` chooses a free loopback port. `--serve-seconds N` sets a finite lease
from 1 to 86400 seconds; the default is eight hours. Ctrl-C stops the process.
The binary prints the address rather than spawning an external browser process.
`--snapshot` emits the same bounded metadata projection to stdout and opens no
listener. It cannot be combined with listener options.

## Check a pending delivery

To inspect the six live panes, use the same inputs with `--live`. Add `--tui`
for a single terminal report or `--snapshot` for JSON without an HTTP listener.

```sh
fss-dashboard --live --root /absolute/path/to/deployment --site site:your-site \
  --allow-local-metadata yes --port 0 --serve-seconds 300
```

The live page subscribes to the local supervisor. When the supervisor is down,
the page identifies the retained view. A retained frame cannot establish current
camera coverage. Compare the site, authority root and commit sequence with
`fss status --root /absolute/path/to/deployment --json`. Check `standing_alerts`
separately. An accepted notification can become verified at the **same** ledger
sequence. Its journal digest changes.

| Standing history | Meaning for the operator |
|---|---|
| `verified` | The journal was read and verified. Individual sends can still be pending. Inspect the count and receipts. |
| `missing` | Earlier delivery is unknown. The observed count covers only the available records. |
| `separate` | Review the separate history before inferring a total. |
| Read refused | Obtain a fresh snapshot and inspect the journal. A torn or mismatched history cannot establish delivery. |

The evidence snapshot exposes `integrity.standingCoverage` and
`integrity.standingDigest`. Incomplete history produces `unknown` totals
alongside `observedOpenObligations` and `observedIndeterminateOperations`.
The live pane reports the same distinction under `obligations_and_holds`.
A failed refresh clears the panes. The stream reports `resnapshot_required`
and `/api/live` returns 503 until fresh evidence arrives.

For a restored copy, compare the standing digest and individual receipts with
an independently retained checkpoint. A valid empty journal reports zero, even
when an older copy at the same ledger sequence contains a pending send. Local
verification covers the bytes available to this reader. It cannot establish
that the copy contains every previously acknowledged record.

**Do not resend an uncertain operation.** Check the independently observed
receipt and reconcile the existing operation. A workflow shown in the last
pane is a template. Supply the required identities and preview the result
outside the dashboard. An event review needs the current revision from
`fss-review show`. Review does not acknowledge a notification. A hold needs
`import_identity` from the original `fss-file import` receipt. The manifest
root displayed by the explorer cannot substitute for it. An alert requires
explicit relay approval, then separate approvals for preparation and dispatch.
Opening a session and planning an alert can persist local session and plan
records before any send. Use status for a read-only check.
Never reuse an approval after the underlying evidence changes.

## Explore retained evidence

**Overview:** retained-event and import counts, open obligations, indeterminate
effects, an interactive event-interval timeline, recent events and an exact
record inspector. Select an interval or an event to follow its provenance.
The timeline uses relative capture coordinates, not inferred UTC. Empty space
is not coverage and does not establish absence. Beyond five named zones, the
overview explicitly groups additional zones; the explorer retains every zone.

**Event explorer:** search by event identifier, semantic kind, lifecycle state,
zone or declared failure domain. Combine state and zone filters, reset them, and
page through every admitted latest revision. A count always distinguishes the
filtered inventory from the retained inventory.

**Evidence graph:** select an event, filter relationship kinds, inspect exact
references, zoom, pan and fit the graph. All declared edges remain reachable in
pages of twelve. Supporting, contradictory and sensor-integrity relationships
remain distinct. References are not source availability proofs; matching digests
are not independent observations. The graph is not a physical camera map.

**Operations:** native read-only doctor verdict, uncommitted journal-tail flags,
effect-journal presence, source-read accounting, effect and obligation state
counts, retained import roots and committed evidence-family counts. No button
can prepare an effect, acknowledge an obligation, change a policy, repair a
journal, connect to a camera, or mutate the deployment.

The inspector shows recorded probability **intervals**, calibration presence,
full-width capture coordinates, revision identities and original canonical JSON.
A model score is not promoted to corroboration. The native event state is shown
literally; this viewer does not adjudicate it.

Keyboard: `1`–`4` switch views, `/` searches events, and `Ctrl-K` / `Cmd-K` opens
the command palette. Arrow keys choose a command, Enter opens it, and Escape
closes the dialog. Interactive graph/timeline nodes also support Enter and Space.
Dark and light themes use local system fonts; only the theme preference is stored
in browser local storage. Layouts adapt to narrow screens and reduced motion.

## Read lifecycle and boundaries

The evidence explorer calls `agent_orient::read_deployment_cancellable`.
It verifies event object and revision bindings. Its deployment doctor can do
additional integrity reads. Source footage is absent from this metadata report.
Opting into [local stills](dashboard_spatial.md) grants a separate disclosure.

Every response contains the selected site, ledger root, retained position,
counts, journal status, scope and original event records. Native event JSON is
carried as original strings. Before parsing those strings, the presentation model
preserves integer tokens outside JavaScript's safe integer range as decimal
strings; timeline arithmetic uses signed-128-bit-checked `BigInt`. The inspector
never reconstructs the canonical JSON from rounded JavaScript numbers.

The explorer limits each read to 256 events, 64 revisions per event, 16 MiB per
journal, 2 MiB per event object, 4096 completed-import references and 4 MiB per
rendered report. The five-second deadline is cooperative. It cannot preempt
an operating system call. An
over-limit or damaged deployment refuses instead of silently truncating its
important facts. No page is presented as the full inventory after a bound fails.

The browser requests a new snapshot fifteen seconds after a successful read.
Only one request is in flight; hidden tabs and explicit pause stop polling. Reads
are bounded to ten seconds and 4 MiB in the browser. A failure clears prior event,
import, graph and inspector contents, displays an error, and waits for explicit
retry. A real read never falls back to synthetic data. A paused view explicitly
warns that retained metadata may no longer reflect current custody or privacy.

For a live frame, the canonical inventory and display projection share one
allowance of 256 MiB and 65,536 read attempts. Sum their two byte counters and
their two attempt counters. They include repeated reads and directory probes.
They exclude filesystem metadata calls, rendering, IPC and browser transport.

In a native pack, discovering a record costs a 50-byte header probe. Later
verification reads the header again, the payload and a four-byte trailer.
For example, locating and verifying an 86-byte payload costs 190 bytes.
The inventory also charges each observed standing journal prefix again at
recheck. A missing journal can cost an attempt without contributing bytes.
Snapshot and write-ahead log reads each have a separate 64 MiB ceiling.
The pack reader skips media bodies. These limits apply to one read and give
no sustained polling or deployment-size guarantee.

## Local threat model

The listener binds only IPv4 loopback. It is **not** an authenticated multi-user
web service: other processes and trusted browser extensions on the same machine
can read the authorized metadata. Do not reverse-proxy it, forward its port or
expose it through a tunnel. Use the exact printed numeric-loopback address, not
`localhost` or another Host alias.

Requests require an exact Host. Snapshot, spatial and still requests additionally
need the custom read header. The live JSON and event stream use browser origin
and fetch metadata checks without the custom header. Cross-origin values, duplicate
headers, request bodies, transfer encoding and non-GET methods are refused.
Assets are an embedded allowlist, never arbitrary filesystem paths. There is no
CORS grant, iframe embedding, external script/font/image fetch or write endpoint.
The response CSP permits only the embedded same-origin script/style resources;
metadata is rendered with text nodes, not HTML. Responses are `no-store`.

The retained server handles one connection at a time. Live mode has four
workers and a queue for sixteen connections. A long-running event stream
occupies a worker. Both modes limit headers to 8 KiB and 64 fields.

## Verification

```sh
bash scripts/bootstrap_toolchain.sh
bash scripts/check_dashboard.sh
```

The shared check runs the dependency-free JavaScript model tests, native command
and deployment readback tests, and real HTTP tests against the built Rust binary.
The HTTP check covers the embedded assets, exact lengths, Host/origin/read-header
requirements, traversal refusal, write refusal, slow-request timeout and lease
expiry. The deployment tests compare complete small native fixture inventories
before/after reads and refusal paths.

For offline presentation/interaction tests and screenshots, with Playwright and
Chromium installed as **test tools only**:

```sh
python3 tests/test_dashboard_browser.py \
  --chromium /usr/bin/chromium --artifacts /tmp/fss-dashboard-previews
```

This harness injects the shipped DOM, styles and scripts into a headless browser
with the explicit synthetic fixture. It tests rendering, filtering, graph
selection/zoom, keyboard navigation, themes, narrow layouts, exact timestamps,
failed-read clearing, recovery and text injection. It does not test native HTTP,
CSP enforcement, real capture, field-camera behavior or production qualification.

To exercise the compiled views on both sides of **one synthetic delivery**,
enable the browser check in the commissioning lab. Use a local test
Chromium executable and make Playwright available to `python3`.

```sh
FSS_RC_T121_CHROMIUM=/usr/bin/chromium bash scripts/e2e/rc_t22_contract.sh HEAD
```

The final stage must include a `dashboard` observation with the same
sequence and authority root before and after independent verification.
Compare its two standing digests, receipt identities and read charges.
The browser stays connected while the lab replays an interrupted journal
on a private copy. The reported invalidation and recovery times include
browser observation. Measure the native push deadline separately.
An ordinary commissioning run without this option provides no browser proof.

For a separate browser check, use **only a stopped synthetic RC-T22 site**
with one verified lab delivery and the selected install directory. Choose a
new private path for the retained replay.

```sh
python3 -B tests/test_dashboard_browser.py --chromium /usr/bin/chromium \
  --prefix "$prefix" --t22-site "$verified_lab_site" --expected verified \
  --replay-into "$private_directory/replay"
```

This check serves the real Rust pages, compares the CLI and MCP views,
and reconstructs the projection read cost. It replays the recorded journal
on a fresh offline copy without a vault or manifest. One event stream must
show unknown history, a pending delivery, an unreadable tail and a verified
delivery at one ledger head. The harness appends only the original receipt
bytes on its copy. It cannot deliver an alert or prove a restore.
For an accepted but unverified lab input use `--expected pending` and omit
`--replay-into`.

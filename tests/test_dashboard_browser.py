#!/usr/bin/env python3
"""Browser tests with synthetic data only. The default checks the isolated demo UI.

Requires Playwright and Chromium as TEST tools only. With --t22-site, use an isolated
stopped RC-T22 fixture, an installed --prefix and --expected pending or verified.
With a verified fixture, --replay-into creates a fresh, retained offline projection
with no manifest or vault. Only the fixture writer appends existing receipt bytes.
This exercises the shipped HTTP server and event stream. No production cameras.
Run: python tests/test_dashboard_browser.py --chromium /usr/bin/chromium --artifacts /tmp/fss-ui
"""
import argparse
import hashlib
import json
from pathlib import Path
import shlex
import shutil
import subprocess
import sys
import time

ROOT = Path(__file__).resolve().parents[1]
WEB = ROOT / 'crates/fss-cli/src/bin/fss-dashboard/web'

def run(chromium, artifacts):
    from playwright.sync_api import sync_playwright
    html = (WEB / 'index.html').read_text()
    html = html.replace('<script type="module" src="/app.js"></script>', '')
    html = html.replace('<link rel="icon" href="/favicon.svg" type="image/svg+xml">', '')
    html = html.replace('<link rel="stylesheet" href="/style.css">', '')
    model = (WEB / 'model.js').read_text().replace('export ', '')
    app = '\n'.join((WEB / 'app.js').read_text().splitlines()[1:])
    fixture = json.loads((WEB / 'demo.json').read_text())
    with sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chromium, headless=True, args=['--no-sandbox'])
        page = browser.new_page(viewport={'width':1512, 'height':1080})
        errors=[]
        page.on('pageerror',lambda e: errors.append(str(e)))
        page.set_content(html)
        page.add_style_tag(content=(WEB / 'style.css').read_text())
        page.evaluate('(fixture) => { window.__fixture=fixture; window.__calls=0; window.__fail=false; window.fetch=async()=>{ window.__calls++; return new Response(window.__fail ? "{}" : JSON.stringify(window.__fixture), {status:window.__fail ? 503:200,headers:{"Content-Type":"application/json"}}); }; }',fixture)
        page.add_script_tag(content='{\n'+model+'\n'+app+'\n}')
        page.wait_for_selector('#workspace:not([hidden])')
        assert page.locator('#demo-banner').is_visible()
        assert page.locator('#recent-events .event-row').count()==6
        assert page.locator('.metric-value').all_text_contents()==['9','4','2','1']
        assert '1789398468000000123' in page.locator('#inspector').inner_text()
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        artifacts.mkdir(parents=True,exist_ok=True)
        page.screenshot(path=str(artifacts/'overview-dark.png'),full_page=True)
        page.locator('.nav-link[data-view=events]').click()
        page.locator('#event-search').fill('tamper')
        assert page.locator('#all-events .event-row').count()==1
        page.locator('#all-events .event-row').click()
        assert 'Sensor tamper' in page.locator('#inspector').inner_text()
        page.locator('#clear-filters').click()
        page.locator('#state-filter').select_option('witnessed')
        assert page.locator('#all-events .event-row').count()==3
        page.locator('#clear-filters').click()
        page.locator('.nav-link[data-view=graph]').click()
        assert page.locator('#graph g[role=button]').count()==3
        old=page.locator('#graph svg').get_attribute('viewBox')
        page.locator('#zoom-in').click()
        assert old != page.locator('#graph svg').get_attribute('viewBox')
        page.locator('#zoom-fit').click()
        assert old == page.locator('#graph svg').get_attribute('viewBox')
        page.locator('#graph g[role=button]').first.click()
        assert 'SELECTED EXACT REFERENCE' in page.locator('#inspector').inner_text()
        page.screenshot(path=str(artifacts/'graph-dark.png'),full_page=True)
        page.locator('#relation-filter').select_option('sensor_tamper')
        assert page.locator('#graph g[role=button]').count()==1
        page.keyboard.press('Control+k')
        assert page.locator('#command-dialog').is_visible()
        page.locator('#command-search').fill('Operations')
        page.keyboard.press('Enter')
        assert page.locator('#operations-view').is_visible()
        assert not page.locator('#inspector').is_visible()
        page.locator('#theme-toggle').click()
        assert page.locator('html').get_attribute('data-theme')=='light'
        page.screenshot(path=str(artifacts/'operations-light.png'),full_page=True)
        page.locator('.nav-link[data-view=overview]').click()
        page.screenshot(path=str(artifacts/'overview-light.png'),full_page=True)
        page.set_viewport_size({'width':390,'height':844})
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        page.screenshot(path=str(artifacts/'overview-mobile.png'),full_page=True)
        page.locator('.nav-link[data-view=graph]').click()
        assert page.evaluate('document.documentElement.scrollWidth <= innerWidth')
        page.screenshot(path=str(artifacts/'graph-mobile.png'),full_page=True)
        page.set_viewport_size({'width':1512,'height':1080})
        page.locator('#pause-toggle').click()
        assert page.locator('#paused-banner').is_visible()
        assert page.locator('#pause-toggle').get_attribute('aria-pressed')=='true'
        page.evaluate('window.__fail=true')
        page.locator('#refresh').click()
        page.wait_for_selector('#error-panel:not([hidden])')
        assert not page.locator('#workspace').is_visible()
        assert page.locator('#recent-events .event-row').count()==0
        assert page.locator('#graph g').count()==0
        assert page.locator('#graph-event option').count()==0
        page.screenshot(path=str(artifacts/'unavailable.png'),full_page=True)
        page.evaluate('window.__fail=false')
        page.locator('#retry').click()
        page.wait_for_selector('#workspace:not([hidden])')
        # Untrusted metadata is literal text in every render surface; never HTML.
        page.evaluate('''() => { const r=JSON.parse(window.__fixture.events[0].recordJson); r.uncertaintyReason='<img src=x onerror="window.__xss=true">'; r.zoneIds=['<svg onload=alert(1)>']; window.__fixture.events[0].recordJson=JSON.stringify(r); }''')
        page.locator('#refresh').click()
        page.wait_for_function("document.getElementById('zone-filter').textContent.includes('<svg')")
        assert page.locator('#workspace img').count()==0
        assert page.evaluate('window.__xss === undefined')
        assert not errors,errors
        browser.close()
    print('PASS: offline Chromium DOM, exact timestamps, filters, graph, keyboard navigation, themes, mobile layout, failed-read clearing, recovery and text-injection checks.')

def expected_read_costs(site, sequence):
    """Price both passes over this stopped T22 fixture. Skip media by length."""
    # Layout, one migration probe, primary effects and two standing reads.
    assert not (site / 'migration_receipt.json').exists() and not (site / 'state').exists()
    inventory = ((site / 'LAYOUT').stat().st_size
                 + (site / 'effects/journal.fssj').stat().st_size
                 + 2 * (site / 'effects/standing_alerts.fssj').stat().st_size)
    reads = 5
    coverage = {}
    projection = site / 'projections' / 'mvcc'
    size = sum((projection / name).stat().st_size for name in ('mvcc.snap', 'mvcc.wal'))
    attempts = 2
    for path in (site / 'objects' / 'packs').iterdir():
        attempts += 1
        reads += 1
        if path.suffix != '.fssp':
            continue
        end = path.stat().st_size
        if end >= 4:
            attempts += 1
            size += 4
        with path.open('rb', buffering=0) as pack:
            while pack.tell() + 50 <= end:
                header = pack.read(50)
                assert len(header) == 50
                attempts += 1
                size += 50
                reads += 1
                inventory += 50
                if header[:4] != b'FSSP':
                    break
                kind = int.from_bytes(header[8:10], 'big')
                length = int.from_bytes(header[10:18], 'big')
                assert pack.tell() + length + 4 <= end
                if kind == 4:
                    assert length <= 1024 * 1024
                    attempts += 1
                    size += length + 4
                    payload = pack.read(length)
                    assert len(payload) == length and hashlib.sha256(payload).digest() == header[18:50]
                    if payload.startswith(b'FSPP\x00\x01\x03'):
                        coverage[header[18:50]] = 50 + length + 4
                    pack.seek(4, 1)
                else:
                    pack.seek(length + 4, 1)

    # Count committed occurrences, including identical observations in different
    # batches. Counting distinct pack locations loses repeated verifications.
    committed = 0
    assert coverage
    for epoch in sorted((site / 'ledger/epochs').glob('*.fssj')):
        assert epoch.stat().st_size <= 8 * 1024 * 1024
        raw = epoch.read_bytes()
        assert len(raw) >= 90 and raw[:4] == b'FSSE'
        inventory += len(raw)
        reads += 1
        offset = 90
        while offset < len(raw):
            header = raw[offset:offset + 58]
            committed += 1
            assert header[:4] == b'FSSR' and int.from_bytes(header[6:14], 'big') == committed
            offset += 58
            length = int.from_bytes(header[14:18], 'big')
            batch = raw[offset:offset + length]
            assert hashlib.sha256(batch).digest() == header[22:54]
            offset += length
            assert raw[offset:offset + 4] == b'FSST'
            offset += 40
            # One coverage delta per sample. Its object and evidence references
            # point to the same immutable record in this fixture.
            references = [cost for digest, cost in coverage.items() if digest in batch]
            assert len(references) == batch.count(b'obj:coverage:') <= 1
            reads += len(references)
            inventory += sum(references)
        assert offset == len(raw)
    assert committed == sequence
    return inventory, reads, size, attempts


def dashboard_binary(prefix, cargo_shim):
    binary = prefix / 'fss-dashboard'
    if cargo_shim:
        binary = prefix / 'fss-shims' / binary.name
    assert binary.samefile(prefix / 'fss'), 'dashboard is not the selected multicall program'
    return binary


def check_live(chromium, prefix, site, expected, binary):
    """Compare the installed read paths and the real browser on the same frozen site."""
    from playwright.sync_api import sync_playwright
    from test_dashboard_http import request, running
    sys.path.insert(0, str(ROOT / 'scripts' / 'e2e'))
    import rc_site
    from rc_standing import mcp_reads

    prefix = prefix.resolve(strict=True)
    site = site.resolve(strict=True)
    programs = rc_site.commissioning_binaries(prefix)
    before = rc_site.fingerprint(site)
    status = rc_site.cli(prefix, 'status', '--root', site)
    anchor = status['anchor']
    assert anchor['site_lineage'] == 'site:t32'
    standing = status['standing_alerts']
    assert len(standing['operations']) == 1 and standing['journal_present']
    assert status['obligations']['count'] == 0
    pending = int(expected == 'pending')
    assert standing['unresolved'] == pending
    assert standing['operations'][0]['state'] == ('adapter_accepted' if pending else 'verified')
    digest = 'sha256:' + hashlib.sha256((site / 'effects' / 'standing_alerts.fssj').read_bytes()).hexdigest()
    assert digest == standing['journal_digest']
    briefing = rc_site.cli(prefix, 'orient', '--root', site, '--view', 'brief',
                           '--budget-tokens', '1024', '--principal', 'principal:commission')
    (response, reply_bytes), = mcp_reads(prefix, site, [dict(view='brief', budget_tokens=1024)])
    assert not response['result'].get('isError')
    peer = json.loads(response['result']['content'][0]['text'])
    operation = standing['operations'][0]['operation_digest']
    duties = ['ob:standing:' + operation.removeprefix('sha256:')[:32]] if pending else []
    assert len(status['native_coverage']) == 1
    gap = status['native_coverage'][0]['payload_digest']
    for document in (briefing, peer):
        rc_site.check_gap(document, dict(coverage_digest=gap))
        situation = document['payload']
        assert situation['anchor']['authorityRoot'] == anchor['state_root']
        assert situation['anchor']['capsuleSequence'] == anchor['commit_sequence']
        assert situation['obligations'] == duties
    assert briefing['payload']['anchor'] == peer['payload']['anchor']

    def read(*flags):
        proc = subprocess.run(
            [binary, '--root', site, '--site', 'site:t32', '--allow-local-metadata', 'yes', *flags],
            capture_output=True, timeout=15,
        )
        assert proc.returncode == 0 and b'FSS_SECRET_CANARY' not in proc.stdout + proc.stderr
        return proc.stdout.decode()

    ordinary = json.loads(read('--snapshot'))
    assert ordinary['sequence'] == str(anchor['commit_sequence'])
    assert json.loads(ordinary['anchorJson'])['authorityRoot'] == anchor['state_root']
    assert ordinary['counts']['openObligations'] == pending
    assert ordinary['counts']['observedOpenObligations'] == pending
    assert ordinary['integrity']['standingCoverage'] == 'verified'
    assert ordinary['integrity']['standingDigest'] == digest
    frame = json.loads(read('--live', '--snapshot'))
    assert frame['site'] == anchor['site_lineage'] and frame['read_only'] and not frame['daemon_live']
    assert frame['situation']['authority_root'] == anchor['state_root']
    assert frame['situation']['anchor_commit_sequence'] == anchor['commit_sequence']
    pane = frame['obligations_and_holds']
    charged, attempts, projected, probes = expected_read_costs(site, anchor['commit_sequence'])
    assert pane['metadata_bytes_debited'] == charged
    assert pane['metadata_read_attempts'] == attempts
    assert pane['projection_bytes_debited'] == projected
    assert pane['projection_read_attempts'] == probes
    projection_text = f'Display projection used {projected} more bytes in {probes} read attempts.'
    inventory_text = f'Metadata inventory used {charged} bytes in {attempts} read attempts.'
    count = f'open_obligations={pending}'
    tui = read('--live', '--tui')

    with running(binary, commissioning_site=site) as (child, port), sync_playwright() as p:
        code, mime, data = request(port, '/api/live')
        assert code == 200 and 'application/json' in mime
        http = json.loads(data)
        assert http['situation']['authority_root'] == anchor['state_root']
        assert http['obligations_and_holds'] == pane
        origin = f'http://127.0.0.1:{port}'
        browser = p.chromium.launch(executable_path=chromium, headless=True)
        try:
            page = browser.new_page(viewport={'width': 1440, 'height': 960})
            errors = []
            page.on('pageerror', lambda _error: errors.append('page error'))
            page.on('request', lambda req: errors.append('external request')
                    if not req.url.startswith(origin + '/') else None)
            page.goto(origin, wait_until='domcontentloaded', timeout=8000)
            page.locator('#obligations-body .row-card').first.wait_for(timeout=6000)
            for width in (1440, 390):
                page.set_viewport_size({'width': width, 'height': 960})
                assert page.locator('#anchor-badge').inner_text() == f"seq {anchor['commit_sequence']}"
                visible = page.locator('#obligations-body').inner_text()
                assert count in visible, f'wrong obligation count in browser at {width}px'
                assert digest in visible and 'standing_coverage=verified' in visible
                assert f"{pane['metadata_bytes_debited']} bytes in {pane['metadata_read_attempts']} read attempts." in visible
                assert inventory_text in visible and projection_text in visible
                if pending:
                    assert 'do not resend' in visible
                actions = page.locator('#agent-body').inner_text()
                assert 'Acknowledgement is unavailable' in actions
                assert '<PLAN_APPROVAL>' in actions and '<DISPATCH_APPROVAL>' in actions
                assert not errors and child.poll() is None
        finally:
            browser.close()
    assert count in tui and digest in tui
    assert inventory_text in tui and projection_text in tui
    assert pane['standing_coverage'] == 'verified' and pane['standing_digest'] == digest
    assert pane['open_obligations'] == pending
    workflows = frame['agent_log']['operator_workflows']
    assert [w['action'] for w in workflows] == ['review', 'hold', 'alert']
    for item in workflows:
        for phase in ('preview', 'prepare', 'approve'):
            command = item[phase + '_command']
            argv = item[phase + '_argv']
            if phase == 'prepare' and item['action'] != 'alert':
                assert command is None and argv is None
            else:
                assert shlex.split(command) == argv
    # A second operator starts in a different directory. Only execute the
    # installed status reader after checking every proposed argument.
    stopped = rc_site.cli(prefix, 'site', 'status', '--root', site, success=False)
    assert stopped['error_id'] == 'ERR-DAEMON-OFFLINE-001'
    assert stopped['command'] == 'site status' and stopped['exit_code'] == 1
    help_text, separator, example = stopped['reason'].partition('Read retained status with ')
    assert separator and 'fss site run --help' in help_text and 'reviewed --manifest' in help_text
    assert str(site) not in stopped['reason'] and 'absolute' in help_text
    assert 'stale' in help_text and 'fss site run --root' not in stopped['reason']
    words = shlex.split(example)
    assert words == ['fss', 'status', '--root', '<DEPLOYMENT_ROOT>', '--json']
    # Supply the original path as one argument. No shell or substitution
    # into command text, even for roots containing spaces or apostrophes.
    words[3] = str(site)
    assert words == ['fss', 'status', '--root', str(site), '--json']
    readback = subprocess.run(
        [prefix / 'fss', *words[1:]], cwd=prefix, capture_output=True, timeout=15,
    )
    assert readback.returncode == 0 and not readback.stderr
    retained = json.loads(readback.stdout)
    assert retained['anchor'] == anchor and retained['standing_alerts'] == standing
    usage = subprocess.run(
        [prefix / 'fss', 'site', 'run', '--help'], cwd=prefix, capture_output=True, timeout=15,
    )
    assert usage.returncode == 0 and b'--manifest' in usage.stdout
    assert b'--root' in usage.stdout
    assert rc_site.fingerprint(site) == before
    assert programs == rc_site.commissioning_binaries(prefix)
    print(json.dumps(dict(sequence=anchor['commit_sequence'], standing=digest, open=pending,
                          authority=anchor['state_root'], programs=programs,
                          receipt=standing['operations'][0]['receipt_digest'],
                          metadata_bytes=pane['metadata_bytes_debited'], attempts=pane['metadata_read_attempts'],
                          projection_bytes=projected, projection_attempts=probes,
                          viewports=[1440, 390], mcp_brief_bytes=reply_bytes, read_only=True), sort_keys=True))


def replay_delivery(chromium, prefix, site, destination, binary):
    """Replay a verified lab journal through a single browser connection."""
    from playwright.sync_api import expect, sync_playwright
    from test_dashboard_http import request, running
    import rc_site

    prefix = prefix.resolve(strict=True)
    site = site.resolve(strict=True)
    before = rc_site.fingerprint(site)
    root = destination.resolve()
    assert not root.is_relative_to(site)
    raw = (site / 'effects/standing_alerts.fssj').read_bytes()
    # FSSJRN01 has an 88-byte header and 40-byte commit trailer. Use the
    # fixed lab shape only, then check both boundary states with fresh readers.
    ends = []
    start = 0
    for seq in range(1, 6):
        assert raw[start:start+10] == b'FSSJRN01\x00\x01'
        assert int.from_bytes(raw[start+10:start+18], 'big') == seq
        size = int.from_bytes(raw[start+20:start+24], 'big')
        start += 88 + size
        assert raw[start:start+8] == b'FSSCMT01'
        start += 40
        ends.append(start)
    assert start == len(raw)
    root.mkdir(mode=0o700)
    for name in ('LAYOUT', 'LOCK'):
        shutil.copyfile(site / name, root / name)
    for name in ('ledger', 'objects', 'projections'):
        shutil.copytree(site / name, root / name)
    (root / 'effects').mkdir()
    shutil.copyfile(site / 'effects/journal.fssj', root / 'effects/journal.fssj')
    journal = root / 'effects/standing_alerts.fssj'
    complete = rc_site.cli(prefix, 'status', '--root', site)
    anchor = complete['anchor']
    final, = complete['standing_alerts']['operations']
    assert final['state'] == 'verified'
    expected = rc_site.fingerprint(root)
    with running(binary, commissioning_site=root) as (child, port), sync_playwright() as p:
        browser = p.chromium.launch(executable_path=chromium, headless=True)
        try:
            page = browser.new_page()
            requests = []
            errors = []
            origin = f'http://127.0.0.1:{port}'
            page.on('request', lambda req: requests.append(req.url))
            page.on('pageerror', lambda _error: errors.append('page error'))
            page.goto(origin + '/evidence', wait_until='domcontentloaded', timeout=8000)
            expect(page.locator('#metrics')).to_contain_text('Delivery history is incomplete')
            assert page.locator('#metrics .metric-value').all_inner_texts()[-2:] == ['unknown', 'unknown']
            page.locator('[data-view="operations"]').first.click()
            expect(page.locator('#ops-grid, .ops-grid').first).to_contain_text('missing')
            page.goto(origin + '/spatial', wait_until='domcontentloaded', timeout=8000)
            expect(page.locator('#data-workspace')).to_be_visible()
            page.locator('#integrity-open').click()
            expect(page.locator('#detail-body')).to_contain_text('Observed open obligations')
            expect(page.locator('#detail-body')).to_contain_text('missing')
            page.goto(origin, wait_until='domcontentloaded', timeout=8000)
            pane = page.locator('#obligations-body')
            expect(pane).to_contain_text('open_obligations=unknown (observed 0)')
            expect(pane).to_contain_text('standing_coverage=missing')
            assert rc_site.fingerprint(root) == expected
            with journal.open('xb') as stream:
                stream.write(raw[:ends[2]])
            expected = rc_site.fingerprint(root)
            pending = rc_site.cli(prefix, 'status', '--root', root)
            assert pending['anchor'] == anchor
            accepted, = pending['standing_alerts']['operations']
            assert accepted['operation_digest'] == final['operation_digest']
            assert accepted['state'] == 'adapter_accepted'

            def assert_frame(count, status):
                digest = status['standing_alerts']['journal_digest']
                expect(pane).to_contain_text(digest)
                expect(pane).to_contain_text(f'open_obligations={count} ')
                code, _, body = request(port, '/api/live')
                frame = json.loads(body)
                assert code == 200 and frame['read_only'] and not frame['daemon_live']
                assert frame['situation']['authority_root'] == anchor['state_root']
                assert frame['situation']['anchor_commit_sequence'] == anchor['commit_sequence']
                assert frame['obligations_and_holds']['standing_digest'] == digest
                assert frame['obligations_and_holds']['open_obligations'] == count

            assert_frame(1, pending)
            assert rc_site.fingerprint(root) == expected
            torn = ends[2] + 12
            since = time.monotonic_ns()
            with journal.open('ab') as stream:
                stream.write(raw[ends[2]:torn])
            expect(page.locator('#site-label')).to_contain_text('Live evidence unavailable')
            invalidated = (time.monotonic_ns() - since) // 1_000_000
            expect(pane).to_be_empty()
            code, _, body = request(port, '/api/live')
            assert code == 503 and json.loads(body) == {
                'read_only': True, 'state': 'unavailable', 'reason': 'resnapshot_required',
            }
            since = time.monotonic_ns()
            with journal.open('ab') as stream:
                stream.write(raw[torn:])
            expected = rc_site.fingerprint(root)
            assert_frame(0, complete)
            recovered = (time.monotonic_ns() - since) // 1_000_000
            cold = rc_site.cli(prefix, 'status', '--root', root)
            assert cold['anchor'] == anchor and cold['standing_alerts'] == complete['standing_alerts']
            assert requests.count(origin + '/api/live/stream') == 1
            assert all(url.startswith(origin + '/') for url in requests)
            assert not errors and child.poll() is None
        finally:
            browser.close()
    assert rc_site.fingerprint(site) == before and rc_site.fingerprint(root) == expected
    assert journal.read_bytes() == raw
    print(json.dumps(dict(sequence=anchor['commit_sequence'], observations=['unknown', 1, 'unavailable', 0],
                          pending=pending['standing_alerts']['journal_digest'],
                          verified=complete['standing_alerts']['journal_digest'],
                          invalidation_ms=invalidated, recovery_ms=recovered, connections=1), sort_keys=True))


if __name__=='__main__':
    if not __debug__:
        raise SystemExit('Browser checks require Python assertions')
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--chromium',default='/usr/bin/chromium')
    parser.add_argument('--artifacts',type=Path,default=Path('/tmp/fss-dashboard-ui'))
    parser.add_argument('--t22-site', type=Path, help='Stopped synthetic site:t32 fixture only')
    parser.add_argument('--prefix', type=Path, help='Installed companion directory')
    parser.add_argument('--cargo-shim', action='store_true', help='Check the Rust test shim under the build directory')
    parser.add_argument('--expected', choices=['pending', 'verified'])
    parser.add_argument('--replay-into', type=Path, help='New private directory for a stopped verified T22 replay')
    args=parser.parse_args()
    if args.replay_into and args.expected != 'verified':
        parser.error('--replay-into needs a verified synthetic fixture')
    if any((args.t22_site, args.prefix, args.expected, args.cargo_shim)):
        if not all((args.t22_site, args.prefix, args.expected)):
            parser.error('--t22-site, --prefix and --expected must be provided together')
        binary = dashboard_binary(args.prefix, args.cargo_shim)
        check_live(args.chromium, args.prefix, args.t22_site, args.expected, binary)
        if args.replay_into:
            replay_delivery(args.chromium, args.prefix, args.t22_site, args.replay_into, binary)
    else:
        run(args.chromium,args.artifacts)

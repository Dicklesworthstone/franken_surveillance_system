#!/usr/bin/env bash
set -euo pipefail

# RC-T06 (`fss-rc-bridge-epic-tzu2o.16`) / RC-19 (`fss-rc-bridge-epic-tzu2o.7`):
# Unified pure-Rust RFC 8446 TLS 1.3 + X.509 WebPKI E2E verification across:
# 1. OpenSSL 3.x lab-oracle interop (RSA-PSS, ECDSA P-256, Ed25519, IP-SAN UniFi CA+SPKI pin,
#    17 MiB bidirectional stream with RFC 8446 KeyUpdate over std::io & asupersync AsyncTls13Stream).
# 2. Adversarial X.509, SPKI pin mismatch, OpenSSL TLS 1.2 downgrade, HTTPS->HTTP 301 redirect,
#    mid-handshake RST, and slowloris stall fail-closed tests.
# 3. All 6 production transports sharing unified pure-Rust TLS 1.3:
#    RTSPS (`rtsp::tcp`), ONVIF HTTPS (`onvif::http`), UniFi Protect (`unifi_direct::protect_live`),
#    S3 (`s3::`), Notify (`notify::tls13`), and Observer WSS (`observer_net::`).
# 4. Zero `rustls`/`openssl` in production `Cargo.lock` and retirement of `experiments/unifi_tls_*` crates.
# 5. Mandatory 14-field structured JSONL validation.

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
LOG_DIR="${FSS_TEST_LOG_DIR:-$(mktemp -d "${TMPDIR:-/tmp}/fss-rc-t06-e2e.XXXXXX")}"
mkdir -p "$LOG_DIR"
export FSS_TEST_LOG_DIR="$LOG_DIR"
export RCH_ENABLED=false

echo "[RC-T06 E2E] 1/5 Checking zero rustls/openssl in Cargo.lock & retired experiments/unifi_tls_* crates..."
if grep -Eq '^name = "(rustls|openssl)' "$ROOT_DIR/Cargo.lock"; then
  echo "ERROR: forbidden rustls/openssl crate found in production Cargo.lock!" >&2
  exit 1
fi
if find "$ROOT_DIR/experiments" -maxdepth 2 -path '*unifi_tls_*' -name 'Cargo.toml' | grep -q .; then
  echo "ERROR: retired experiments/unifi_tls_*/Cargo.toml still present!" >&2
  exit 1
fi
if grep -q 'unifi_tls_' "$ROOT_DIR/Cargo.toml"; then
  echo "ERROR: retired experiments/unifi_tls_* still listed in root Cargo.toml!" >&2
  exit 1
fi

echo "[RC-T06 E2E] 2/5 Running OpenSSL 3.x lab-oracle interop suite (RSA-PSS, ECDSA, Ed25519, IP-SAN, 17 MiB + KeyUpdate, AsyncTls13Stream)..."
cargo test --locked --offline -j 8 -p fss-reference --test tls13_lab_oracle_interop -- --nocapture

echo "[RC-T06 E2E] 3/5 Running adversarial X.509, pin, TLS 1.2 downgrade, RST, and slowloris suite..."
cargo test --locked --offline -j 8 -p fss-reference --test tls13_adversarial_tests -- --nocapture

echo "[RC-T06 E2E] 4/5 Running 6-transport unified TLS 1.3 unit suites (RTSPS, ONVIF HTTPS, UniFi Protect, S3, Notify, Observer)..."
cargo test --locked --offline -j 8 -p fss-reference --lib -- \
  net::tls13_camera_transport_tests \
  rtsp::tcp \
  onvif::http \
  unifi_direct::protect_live \
  notify::tests::webpki_tls13 \
  s3_upload:: \
  observer_net::realtime_ws::tests

echo "[RC-T06 E2E] 5/5 Validating 14-field structured JSONL logs in $LOG_DIR..."
python3 - "$LOG_DIR" <<'PY'
import glob, json, sys

log_dir = sys.argv[1]
files = sorted(glob.glob(f"{log_dir}/rc_t06_*.jsonl"))
if not files:
    print(f"ERROR: no rc_t06_*.jsonl files produced in {log_dir}", file=sys.stderr)
    sys.exit(1)

required = {
    "ts_ms", "bead_id", "test_name", "step_id", "correlation_id", "plane",
    "seed", "latency_ms", "obligations_open", "input_digest", "output_digest",
    "outcome", "error_code", "detail",
}

total = 0
for path in files:
    with open(path, "r", encoding="utf-8") as fh:
        for lineno, line in enumerate(fh, 1):
            obj = json.loads(line)
            missing = required - set(obj.keys())
            if missing:
                print(f"ERROR: {path}:{lineno} missing fields: {sorted(missing)}", file=sys.stderr)
                sys.exit(1)
            if obj["outcome"] != "pass":
                print(f"ERROR: {path}:{lineno} non-pass outcome: {obj}", file=sys.stderr)
                sys.exit(1)
            total += 1
            print(f"  OK [{obj['test_name']}:{obj['step_id']}] {obj['detail']}")

if total < 8:
    print(f"ERROR: expected >= 8 JSONL verification records, got {total}", file=sys.stderr)
    sys.exit(1)

print(f"[RC-T06 E2E] PASS: {total} structured 14-field JSONL records verified across {len(files)} log files.")
PY

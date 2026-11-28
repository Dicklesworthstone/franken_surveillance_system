#!/usr/bin/env bash
# End-to-end proof for DOC-019 (fss-x4a.5.19):
# Cross-platform service/daemon lifecycle (install/start/stop/status/restart/uninstall,
# macOS launchd plist, Linux systemd unit, supervised foreground mode), least-privilege
# non-root service-user & POSIX permission enforcement, real DaemonSupervisor bounded
# region-aware drain with zero orphan tasks/obligations, bounded log & audit epoch
# rotation, unclean crash recovery + 1-byte snapshot tamper refusal, and zero leaks.
set -euo pipefail

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
# shellcheck source=scripts/e2e/lib.sh
source "${SCRIPT_DIR}/lib.sh"
_E2E_SCRIPT_PATH="scripts/e2e/doc_019_service_daemon_lifecycle.sh"

e2e_init "doc_019_service_daemon_lifecycle" "fss-x4a.5.19" "$@"

ROOT="$(cd "${SCRIPT_DIR}/../.." && pwd)"
TOOLCHAIN="$(sed -n 's/^channel *= *"\(.*\)"/\1/p' "$ROOT/rust-toolchain.toml" 2>/dev/null || true)"
if [[ -n "$TOOLCHAIN" ]]; then RUN=(rustup run "$TOOLCHAIN"); else RUN=(); fi

e2e_step "daemon_service_lifecycle_unit_suite" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-daemon --lib service_lifecycle -- --nocapture
e2e_expect_exit "daemon_service_lifecycle_unit_suite" 0

e2e_step "doc_019_service_daemon_lifecycle_contract" -- \
  env CARGO_NET_OFFLINE=true RUSTUP_AUTO_INSTALL=0 RCH_SHIM_LOCAL_IDE="${RCH_SHIM_LOCAL_IDE:-1}" \
  "${RUN[@]}" cargo --offline test --locked -q -p fss-daemon --test doc_019_service_daemon_lifecycle_contract -- --nocapture
e2e_expect_exit "doc_019_service_daemon_lifecycle_contract" 0

e2e_step "semantic_plane_checker" -- python3 "$ROOT/scripts/semantic_plane_checker.py"
e2e_expect_exit "semantic_plane_checker" 0

e2e_step "asupersync_concurrency_guard" -- python3 "$ROOT/scripts/asupersync_concurrency_guard.py"
e2e_expect_exit "asupersync_concurrency_guard" 0

e2e_summary

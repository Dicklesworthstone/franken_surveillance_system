# Service and Daemon Lifecycle (`DOC-019` / `fss-x4a.5.19`)

## Purpose and Scope

This document describes the pure-Rust service and daemon lifecycle controller implemented in
[`crates/fss-runtime/src/service_lifecycle.rs`](../crates/fss-runtime/src/service_lifecycle.rs),
its canonical operator CLI surface [`crates/fss-cli/src/service_cmd.rs`](../crates/fss-cli/src/service_cmd.rs)
(`fss service validate-spec`, `fss service render-unit`, and `fss service inspect-checkpoint`),
verified by [`crates/fss-runtime/tests/doc_019_service_lifecycle.rs`](../crates/fss-runtime/tests/doc_019_service_lifecycle.rs),
[`crates/fss-cli/tests/doc_019_service_cli_e2e_contract.rs`](../crates/fss-cli/tests/doc_019_service_cli_e2e_contract.rs),
and [`scripts/e2e/doc_019_service_lifecycle.sh`](../scripts/e2e/doc_019_service_lifecycle.sh).

It provides deterministic, explicit-authority control over:

- **Lifecycle operations:** `install`, `start`, `start_supervised_foreground`, `status`,
  `stop`, `restart`, `crash_recover`, `rotate_logs`, `migrate_config_generation`, and `uninstall`.
- **Supported platforms:** `LinuxSystemd`, `MacOsLaunchd`, `WindowsService`,
  `SupervisedForeground`, and `ContainerInit` (plus fail-closed `Unsupported` rejection with
  explicit repair guidance).
- **Region-aware shutdown and bounded drain:** composes real `AuthorityCx`, `RegionTree`
  (`ProcessRegion` -> `PropertyRegion` -> `OperationsRegion`), `CancellationLifecycle`,
  `obligation::new_obligation`, and `obligation::tree_report`. Cooperative drains within
  `drain_timeout_ns` emit a bottom-up `QuiescenceProof` with zero leaked obligations;
  non-cooperative drain timeouts never claim clean stop and transition honestly to
  `IndeterminateReconciliationRequired` with an `INV-006` durable reconciliation note and
  immediate lease-fence revocation.
- **Split-brain prevention and crash recovery:** acquires exclusive daemon leases via
  `LeaseRegistry` with strictly monotone fence tokens. Abrupt crashes (`CrashRecoveryPending`)
  quarantine uncommitted staged spool objects while preserving the last root-last canonical
  `published_root_digest` anchor verbatim and permanently revoking the crashed fence.
- **Hardened security, permissions, resource limits, and bounded log rotation:** rejects
  `root`/`SYSTEM`/UID-0 accounts, permissive umasks (`& 0o007 != 0o007`), world-accessible
  modes, `no_new_privileges == false`, ambient environment secrets, shell metacharacters,
  POSIX path whitespace injection (preventing `ExecStart=` / `ReadWritePaths=` splitting),
  `..` path traversal, mutable `"latest"` generations, `INV-032` lab-tainted artifacts,
  generation downgrades, and unredacted secret-bearing log lines. Caps log disk usage strictly
  at `max_total_disk_bytes` and throttles restart storms via `max_restart_burst`.
- **Canonical binary checkpointing (`SVLC` v1):** deterministic serialization with trailing
  SHA-256 integrity tag rejecting magic mismatch, unknown versions, invalid platform or state
  tags, truncation, and payload tampering.
- **Canonical operator CLI (`fss service`):**
  - `fss service validate-spec --spec <file> --json` — validates a bounded JSON `ServiceInstallSpec` and reports its canonical `fss.service_lifecycle_spec.v1` digest without host side effects.
  - `fss service render-unit --spec <file> --json` — validates and deterministically renders hardened `systemd`, `launchd`, Windows SCM, supervised foreground, or container-init descriptors (`host_activation_performed = false`).
  - `fss service inspect-checkpoint --checkpoint <file> --json` — verifies and inspects canonical `SVLC` v1 binary checkpoints fail-closed.

## Prometheus listener lifecycle

The optional `PrometheusMetricsServer` binds to loopback by default. The owner must explicitly
permit a non-loopback bind. Starting a server requires a positive `socket_timeout` representable
in runtime nanoseconds. The default is 500 ms. One deadline covers the entire accepted scrape,
including partial reads, rendering and short writes. A client cannot extend it by sending
additional bytes. A request needs a complete header terminator within 4,096 bytes. Incomplete
headers and timeouts close the connection without starting a response.

The worker handles one stream at a time. It pins an immutable snapshot before formatting and
releases the store lock before rendering or writing. A nonblocking socket poll that needs more
time yields to the Asupersync timer for at most 5 ms or the remaining budget, whichever is
shorter. Stopping the server requests cancellation and signals the pending wait. The worker
drops the stream and listener before the region finishes draining. This library API does not
enable an endpoint by default.

The RC-T05 runner checks production daemon sources with
`python3 scripts/asupersync_concurrency_guard.py --daemon-only`. The focused RC-94 tests exercise
partial headers, the size limit, expiry at a virtual clock jump, and idle and connected drains.

```sh
cargo test --locked -p fss-daemon --lib --test adapter_matrix_e2e rc_94_
```

## Registered Digest Domains

Registered in [`registries/DIGEST_DOMAINS.md`](../registries/DIGEST_DOMAINS.md):

| Stable ID | Digest Domain | Type |
| --- | --- | --- |
| `SCHEMA-DOMAIN-SERVICE-LIFECYCLE-SPEC-001` | `fss.service_lifecycle_spec.v1` | `fss_runtime::service_lifecycle::ServiceInstallSpec` |
| `SCHEMA-DOMAIN-SERVICE-LIFECYCLE-RECEIPT-001` | `fss.service_lifecycle_receipt.v1` | `fss_runtime::service_lifecycle::ServiceLifecycleReceipt` |
| `SCHEMA-DOMAIN-SERVICE-LIFECYCLE-AUDIT-001` | `fss.service_lifecycle_audit.v1` | `fss_runtime::service_lifecycle::ServiceLifecycleAudit` |

## Honest Claim Boundary

Passing `scripts/e2e/doc_019_service_lifecycle.sh` certifies the deterministic pure-Rust
service-lifecycle state machine, hardened cross-platform descriptor generation, region-aware
bounded drain, lease fencing, root-last crash-tail quarantine, bounded log rotation,
permission/resource/secret validation, and `SVLC` v1 checkpoint integrity (`host_activation_performed = false`).
It does **not** invoke live host `systemctl`, `launchctl`, or Windows SCM daemons directly;
activating a rendered descriptor on a physical host remains an explicit operator deployment step.

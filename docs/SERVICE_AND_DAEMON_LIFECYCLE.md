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

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable, clippy::disallowed_methods))]
//! The FSS explicit-authority runtime core (FSS-021 slice 1, bead fss-x4a.8.1;
//! import record IMP-AS-CANCEL-001, admission gate INT-AS-001).
//!
//! Composition, not reinvention: the Asupersync `Cx` is the cancellation and
//! capability substrate underneath, and `fss-core`'s region hierarchy
//! (`RegionTree`/`ContextAuthority`) owns structural scoping above it. What
//! this crate adds is the layer FSS's charter requires between the two:
//!
//! * **Explicit authority, never ambient.** Every `AuthorityCx` is
//!   constructed explicitly and passed by value; there is deliberately no
//!   `Cx::current`-style ambient lookup here. The asupersync ambient API
//!   exists but is not surfaced by this crate.
//! * **Typed cancellation, four-valued.** The cancellation state machine is
//!   request → drain → finalize with outcomes `Completed | Cancelled |
//!   Failed | Indeterminate`; non-cooperative work ends `Indeterminate`,
//!   never silently dropped-as-cancelled or timeout-as-success (the import
//!   record's failure boundary, verbatim).
//! * **Budgets are spent, obligations are tracked.** A budget only ever
//!   decrements to a typed exhaustion state; the obligation leak oracle
//!   names every non-terminal obligation at region finalize.
//!
//! Reference behavior is deterministic: no clock of its own, no RNG, no
//! ambient authority, no leaked state on any path. Laboratory schedule
//! control (virtual time) composes through asupersync's lab modules and is
//! not re-implemented here.

/// Affine double-entry budget conservation monoid and RAII reservations (`RC-90`, `RC-T83`).
pub mod affine_escrow;
/// Structured Asupersync 0.5.0 region runner, scoped non-detached workers, and `Cx` boundaries.
pub mod asupersync_ops;
pub mod authority;
/// Bounded deterministic scalar BOCPD regime monitor for advisory adaptation (`DOC-049`).
pub mod bocpd_regime;
pub mod budget;
pub mod cancellation;
/// Versioned configuration generations, dry-run migrations, rollback, owner-authorized device enrollment, capability grant/revocation, and zero-secret generated examples (`DOC-018`).
pub mod config_lifecycle;
/// Mazurkiewicz-trace DPOR and §6.15 Hierarchical Delta Debugging schedule shrinker (`RC-94`, `RC-T87`).
pub mod dpor_lab;
/// Native blocking-pool handoff with an explicit completion drain.
pub mod drained_blocking;
pub mod effect;
pub mod effect_journal;
pub mod execution;
pub mod grant;
pub mod lease;
/// Live preview bounded fan-out engine (FSS-057).
pub mod live_preview;
/// Closed-world MCP escape-hatch prohibition guard (FSS-180).
pub mod mcp_escape_guard;
/// Durable application-owned task projection over MCP (FSS-178).
pub mod mcp_task;
/// Deterministic cross-platform service and daemon lifecycle controller (`DOC-019`, `fss-x4a.5.19`).
pub mod service_lifecycle;

/// Sealed laboratory-oracle surface: excluded from production builds
/// (feature `lab-oracle` is never default; tests compile it for the
/// deterministic reference suites).
#[cfg(any(feature = "lab-oracle", test))]
pub mod lab;
/// Seven-zone network isolation, capability/generation destination allowlists, anti-SSRF DNS pinning, and compromise containment (`DOC-007`).
pub mod network_zone;
pub mod obligation;
/// Privacy-safe tracing, append-only hash-chained audit, multidimensional health telemetry, and bounded metrics (`DOC-044`).
pub mod observability;
/// Typed semantic subject fabric with separate packet, authority, and reasoning service classes (`DOC-050`).
pub mod semantic_subject;
pub mod tcp_ingress;

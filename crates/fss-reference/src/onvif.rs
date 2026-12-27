#![forbid(unsafe_code)]
//! Bounded, owner-authorized ONVIF Media1/Media2 onboarding (FSS-043, FSS-044).
//!
//! Discovery advertisements are candidate observations, never network or credential grants.
//! This subset reads service discovery, profiles, and a selected stream URI through explicitly
//! pinned HTTP routes. The caller owns time, cancellation, credentials, entropy, and budgets.
//! Stream capture remains the separately approved native RTSP acquisition path.
//!
//! These read-only Media1/Media2 lanes do not establish Profile T or device conformance. The
//! explicit UsernameToken lane uses camera UTC only for authentication freshness. HTTPS,
//! imaging changes, PTZ, and device provisioning are not implemented here.
//! A separately approved bounded PullPoint lane owns transient subscriptions. Both native event
//! responses and owner-supplied XML can be retained and verified through the metadata module.

pub mod authentication;
/// Optional source-free stable operation fence against duplicate native Create dispatch.
pub mod capture_operation;
pub mod client;
/// Durable subscription intent, exact responses and restart discovery under fresh authority.
pub mod control;
mod custody;
pub mod http;
/// Immutable owner-attributed vendor-event imports and independent retained-source verification.
pub mod metadata;
/// Two-phase, leased, immutable-generation ONVIF Profile T Media2 configuration engine (FSS-045).
pub mod profile_t;
/// Two-phase, leased, keepout-enforced ONVIF PTZ effect coordinator (FSS-050).
pub mod ptz_lease;
/// Bounded native event subscriptions under explicit lifecycle and transport authority.
pub mod pullpoint;
/// Capability-scoped, CIDR-bounded, anti-SSRF ONVIF WS-Discovery state machine & live probe (FSS-043).
pub mod scoped_discovery;
pub mod snapshot;
pub mod wire;

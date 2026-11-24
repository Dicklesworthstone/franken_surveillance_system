#![forbid(unsafe_code)]
//! Capability-scoped, CIDR-bounded, anti-SSRF ONVIF WS-Discovery state machine and
//! live loopback/unicast UDP probe runner (`FSS-043` / `fss-x4a.11.1`; `INV-005`, `INV-007`,
//! `INV-016`, `INV-024`, `INV-062`).
//!
//! ## Architectural guarantees
//!
//! - **Scoped owner authority only:** Discovery requires explicit `CAP-ONVIF-DISCOVER-SCOPED-001`
//!   and one or more RFC 1918 private or loopback CIDR blocks with prefix length `16..=32`
//!   (broad internet scans `/0..=/15` and public CIDRs are refused fail-closed).
//! - **Anti-SSRF & anti-spoofing XAddr validation:** Every `XAddrs` URI advertised in a
//!   WS-Discovery `ProbeMatch` is parsed without regex or external crates, rejecting embedded
//!   credentials (`@`), non-`http(s)` schemes, cloud metadata/unconditionally-denied IPs,
//!   out-of-scope IPs, and cross-host spoofing where the advertised host disagrees with the
//!   responder IP.
//! - **Honest negative evidence (`INV-005`, `INV-016`):** Zero responders produces
//!   `DiscoveryOutcomeKind::ZeroRespondersNegativeEvidence` with `absence_certifiable = false`;
//!   a silent UDP probe NEVER certifies absence of cameras on the network.
//! - **Candidate-only boundary:** Every admitted candidate carries `grants_effect_authority = false`
//!   and grants zero credentials, network routes, or RTSP stream authorization.

use std::collections::BTreeMap;
use std::fmt;
use std::net::{Ipv4Addr, SocketAddr, SocketAddrV4, UdpSocket};
use std::sync::atomic::{AtomicBool, Ordering};
use std::time::{Duration, Instant};

use fss_core::effect::EffectAuthority;
use fss_core::network_zones::{Ipv4AddrPure, Ipv4Cidr};
use fss_core::{CanonicalEncoder, ContentDigest, ResourcePressure, TimestampNs};

use crate::discovery::standards::{build_wsdiscovery_probe, parse_wsd_match};

/// Registered digest domain for scoped ONVIF discovery receipts
/// (`SCHEMA-DOMAIN-ONVIF-SCOPED-DISCOVERY-001`).
pub const SCOPED_ONVIF_DISCOVERY_RECEIPT_DOMAIN: &str = "fss.onvif.scoped_discovery_receipt.v1";

/// Required capability identity authorizing scoped ONVIF discovery.
pub const CAP_ONVIF_DISCOVER: &str = "CAP-ONVIF-DISCOVER-SCOPED-001";

/// Hard upper bound on allowed CIDR scopes in one discovery policy.
pub const MAX_DISCOVERY_CIDRS: usize = 16;

/// Hard upper bound on received UDP datagrams processed in one bounded sweep.
pub const MAX_DISCOVERY_DATAGRAMS: usize = 256;

/// Hard upper bound on distinct admitted ONVIF candidates in one sweep.
pub const MAX_DISCOVERY_CANDIDATES: usize = 64;

/// Maximum raw WS-Discovery XML packet bytes admitted per datagram.
pub const MAX_WSD_DATAGRAM_BYTES: usize = 4096;

/// Minimum allowed CIDR prefix length for ONVIF LAN discovery (`/16..=/32` — no broad scans!).
pub const MIN_ONVIF_DISCOVERY_PREFIX_LEN: u8 = 16;

/// Immutable, generation-pinned scope policy governing one bounded ONVIF discovery sweep (`FSS-043`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedOnvifDiscoveryPolicy {
    /// Immutable policy generation (`>= 1`).
    pub policy_generation: u64,
    /// Acting principal label.
    pub principal: String,
    /// Owner-authorized local RFC1918/loopback CIDRs (`1..=16`, prefix `16..=32`).
    pub allowed_cidrs: Vec<Ipv4Cidr>,
    /// Hard datagram reception ceiling (`1..=MAX_DISCOVERY_DATAGRAMS`).
    pub max_datagrams: usize,
    /// Hard admitted candidate ceiling (`1..=MAX_DISCOVERY_CANDIDATES`).
    pub max_candidates: usize,
    /// Bounded probe receive window in milliseconds (`50..=15_000`).
    pub probe_window_ms: u64,
    /// If true, advertised `XAddrs` host IP must exactly match the UDP responder IP (defeats
    /// cross-host SSRF redirection via forged WS-Discovery XML).
    pub require_xaddr_matches_responder: bool,
    /// Canonical policy digest.
    pub policy_digest: ContentDigest,
}

impl ScopedOnvifDiscoveryPolicy {
    /// Validates and seals an immutable [`ScopedOnvifDiscoveryPolicy`].
    #[allow(clippy::too_many_arguments)]
    pub fn seal(
        policy_generation: u64,
        principal: impl Into<String>,
        allowed_cidrs: Vec<Ipv4Cidr>,
        max_datagrams: usize,
        max_candidates: usize,
        probe_window_ms: u64,
        require_xaddr_matches_responder: bool,
    ) -> Result<Self, ScopedDiscoveryError> {
        let principal = principal.into();
        if principal.is_empty() || principal.len() > 128 || principal.chars().any(char::is_control)
        {
            return Err(ScopedDiscoveryError::InvalidPolicy("invalid principal"));
        }
        if policy_generation == 0 {
            return Err(ScopedDiscoveryError::InvalidPolicy(
                "policy_generation must be >= 1",
            ));
        }
        if allowed_cidrs.is_empty() || allowed_cidrs.len() > MAX_DISCOVERY_CIDRS {
            return Err(ScopedDiscoveryError::InvalidPolicy(
                "allowed_cidrs must have 1..=16 entries",
            ));
        }
        for cidr in &allowed_cidrs {
            if cidr.prefix_len < MIN_ONVIF_DISCOVERY_PREFIX_LEN {
                return Err(ScopedDiscoveryError::BroadScanForbidden);
            }
            if cidr.network.is_unconditionally_denied() {
                return Err(ScopedDiscoveryError::PublicOrBlockedScopeForbidden);
            }
            if !cidr.network.is_rfc1918_private() && !cidr.network.is_loopback() {
                return Err(ScopedDiscoveryError::PublicOrBlockedScopeForbidden);
            }
        }
        if max_datagrams == 0 || max_datagrams > MAX_DISCOVERY_DATAGRAMS {
            return Err(ScopedDiscoveryError::InvalidPolicy(
                "max_datagrams must be in 1..=256",
            ));
        }
        if max_candidates == 0 || max_candidates > MAX_DISCOVERY_CANDIDATES {
            return Err(ScopedDiscoveryError::InvalidPolicy(
                "max_candidates must be in 1..=64",
            ));
        }
        if !(50..=15_000).contains(&probe_window_ms) {
            return Err(ScopedDiscoveryError::InvalidPolicy(
                "probe_window_ms must be in 50..=15000",
            ));
        }

        let mut policy = Self {
            policy_generation,
            principal,
            allowed_cidrs,
            max_datagrams,
            max_candidates,
            probe_window_ms,
            require_xaddr_matches_responder,
            policy_digest: ContentDigest::sha256(b""),
        };
        policy.policy_digest = compute_policy_digest(&policy);
        Ok(policy)
    }

    /// True iff `ip` falls inside an owner-authorized scope and is not unconditionally blocked.
    #[must_use]
    pub fn admits_ip(&self, ip: Ipv4AddrPure) -> bool {
        if ip.is_unconditionally_denied() {
            return false;
        }
        self.allowed_cidrs.iter().any(|cidr| cidr.contains(ip))
    }
}

/// Disposition recorded for each individual UDP datagram inspected during a sweep.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum DiscoveryDatagramDisposition {
    /// Admitted as a new bounded ONVIF device candidate (candidate-only, zero authority).
    AdmittedCandidate,
    /// Already observed `(responder_ip, canonical_xaddr)`; deduplicated cleanly.
    Deduplicated,
    /// UDP source IP fell outside owner-authorized CIDR allowlist.
    RejectedOutOfScopeResponder,
    /// `XAddrs` contained credentialed URI, non-HTTP scheme, SSRF/metadata IP, or spoofed host.
    RejectedSpoofedOrSsrfXAddr,
    /// Valid WS-Discovery XML but not an ONVIF `NetworkVideoTransmitter` / streaming scope.
    RejectedNonOnvifDevice,
    /// Malformed, non-UTF-8, or oversized (`> 4096` bytes) datagram.
    RejectedMalformedOrOversized,
}

/// Terminal semantic outcome of a scoped ONVIF discovery sweep.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DiscoveryOutcomeKind {
    /// One or more in-scope ONVIF candidates were observed (unverified device claims only).
    CandidatesObserved,
    /// Sweep completed cleanly with zero in-scope ONVIF responders (`absence_certifiable = false`!).
    ZeroRespondersNegativeEvidence,
    /// Sweep reached bounded datagram or candidate cap; retained validated prefix is preserved.
    BudgetBoundedPartial,
    /// Sweep stopped cleanly on cooperative cancellation (`request -> drain -> finalize`).
    Cancelled,
    /// Sweep refused or halted fail-closed under `ResourcePressure::Critical`.
    DegradedPressureRefused,
}

impl DiscoveryOutcomeKind {
    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::CandidatesObserved => 1,
            Self::ZeroRespondersNegativeEvidence => 2,
            Self::BudgetBoundedPartial => 3,
            Self::Cancelled => 4,
            Self::DegradedPressureRefused => 5,
        }
    }
}

/// One validated, candidate-only ONVIF discovery observation (grants ZERO network or credential authority).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct OnvifDiscoveredCandidate {
    /// Verified in-scope responder IPv4 address.
    pub responder_ip: Ipv4AddrPure,
    /// Verified credential-free, in-scope HTTP(S) `XAddr` device service URL.
    pub canonical_xaddr: String,
    /// Advertised ONVIF scopes (bounded device claims, never trusted truth).
    pub scopes: Vec<String>,
    /// Advertised WS-Discovery types.
    pub types: Vec<String>,
    /// SHA-256 digest of the exact raw WS-Discovery XML datagram bytes (custody provenance).
    pub raw_datagram_digest: ContentDigest,
    /// Explicit observation timestamp.
    pub observed_at: TimestampNs,
    /// Always `false`: a discovered candidate NEVER grants network, stream, or credential authority.
    pub grants_authority: bool,
}

/// Immutable, tamper-evident scoped ONVIF discovery receipt
/// (`SCHEMA-DOMAIN-ONVIF-SCOPED-DISCOVERY-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ScopedOnvifDiscoveryReceipt {
    /// Governing immutable policy digest.
    pub policy_digest: ContentDigest,
    /// Policy generation pinned at sweep start.
    pub policy_generation: u64,
    /// Acting principal label.
    pub principal: String,
    /// Sweep start timestamp.
    pub started_at: TimestampNs,
    /// Sweep finalization timestamp.
    pub finalized_at: TimestampNs,
    /// Explicit non-collapsed terminal outcome.
    pub outcome: DiscoveryOutcomeKind,
    /// Total UDP datagrams received and evaluated.
    pub datagrams_received: usize,
    /// Count of out-of-scope responders rejected.
    pub rejected_out_of_scope: usize,
    /// Count of SSRF / spoofed / credentialed XAddr packets rejected.
    pub rejected_spoofed_or_ssrf: usize,
    /// Count of non-ONVIF WS-Discovery responders excluded.
    pub rejected_non_onvif: usize,
    /// Count of malformed / oversized packets rejected.
    pub rejected_malformed: usize,
    /// Count of duplicate candidate advertisements collapsed.
    pub deduplicated_count: usize,
    /// Canonically ordered admitted candidates (`(responder_ip, canonical_xaddr)` order).
    pub candidates: Vec<OnvifDiscoveredCandidate>,
    /// Always `false`: zero responders NEVER certifies physical camera absence (`INV-005`).
    pub absence_certifiable: bool,
    /// Always `false`: discovery NEVER grants network, RTSP, or effect authority.
    pub grants_effect_authority: bool,
    /// Canonical SHA-256 receipt digest under [`SCOPED_ONVIF_DISCOVERY_RECEIPT_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl ScopedOnvifDiscoveryReceipt {
    /// Independently verifies receipt digest integrity and constitutional non-laundering bounds.
    pub fn verify(&self) -> Result<(), ScopedDiscoveryError> {
        if self.absence_certifiable || self.grants_effect_authority {
            return Err(ScopedDiscoveryError::ReceiptTampered);
        }
        if self.candidates.iter().any(|c| c.grants_authority) {
            return Err(ScopedDiscoveryError::ReceiptTampered);
        }
        if compute_receipt_digest(self) != self.receipt_digest {
            return Err(ScopedDiscoveryError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed fail-closed errors emitted by scoped ONVIF discovery.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ScopedDiscoveryError {
    /// Policy failed structural bounds.
    InvalidPolicy(&'static str),
    /// Broad CIDR scanning (`/0..=/15`) is constitutionally forbidden.
    BroadScanForbidden,
    /// Public internet or unconditionally blocked metadata/broadcast scope forbidden.
    PublicOrBlockedScopeForbidden,
    /// Caller lacked exact `CAP-ONVIF-DISCOVER-SCOPED-001` capability or mismatched principal.
    Unauthorized(&'static str),
    /// Caller's expected policy generation did not match active policy generation.
    StalePolicyGeneration {
        /// Caller-expected generation.
        expected: u64,
        /// Active policy generation.
        active: u64,
    },
    /// Critical host resource pressure refused starting a discovery sweep.
    ResourcePressureRefused,
    /// Cooperative cancellation was already active before starting the sweep.
    Cancelled,
    /// Monotonic clock regressed.
    ClockRegressed,
    /// Target probe endpoint fell outside the policy's allowed CIDRs.
    ProbeTargetOutOfScope,
    /// Local UDP socket I/O error.
    SocketIo(String),
    /// Receipt digest verification or invariant check failed.
    ReceiptTampered,
}

impl ScopedDiscoveryError {
    /// Registered stable error identity.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::BroadScanForbidden
            | Self::PublicOrBlockedScopeForbidden
            | Self::Unauthorized(_)
            | Self::ProbeTargetOutOfScope => "ERR-AUTH-DENIED-001",
            Self::StalePolicyGeneration { .. } => "ERR-PRECONDITION-STALE-001",
            Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            Self::Cancelled => "ERR-QUIESCENCE-001",
            Self::InvalidPolicy(_)
            | Self::ClockRegressed
            | Self::SocketIo(_)
            | Self::ReceiptTampered => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for ScopedDiscoveryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for ScopedDiscoveryError {}

/// Deterministic sans-IO scoped ONVIF WS-Discovery session (`FSS-043`).
#[derive(Clone, Debug)]
pub struct ScopedOnvifDiscoverySession {
    policy: ScopedOnvifDiscoveryPolicy,
    started_at: TimestampNs,
    last_ts: TimestampNs,
    datagrams_received: usize,
    rejected_out_of_scope: usize,
    rejected_spoofed_or_ssrf: usize,
    rejected_non_onvif: usize,
    rejected_malformed: usize,
    deduplicated_count: usize,
    budget_hit: bool,
    cancelled: bool,
    pressure_halted: bool,
    candidates: BTreeMap<(Ipv4AddrPure, String), OnvifDiscoveredCandidate>,
}

impl ScopedOnvifDiscoverySession {
    /// Starts a capability-verified, generation-pinned scoped ONVIF discovery session.
    pub fn start(
        policy: ScopedOnvifDiscoveryPolicy,
        expected_generation: u64,
        authority: &EffectAuthority,
        now: TimestampNs,
        pressure: ResourcePressure,
        cancelled: bool,
    ) -> Result<Self, ScopedDiscoveryError> {
        if cancelled {
            return Err(ScopedDiscoveryError::Cancelled);
        }
        if pressure == ResourcePressure::Critical {
            return Err(ScopedDiscoveryError::ResourcePressureRefused);
        }
        if authority.capability != CAP_ONVIF_DISCOVER {
            return Err(ScopedDiscoveryError::Unauthorized(
                "requires CAP-ONVIF-DISCOVER-SCOPED-001",
            ));
        }
        if authority.principal != policy.principal {
            return Err(ScopedDiscoveryError::Unauthorized(
                "authority principal does not match policy principal",
            ));
        }
        if expected_generation != policy.policy_generation {
            return Err(ScopedDiscoveryError::StalePolicyGeneration {
                expected: expected_generation,
                active: policy.policy_generation,
            });
        }
        Ok(Self {
            policy,
            started_at: now,
            last_ts: now,
            datagrams_received: 0,
            rejected_out_of_scope: 0,
            rejected_spoofed_or_ssrf: 0,
            rejected_non_onvif: 0,
            rejected_malformed: 0,
            deduplicated_count: 0,
            budget_hit: false,
            cancelled: false,
            pressure_halted: false,
            candidates: BTreeMap::new(),
        })
    }

    /// Governing policy.
    #[must_use]
    pub const fn policy(&self) -> &ScopedOnvifDiscoveryPolicy {
        &self.policy
    }

    /// Ingests one received UDP datagram, enforcing scope CIDRs, XML bounds, ONVIF camera type,
    /// anti-SSRF/anti-spoofing `XAddrs` rules, deduplication, and bounded budgets.
    pub fn ingest_datagram(
        &mut self,
        responder_ip: Ipv4AddrPure,
        raw_bytes: &[u8],
        now: TimestampNs,
        pressure: ResourcePressure,
        cancelled: bool,
    ) -> Result<DiscoveryDatagramDisposition, ScopedDiscoveryError> {
        if now < self.last_ts {
            return Err(ScopedDiscoveryError::ClockRegressed);
        }
        self.last_ts = now;
        if cancelled {
            self.cancelled = true;
            return Err(ScopedDiscoveryError::Cancelled);
        }
        if pressure == ResourcePressure::Critical {
            self.pressure_halted = true;
            return Err(ScopedDiscoveryError::ResourcePressureRefused);
        }
        if self.datagrams_received >= self.policy.max_datagrams {
            self.budget_hit = true;
            return Ok(DiscoveryDatagramDisposition::RejectedMalformedOrOversized);
        }
        self.datagrams_received += 1;

        if !self.policy.admits_ip(responder_ip) {
            self.rejected_out_of_scope += 1;
            return Ok(DiscoveryDatagramDisposition::RejectedOutOfScopeResponder);
        }
        if raw_bytes.is_empty() || raw_bytes.len() > MAX_WSD_DATAGRAM_BYTES {
            self.rejected_malformed += 1;
            return Ok(DiscoveryDatagramDisposition::RejectedMalformedOrOversized);
        }

        let Some(wsd) = parse_wsd_match(&responder_ip.to_text(), raw_bytes) else {
            self.rejected_malformed += 1;
            return Ok(DiscoveryDatagramDisposition::RejectedMalformedOrOversized);
        };
        if !wsd.is_onvif_camera() {
            self.rejected_non_onvif += 1;
            return Ok(DiscoveryDatagramDisposition::RejectedNonOnvifDevice);
        }

        // Validate every XAddr token; reject credentialed, non-HTTP, SSRF, or spoofed-host URIs!
        let mut admitted_xaddr: Option<String> = None;
        for block in &wsd.xaddrs {
            for token in block.split_ascii_whitespace() {
                if let Some(valid_uri) = validate_onvif_xaddr(token, responder_ip, &self.policy) {
                    admitted_xaddr = Some(valid_uri);
                    break;
                }
            }
            if admitted_xaddr.is_some() {
                break;
            }
        }
        let Some(canonical_xaddr) = admitted_xaddr else {
            self.rejected_spoofed_or_ssrf += 1;
            return Ok(DiscoveryDatagramDisposition::RejectedSpoofedOrSsrfXAddr);
        };

        let key = (responder_ip, canonical_xaddr.clone());
        if self.candidates.contains_key(&key) {
            self.deduplicated_count += 1;
            return Ok(DiscoveryDatagramDisposition::Deduplicated);
        }
        if self.candidates.len() >= self.policy.max_candidates {
            self.budget_hit = true;
            return Ok(DiscoveryDatagramDisposition::Deduplicated);
        }

        let candidate = OnvifDiscoveredCandidate {
            responder_ip,
            canonical_xaddr,
            scopes: wsd.scopes,
            types: wsd.types,
            raw_datagram_digest: ContentDigest::sha256(raw_bytes),
            observed_at: now,
            grants_authority: false,
        };
        self.candidates.insert(key, candidate);
        Ok(DiscoveryDatagramDisposition::AdmittedCandidate)
    }

    /// Marks cooperative cancellation (`request -> drain -> finalize`) while retaining any already
    /// validated prefix observations.
    pub fn mark_cancelled(&mut self, now: TimestampNs) -> Result<(), ScopedDiscoveryError> {
        if now < self.last_ts {
            return Err(ScopedDiscoveryError::ClockRegressed);
        }
        self.last_ts = now;
        self.cancelled = true;
        Ok(())
    }

    /// Finalizes the sweep into an immutable, tamper-evident [`ScopedOnvifDiscoveryReceipt`].
    #[must_use]
    pub fn finalize(self, finalized_at: TimestampNs) -> ScopedOnvifDiscoveryReceipt {
        let finalized = if finalized_at < self.last_ts {
            self.last_ts
        } else {
            finalized_at
        };
        let candidates: Vec<OnvifDiscoveredCandidate> = self.candidates.into_values().collect();
        let outcome = if self.cancelled {
            DiscoveryOutcomeKind::Cancelled
        } else if self.pressure_halted {
            DiscoveryOutcomeKind::DegradedPressureRefused
        } else if self.budget_hit {
            DiscoveryOutcomeKind::BudgetBoundedPartial
        } else if candidates.is_empty() {
            DiscoveryOutcomeKind::ZeroRespondersNegativeEvidence
        } else {
            DiscoveryOutcomeKind::CandidatesObserved
        };

        let mut receipt = ScopedOnvifDiscoveryReceipt {
            policy_digest: self.policy.policy_digest,
            policy_generation: self.policy.policy_generation,
            principal: self.policy.principal,
            started_at: self.started_at,
            finalized_at: finalized,
            outcome,
            datagrams_received: self.datagrams_received,
            rejected_out_of_scope: self.rejected_out_of_scope,
            rejected_spoofed_or_ssrf: self.rejected_spoofed_or_ssrf,
            rejected_non_onvif: self.rejected_non_onvif,
            rejected_malformed: self.rejected_malformed,
            deduplicated_count: self.deduplicated_count,
            candidates,
            absence_certifiable: false,
            grants_effect_authority: false,
            receipt_digest: ContentDigest::sha256(b""),
        };
        receipt.receipt_digest = compute_receipt_digest(&receipt);
        receipt
    }
}

/// Executes a bounded live UDP WS-Discovery probe to an explicitly allowlisted target address
/// (e.g. a local loopback test responder or scoped LAN unicast target), validating every response
/// through [`ScopedOnvifDiscoverySession`].
#[allow(clippy::too_many_arguments)]
pub fn run_scoped_udp_probe(
    policy: ScopedOnvifDiscoveryPolicy,
    expected_generation: u64,
    authority: &EffectAuthority,
    bind_ip: Ipv4Addr,
    target: SocketAddrV4,
    started_at: TimestampNs,
    pressure: ResourcePressure,
    cancel: &AtomicBool,
) -> Result<ScopedOnvifDiscoveryReceipt, ScopedDiscoveryError> {
    let target_ip = Ipv4AddrPure(target.ip().octets());
    if !policy.admits_ip(target_ip) {
        return Err(ScopedDiscoveryError::ProbeTargetOutOfScope);
    }
    let mut session = ScopedOnvifDiscoverySession::start(
        policy,
        expected_generation,
        authority,
        started_at,
        pressure,
        cancel.load(Ordering::Acquire),
    )?;

    let sock = UdpSocket::bind(SocketAddrV4::new(bind_ip, 0))
        .map_err(|e| ScopedDiscoveryError::SocketIo(e.to_string()))?;
    sock.set_read_timeout(Some(Duration::from_millis(50)))
        .map_err(|e| ScopedDiscoveryError::SocketIo(e.to_string()))?;
    sock.set_write_timeout(Some(Duration::from_millis(200)))
        .map_err(|e| ScopedDiscoveryError::SocketIo(e.to_string()))?;

    let probe_bytes = build_wsdiscovery_probe();
    sock.send_to(&probe_bytes, target)
        .map_err(|e| ScopedDiscoveryError::SocketIo(e.to_string()))?;

    let deadline = Instant::now() + Duration::from_millis(session.policy().probe_window_ms);
    let mut buf = [0_u8; MAX_WSD_DATAGRAM_BYTES + 1];
    let mut tick = started_at.0;

    while Instant::now() < deadline && session.datagrams_received < session.policy().max_datagrams {
        if cancel.load(Ordering::Acquire) {
            let _ = session.mark_cancelled(TimestampNs(tick.saturating_add(1)));
            break;
        }
        match sock.recv_from(&mut buf) {
            Ok((n, SocketAddr::V4(src))) => {
                tick = tick.saturating_add(1);
                let responder = Ipv4AddrPure(src.ip().octets());
                let slice = &buf[..n.min(buf.len())];
                let _ = session.ingest_datagram(
                    responder,
                    slice,
                    TimestampNs(tick),
                    pressure,
                    cancel.load(Ordering::Acquire),
                );
            }
            Ok((_, SocketAddr::V6(_))) => {}
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock
                        | std::io::ErrorKind::TimedOut
                        | std::io::ErrorKind::Interrupted
                ) => {}
            Err(e) => return Err(ScopedDiscoveryError::SocketIo(e.to_string())),
        }
    }
    Ok(session.finalize(TimestampNs(tick.saturating_add(1))))
}

/// Validates a single ONVIF `XAddrs` URI against credential hygiene, scheme, IPv4 parsing,
/// policy CIDR scope, anti-SSRF metadata blocks, and responder-IP matching.
fn validate_onvif_xaddr(
    uri: &str,
    responder_ip: Ipv4AddrPure,
    policy: &ScopedOnvifDiscoveryPolicy,
) -> Option<String> {
    if uri.is_empty() || uri.len() > 512 || uri.chars().any(char::is_control) {
        return None;
    }
    let (scheme, rest) = if let Some(r) = uri.strip_prefix("http://") {
        ("http://", r)
    } else if let Some(r) = uri.strip_prefix("https://") {
        ("https://", r)
    } else {
        return None;
    };
    let authority_end = rest.find('/').unwrap_or(rest.len());
    let authority = &rest[..authority_end];
    let path = &rest[authority_end..];
    // Never admit embedded credentials (`user:pass@host`) or queries/fragments in XAddrs!
    if authority.is_empty() || authority.contains('@') || path.contains('?') || path.contains('#') {
        return None;
    }
    let (host, port_opt) = match authority.split_once(':') {
        Some((h, p)) => {
            let port: u16 = p.parse().ok()?;
            if port == 0 {
                return None;
            }
            (h, Some(port))
        }
        None => (authority, None),
    };
    let parsed_ip: Ipv4Addr = host.parse().ok()?;
    let xaddr_ip = Ipv4AddrPure(parsed_ip.octets());
    if !policy.admits_ip(xaddr_ip) {
        return None;
    }
    if policy.require_xaddr_matches_responder && xaddr_ip != responder_ip {
        return None;
    }
    let clean_path = if path.is_empty() {
        "/onvif/device_service"
    } else {
        path
    };
    let canonical = match port_opt {
        Some(p) => format!("{scheme}{}:{p}{clean_path}", xaddr_ip.to_text()),
        None => format!("{scheme}{}{clean_path}", xaddr_ip.to_text()),
    };
    Some(canonical)
}

fn compute_policy_digest(p: &ScopedOnvifDiscoveryPolicy) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(SCOPED_ONVIF_DISCOVERY_RECEIPT_DOMAIN);
    e.text("policy");
    e.u64(p.policy_generation);
    e.text(&p.principal);
    e.u64(p.allowed_cidrs.len() as u64);
    for c in &p.allowed_cidrs {
        e.u32(c.network.to_u32());
        e.u8(c.prefix_len);
    }
    e.u64(p.max_datagrams as u64);
    e.u64(p.max_candidates as u64);
    e.u64(p.probe_window_ms);
    e.bool(p.require_xaddr_matches_responder);
    ContentDigest::sha256(&e.finish())
}

fn compute_receipt_digest(r: &ScopedOnvifDiscoveryReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(SCOPED_ONVIF_DISCOVERY_RECEIPT_DOMAIN);
    e.digest(r.policy_digest);
    e.u64(r.policy_generation);
    e.text(&r.principal);
    e.i128(r.started_at.0);
    e.i128(r.finalized_at.0);
    e.u8(r.outcome.tag());
    e.u64(r.datagrams_received as u64);
    e.u64(r.rejected_out_of_scope as u64);
    e.u64(r.rejected_spoofed_or_ssrf as u64);
    e.u64(r.rejected_non_onvif as u64);
    e.u64(r.rejected_malformed as u64);
    e.u64(r.deduplicated_count as u64);
    e.u64(r.candidates.len() as u64);
    for c in &r.candidates {
        e.u32(c.responder_ip.to_u32());
        e.text(&c.canonical_xaddr);
        e.u64(c.scopes.len() as u64);
        for s in &c.scopes {
            e.text(s);
        }
        e.u64(c.types.len() as u64);
        for t in &c.types {
            e.text(t);
        }
        e.digest(c.raw_datagram_digest);
        e.i128(c.observed_at.0);
        e.bool(c.grants_authority);
    }
    e.bool(r.absence_certifiable);
    e.bool(r.grants_effect_authority);
    ContentDigest::sha256(&e.finish())
}

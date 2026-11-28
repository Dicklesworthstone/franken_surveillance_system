#![forbid(unsafe_code)]
//! Network zone segmentation, capability- and generation-bound destination allowlists,
//! undeclared DNS/IP/protocol denial, compromise-containment isolation, and fail-closed
//! sanitized audit receipts (`DOC-007` / `fss-x4a.5.7`; `RISK-026`, `RISK-030`).
//!
//! ## Architectural invariants
//!
//! - **Seven distinct zones:** `Source`, `VendorLab`, `Archive`, `Model`, `Notification`,
//!   `Update`, and `Operator`. Network reachability is effect authority, never ambient.
//! - **Exact capability & generation binding:** every outbound destination rule pins one
//!   zone, exact protocol, exact port range, exact IPv4 CIDR (never `0.0.0.0/0`), optional
//!   exact hostname (never wildcard `*`), exact capability ID, exact adapter ID, and active
//!   policy generation. Stale generations fail closed.
//! - **Unconditional SSRF & metadata isolation:** cloud instance metadata endpoints
//!   (`169.254.169.254`, `169.254.170.2`, `100.100.100.200`), `0.0.0.0/8`, and broadcast
//!   addresses are ALWAYS denied in every zone.
//! - **Anti-DNS-rebinding:** callers must supply both the requested hostname (if any) and the
//!   exact resolved IPv4 address; both must satisfy the same allowlist rule.
//! - **Anti-exfiltration (`RISK-026`):** `Model` zone unconditionally forbids all remote /
//!   external egress (local loopback only — zero cloud model leakage!).
//! - **Compromise containment (`RISK-030`):** `VendorLab` and `Source` credentials/adapters
//!   cannot reach `Operator`, `Archive`, `Notification`, or `Model` zones.
//! - **Fail-closed sanitized audit:** every allow and deny decision is recorded in
//!   [`AppendOnlyAuditLog`] with zero credentials in URLs/hosts and sealed into a tamper-evident
//!   [`NetworkZoneDecisionReceipt`] (`SCHEMA-DOMAIN-NETWORK-ZONE-DECISION-001`).

use std::collections::BTreeSet;
use std::fmt;

use crate::config_lifecycle::DeploymentProfile;
use crate::effect::EffectAuthority;
use crate::telemetry::{
    AppendOnlyAuditLog, AuditActionKind, AuditAppendParams, AuditOutcome, CorrelationContext,
    TelemetryError, TelemetryPrivacyClass, validate_privacy_safe_text,
};
use crate::{CanonicalEncoder, ContentDigest, ResourcePressure, TimestampNs};

/// Registered digest domain for network-zone outbound authorization receipts
/// (`SCHEMA-DOMAIN-NETWORK-ZONE-DECISION-001`).
pub const NETWORK_ZONE_DECISION_DOMAIN: &str = "fss.network.zone_decision.v1";

/// Hard upper bound on allowlist rules in one [`NetworkZonePolicy`].
pub const MAX_NETWORK_ALLOWLIST_RULES: usize = 512;

/// Maximum UTF-8 bytes for hostnames, rule IDs, and adapter IDs.
pub const MAX_NETWORK_LABEL_BYTES: usize = 253;

/// Normative 7 network segmentation zones (`DOC-007`).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum NetworkZone {
    /// Owner-authorized local sensor/camera acquisition endpoints (RTSP/ONVIF/local LAN).
    Source,
    /// Isolated reverse-engineering and laboratory oracle subnet (zero core reachability).
    VendorLab,
    /// Explicitly allowlisted immutable archive/ATP replication targets.
    Archive,
    /// Local pure-Rust model execution zone (ALL remote egress unconditionally forbidden).
    Model,
    /// Explicitly allowlisted outbound alert/notification relays.
    Notification,
    /// Explicitly allowlisted signed update/release distribution targets (denied in air-gap).
    Update,
    /// Local owner operator CLI/TUI/admin console zone.
    Operator,
}

impl NetworkZone {
    /// All 7 normative network zones.
    pub const ALL: [Self; 7] = [
        Self::Source,
        Self::VendorLab,
        Self::Archive,
        Self::Model,
        Self::Notification,
        Self::Update,
        Self::Operator,
    ];

    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::Source => "zone.source",
            Self::VendorLab => "zone.vendor_lab",
            Self::Archive => "zone.archive",
            Self::Model => "zone.model",
            Self::Notification => "zone.notification",
            Self::Update => "zone.update",
            Self::Operator => "zone.operator",
        }
    }

    /// Canonical tag byte.
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Source => 1,
            Self::VendorLab => 2,
            Self::Archive => 3,
            Self::Model => 4,
            Self::Notification => 5,
            Self::Update => 6,
            Self::Operator => 7,
        }
    }
}

/// Explicitly admitted wire transport protocol (undeclared protocols are denied).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum TransportProtocol {
    /// Plaintext RTSP over TCP (strictly LAN/RFC1918 source cameras only).
    RtspTcp,
    /// TLS-wrapped RTSP (`rtsps://`).
    RtspsTls,
    /// TLS-wrapped HTTPS (`https://`).
    HttpsTls,
    /// Plaintext HTTP strictly limited to local LAN/loopback (e.g. local ONVIF).
    HttpLocalOnly,
    /// Authenticated ATP over QUIC.
    AtpQuic,
    /// Authenticated ATP over TCP/TLS.
    AtpTcp,
    /// Local ONVIF discovery/SOAP over LAN.
    OnvifLocal,
}

impl TransportProtocol {
    /// Stable canonical identifier.
    #[must_use]
    pub const fn stable_id(self) -> &'static str {
        match self {
            Self::RtspTcp => "proto.rtsp_tcp",
            Self::RtspsTls => "proto.rtsps_tls",
            Self::HttpsTls => "proto.https_tls",
            Self::HttpLocalOnly => "proto.http_local_only",
            Self::AtpQuic => "proto.atp_quic",
            Self::AtpTcp => "proto.atp_tcp",
            Self::OnvifLocal => "proto.onvif_local",
        }
    }

    /// True iff this protocol requires RFC1918/loopback local addressing (never public internet).
    #[must_use]
    pub const fn requires_private_local_network(self) -> bool {
        matches!(self, Self::RtspTcp | Self::HttpLocalOnly | Self::OnvifLocal)
    }
}

/// Pure-Rust IPv4 address (no `std::net` DNS resolution or ambient I/O).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Ipv4AddrPure(pub [u8; 4]);

impl Ipv4AddrPure {
    /// Constructs an IPv4 address from 4 octets.
    #[must_use]
    pub const fn new(a: u8, b: u8, c: u8, d: u8) -> Self {
        Self([a, b, c, d])
    }

    /// Converts to big-endian `u32`.
    #[must_use]
    pub const fn to_u32(self) -> u32 {
        u32::from_be_bytes(self.0)
    }

    /// Canonical dotted-quad formatting.
    #[must_use]
    pub fn to_text(self) -> String {
        format!("{}.{}.{}.{}", self.0[0], self.0[1], self.0[2], self.0[3])
    }

    /// True iff address is IPv4 loopback (`127.0.0.0/8`).
    #[must_use]
    pub const fn is_loopback(self) -> bool {
        self.0[0] == 127
    }

    /// True iff address is RFC 1918 private LAN (`10/8`, `172.16/12`, `192.168/16`).
    #[must_use]
    pub const fn is_rfc1918_private(self) -> bool {
        self.0[0] == 10
            || (self.0[0] == 172 && (self.0[1] & 0xF0) == 16)
            || (self.0[0] == 192 && self.0[1] == 168)
    }

    /// True iff address is a known cloud instance metadata service or unspecified/broadcast IP
    /// that must NEVER be reachable from any zone.
    #[must_use]
    pub const fn is_unconditionally_denied(self) -> bool {
        // 0.0.0.0/8 unspecified
        self.0[0] == 0
            // AWS/GCP/Azure link-local metadata 169.254.169.254 & ECS 169.254.170.2
            || (self.0[0] == 169 && self.0[1] == 254 && (self.0[2] == 169 || self.0[2] == 170))
            // Alibaba Cloud metadata 100.100.100.200
            || (self.0[0] == 100 && self.0[1] == 100 && self.0[2] == 100 && self.0[3] == 200)
            // Multicast 224.0.0.0/4 & Broadcast 255.255.255.255
            || (self.0[0] >= 224)
    }
}

/// Bounded IPv4 CIDR block (refuses `prefix_len == 0` wildcard `0.0.0.0/0`!).
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub struct Ipv4Cidr {
    /// Masked network address.
    pub network: Ipv4AddrPure,
    /// Prefix length in `8..=32` (never `/0`..`/7` broad internet wildcards!).
    pub prefix_len: u8,
}

impl Ipv4Cidr {
    /// Validates and normalizes an IPv4 CIDR block (`prefix_len` must be in `8..=32`).
    pub fn new(addr: Ipv4AddrPure, prefix_len: u8) -> Result<Self, NetworkZoneError> {
        if !(8..=32).contains(&prefix_len) {
            return Err(NetworkZoneError::InvalidRule(
                "CIDR prefix_len must be in 8..=32 (wildcards forbidden)",
            ));
        }
        let mask = u32::MAX << (32 - u32::from(prefix_len));
        let masked = Ipv4AddrPure((addr.to_u32() & mask).to_be_bytes());
        Ok(Self {
            network: masked,
            prefix_len,
        })
    }

    /// True iff `prefix_len` is within `8..=32` and `network` has zero host bits set.
    #[must_use]
    pub const fn is_valid(self) -> bool {
        if self.prefix_len < 8 || self.prefix_len > 32 {
            return false;
        }
        let mask = u32::MAX << (32 - (self.prefix_len as u32));
        (self.network.to_u32() & mask) == self.network.to_u32()
    }

    /// True iff every address in this CIDR block lies inside IPv4 loopback (`127.0.0.0/8`).
    #[must_use]
    pub const fn is_within_loopback(self) -> bool {
        self.is_valid() && self.network.is_loopback()
    }

    /// True iff every address in this CIDR block lies inside a single RFC 1918 private block
    /// (`10.0.0.0/8`, `172.16.0.0/12`, or `192.168.0.0/16`), refusing supernets such as
    /// `192.168.0.0/15` that bleed into public internet space.
    #[must_use]
    pub const fn is_within_rfc1918_private(self) -> bool {
        if !self.is_valid() {
            return false;
        }
        let o = self.network.0;
        (o[0] == 10 && self.prefix_len >= 8)
            || (o[0] == 172 && (o[1] & 0xF0) == 16 && self.prefix_len >= 12)
            || (o[0] == 192 && o[1] == 168 && self.prefix_len >= 16)
    }

    /// True iff `addr` falls inside this valid CIDR block. Invalid/unmasked CIDRs return `false`.
    #[must_use]
    pub const fn contains(self, addr: Ipv4AddrPure) -> bool {
        if !self.is_valid() {
            return false;
        }
        let mask = u32::MAX << (32 - (self.prefix_len as u32));
        (addr.to_u32() & mask) == self.network.to_u32()
    }
}

/// One explicit outbound destination allowlist rule pinned to zone, capability, adapter, and protocol.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DestinationAllowRule {
    /// Stable rule ID (e.g. `"rule:cam-driveway-rtsp"`).
    pub rule_id: String,
    /// Owning network zone.
    pub zone: NetworkZone,
    /// Exact required capability ID (e.g. `"CAP-NET-SOURCE-RTSP-001"`).
    pub required_capability: String,
    /// Exact adapter/component ID permitted to use this rule (prevents lateral reuse).
    pub allowed_adapter_id: String,
    /// Permitted wire protocol.
    pub protocol: TransportProtocol,
    /// Optional exact lowercase FQDN (wildcards `*` and credentials `@` strictly refused!).
    pub exact_hostname: Option<String>,
    /// Exact IPv4 CIDR block permitted for the resolved peer IP.
    pub allowed_cidr: Ipv4Cidr,
    /// Inclusive minimum TCP/UDP port (`>= 1`).
    pub min_port: u16,
    /// Inclusive maximum TCP/UDP port (`>= min_port`).
    pub max_port: u16,
}

impl DestinationAllowRule {
    /// Validates every structural and security invariant of this rule.
    pub fn validate(&self, profile: DeploymentProfile) -> Result<(), NetworkZoneError> {
        validate_net_label("rule_id", &self.rule_id)?;
        validate_net_label("required_capability", &self.required_capability)?;
        validate_net_label("allowed_adapter_id", &self.allowed_adapter_id)?;
        if self.min_port == 0 || self.min_port > self.max_port {
            return Err(NetworkZoneError::InvalidRule("invalid port range"));
        }
        if !self.allowed_cidr.is_valid() {
            return Err(NetworkZoneError::InvalidRule(
                "CIDR must have prefix_len in 8..=32 and canonical masked network address",
            ));
        }
        if let Some(host) = &self.exact_hostname {
            validate_hostname(host)?;
        }
        // Model zone can NEVER admit non-loopback destinations (RISK-026).
        if self.zone == NetworkZone::Model && !self.allowed_cidr.is_within_loopback() {
            return Err(NetworkZoneError::ModelZoneRemoteEgressForbidden);
        }
        // HardenedAirGapped forbids external Update and non-private Notification/Archive rules.
        if profile == DeploymentProfile::HardenedAirGapped
            && matches!(
                self.zone,
                NetworkZone::Update | NetworkZone::Notification | NetworkZone::Archive
            )
            && !self.allowed_cidr.is_within_loopback()
            && !self.allowed_cidr.is_within_rfc1918_private()
        {
            return Err(NetworkZoneError::AirGapEgressForbidden);
        }
        // Plaintext local protocols cannot target CIDRs extending outside RFC1918/loopback.
        if self.protocol.requires_private_local_network()
            && !self.allowed_cidr.is_within_rfc1918_private()
            && !self.allowed_cidr.is_within_loopback()
        {
            return Err(NetworkZoneError::PlaintextPublicEgressForbidden);
        }
        Ok(())
    }
}

/// Immutable, generation-pinned network zone & destination allowlist policy (`DOC-007`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkZonePolicy {
    /// Immutable policy generation (`>= 1`).
    pub policy_generation: u64,
    /// Active deployment profile.
    pub profile: DeploymentProfile,
    /// Ordered allowlist rules (default-deny for anything not explicitly matched).
    pub rules: Vec<DestinationAllowRule>,
    /// Zones explicitly frozen/revoked (e.g. emergency quarantine of `VendorLab`).
    pub quarantined_zones: BTreeSet<NetworkZone>,
    /// Canonical digest of this policy generation.
    pub policy_digest: ContentDigest,
}

impl NetworkZonePolicy {
    /// Validates and seals an immutable [`NetworkZonePolicy`].
    pub fn seal(
        policy_generation: u64,
        profile: DeploymentProfile,
        rules: Vec<DestinationAllowRule>,
        quarantined_zones: BTreeSet<NetworkZone>,
    ) -> Result<Self, NetworkZoneError> {
        if policy_generation == 0 {
            return Err(NetworkZoneError::InvalidRule(
                "policy_generation must be >= 1",
            ));
        }
        if rules.len() > MAX_NETWORK_ALLOWLIST_RULES {
            return Err(NetworkZoneError::CapacityExceeded);
        }
        let mut seen_ids = BTreeSet::new();
        for rule in &rules {
            if !seen_ids.insert(rule.rule_id.as_str()) {
                return Err(NetworkZoneError::InvalidRule("duplicate rule_id"));
            }
            rule.validate(profile)?;
        }
        let mut policy = Self {
            policy_generation,
            profile,
            rules,
            quarantined_zones,
            policy_digest: ContentDigest::sha256(b""),
        };
        policy.policy_digest = compute_policy_digest(&policy);
        Ok(policy)
    }

    /// Evaluates one outbound connection attempt against exact zone, generation, capability,
    /// adapter, protocol, hostname, and resolved IP allowlists, recording a fail-closed
    /// sanitized audit entry and returning a verifiable [`NetworkZoneDecisionReceipt`].
    pub fn evaluate_outbound(
        &self,
        req: &OutboundAccessRequest,
        authority: &EffectAuthority,
        audit: &mut AppendOnlyAuditLog,
    ) -> Result<NetworkZoneDecisionReceipt, NetworkZoneError> {
        if req.cancelled {
            return Err(NetworkZoneError::Cancelled);
        }
        if req.pressure == ResourcePressure::Critical && req.target_zone != NetworkZone::Operator {
            return Err(NetworkZoneError::ResourcePressureRefused);
        }
        validate_net_label("caller_adapter_id", &req.caller_adapter_id)?;
        if let Some(host) = &req.destination_hostname {
            validate_hostname(host)?;
        }

        // 1. Exact generation pinning (stale policy generation fails closed).
        if req.expected_policy_generation != self.policy_generation {
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: stale network policy generation",
            )?;
            return Err(NetworkZoneError::StalePolicyGeneration {
                expected: req.expected_policy_generation,
                active: self.policy_generation,
            });
        }

        // 2. Unconditional SSRF/metadata/broadcast denial in EVERY zone.
        if req.resolved_ip.is_unconditionally_denied() {
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: unconditionally blocked metadata/unspecified/multicast IP",
            )?;
            return Err(NetworkZoneError::MetadataOrBlockedIpDenied);
        }

        // 3. Quarantined zone denial (blocks both quarantined callers and quarantined targets).
        if self.quarantined_zones.contains(&req.caller_zone) {
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: caller network zone is quarantined",
            )?;
            return Err(NetworkZoneError::ZoneQuarantined(req.caller_zone));
        }
        if self.quarantined_zones.contains(&req.target_zone) {
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: target network zone is quarantined",
            )?;
            return Err(NetworkZoneError::ZoneQuarantined(req.target_zone));
        }

        // 4. Anti-exfiltration hard clamp on Model zone (`RISK-026`): neither Model callers nor
        //    Model targets may ever egress beyond local loopback.
        if (req.caller_zone == NetworkZone::Model || req.target_zone == NetworkZone::Model)
            && !req.resolved_ip.is_loopback()
        {
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: Model zone forbids remote egress (policy model-egress-026)",
            )?;
            return Err(NetworkZoneError::ModelZoneRemoteEgressForbidden);
        }

        // 5. Compromise containment (`RISK-030`): `VendorLab`, `Source`, and `Model` callers can
        //    NEVER traverse laterally into another zone.
        if matches!(
            req.caller_zone,
            NetworkZone::VendorLab | NetworkZone::Source | NetworkZone::Model
        ) && req.target_zone != req.caller_zone
        {
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: cross-zone lateral traversal blocked (policy containment-030)",
            )?;
            return Err(NetworkZoneError::CrossZoneCompromiseDenied {
                from: req.caller_zone,
                to: req.target_zone,
            });
        }

        // 6. Plaintext local-only protocols cannot egress to public IPs.
        if req.protocol.requires_private_local_network()
            && !req.resolved_ip.is_rfc1918_private()
            && !req.resolved_ip.is_loopback()
        {
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: plaintext local protocol targeting non-private IP",
            )?;
            return Err(NetworkZoneError::PlaintextPublicEgressForbidden);
        }

        // 6b. Defense-in-depth air-gap enforcement at evaluation time.
        if self.profile == DeploymentProfile::HardenedAirGapped
            && matches!(
                req.target_zone,
                NetworkZone::Update | NetworkZone::Notification | NetworkZone::Archive
            )
            && !req.resolved_ip.is_loopback()
            && !req.resolved_ip.is_rfc1918_private()
        {
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: HardenedAirGapped forbids non-local egress",
            )?;
            return Err(NetworkZoneError::AirGapEgressForbidden);
        }

        // 7. Match an explicit allowlist rule on ALL dimensions simultaneously:
        //    zone, capability, adapter, protocol, port range, exact hostname, and resolved CIDR.
        let matched = self.rules.iter().find(|rule| {
            rule.zone == req.target_zone
                && rule.required_capability == authority.capability
                && rule.allowed_adapter_id == req.caller_adapter_id
                && rule.protocol == req.protocol
                && req.port > 0
                && req.port >= rule.min_port
                && req.port <= rule.max_port
                && rule.allowed_cidr.contains(req.resolved_ip)
                && match (&rule.exact_hostname, &req.destination_hostname) {
                    (Some(rule_h), Some(req_h)) => rule_h.eq_ignore_ascii_case(req_h),
                    (Some(_), None) => false,
                    (None, _) => true,
                }
        });

        let Some(rule) = matched else {
            // Distinguish DNS-rebinding (all non-IP rule dimensions matched an explicit hostname
            // rule, and ONLY the resolved IP escaped its allowed CIDR!).
            let hostname_ip_mismatch = req.destination_hostname.as_ref().is_some_and(|h| {
                self.rules.iter().any(|r| {
                    r.zone == req.target_zone
                        && r.required_capability == authority.capability
                        && r.allowed_adapter_id == req.caller_adapter_id
                        && r.protocol == req.protocol
                        && req.port > 0
                        && req.port >= r.min_port
                        && req.port <= r.max_port
                        && r.exact_hostname
                            .as_ref()
                            .is_some_and(|rh| rh.eq_ignore_ascii_case(h))
                        && !r.allowed_cidr.contains(req.resolved_ip)
                })
            });
            let err = if hostname_ip_mismatch {
                NetworkZoneError::UndeclaredResolvedIp
            } else {
                NetworkZoneError::DestinationNotAllowlisted
            };
            self.record_decision_audit(
                audit,
                req,
                authority,
                AuditOutcome::Denied,
                "denied: destination not admitted by zone/capability/CIDR allowlist",
            )?;
            return Err(err);
        };

        // Fail-closed audit BEFORE issuing decision permit receipt!
        self.record_decision_audit(
            audit,
            req,
            authority,
            AuditOutcome::Allowed,
            &format!(
                "allowed outbound via {} in {} ({}:{})",
                rule.rule_id,
                req.target_zone.stable_id(),
                req.resolved_ip.to_text(),
                req.port
            ),
        )?;

        let mut receipt = NetworkZoneDecisionReceipt {
            policy_generation: self.policy_generation,
            policy_digest: self.policy_digest,
            caller_zone: req.caller_zone,
            target_zone: req.target_zone,
            caller_adapter_id: req.caller_adapter_id.clone(),
            principal: authority.principal.clone(),
            capability: authority.capability.clone(),
            protocol: req.protocol,
            resolved_ip: req.resolved_ip,
            port: req.port,
            matched_rule_id: Some(rule.rule_id.clone()),
            outcome: AuditOutcome::Allowed,
            evaluated_at: req.now,
            receipt_digest: ContentDigest::sha256(b""),
        };
        receipt.receipt_digest = compute_decision_receipt_digest(&receipt);
        Ok(receipt)
    }

    fn record_decision_audit(
        &self,
        audit: &mut AppendOnlyAuditLog,
        req: &OutboundAccessRequest,
        authority: &EffectAuthority,
        outcome: AuditOutcome,
        detail: &str,
    ) -> Result<(), NetworkZoneError> {
        let mut target_enc = CanonicalEncoder::new();
        target_enc.text(req.target_zone.stable_id());
        target_enc.text(req.protocol.stable_id());
        target_enc.text(&req.resolved_ip.to_text());
        target_enc.u32(u32::from(req.port));
        let target_digest = ContentDigest::sha256(&target_enc.finish());

        audit
            .append_consequential(AuditAppendParams {
                recorded_at: req.now,
                correlation: req.correlation.clone(),
                principal: authority.principal.clone(),
                capability: authority.capability.clone(),
                action: if outcome == AuditOutcome::Allowed {
                    AuditActionKind::AuthorityCheck
                } else {
                    AuditActionKind::AccessDenial
                },
                outcome,
                target_digest,
                privacy_class: TelemetryPrivacyClass::ProtectedMetadata,
                detail: detail.to_owned(),
            })
            .map(|_| ())
            .map_err(NetworkZoneError::AuditFailClosed)
    }
}

/// Outbound network authorization request evaluated by [`NetworkZonePolicy::evaluate_outbound`].
#[derive(Clone, Debug)]
pub struct OutboundAccessRequest {
    /// Expected active policy generation (stale generation fails closed).
    pub expected_policy_generation: u64,
    /// Originating zone of the calling adapter/service.
    pub caller_zone: NetworkZone,
    /// Target destination zone.
    pub target_zone: NetworkZone,
    /// Exact calling adapter/service ID.
    pub caller_adapter_id: String,
    /// Requested wire transport protocol.
    pub protocol: TransportProtocol,
    /// Optional logical destination hostname (credential-free FQDN only).
    pub destination_hostname: Option<String>,
    /// Exact resolved IPv4 peer address (verified against allowlist CIDR to defeat DNS rebinding).
    pub resolved_ip: Ipv4AddrPure,
    /// Target TCP/UDP port.
    pub port: u16,
    /// Identity-only correlation context.
    pub correlation: CorrelationContext,
    /// Caller timestamp.
    pub now: TimestampNs,
    /// Current host resource pressure.
    pub pressure: ResourcePressure,
    /// Cooperative cancellation flag.
    pub cancelled: bool,
}

/// Tamper-evident decision receipt for an evaluated outbound network zone request
/// (`SCHEMA-DOMAIN-NETWORK-ZONE-DECISION-001`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkZoneDecisionReceipt {
    /// Active policy generation that evaluated the request.
    pub policy_generation: u64,
    /// Canonical digest of the governing [`NetworkZonePolicy`].
    pub policy_digest: ContentDigest,
    /// Originating zone.
    pub caller_zone: NetworkZone,
    /// Target destination zone.
    pub target_zone: NetworkZone,
    /// Calling adapter ID.
    pub caller_adapter_id: String,
    /// Authorizing principal.
    pub principal: String,
    /// Evaluated capability.
    pub capability: String,
    /// Admitted transport protocol.
    pub protocol: TransportProtocol,
    /// Resolved IPv4 destination.
    pub resolved_ip: Ipv4AddrPure,
    /// Target port.
    pub port: u16,
    /// Matched allowlist rule ID.
    pub matched_rule_id: Option<String>,
    /// Explicit outcome.
    pub outcome: AuditOutcome,
    /// Evaluation timestamp.
    pub evaluated_at: TimestampNs,
    /// Canonical receipt digest under [`NETWORK_ZONE_DECISION_DOMAIN`].
    pub receipt_digest: ContentDigest,
}

impl NetworkZoneDecisionReceipt {
    /// Independently verifies receipt digest integrity.
    pub fn verify(&self) -> Result<(), NetworkZoneError> {
        if compute_decision_receipt_digest(self) != self.receipt_digest {
            return Err(NetworkZoneError::ReceiptTampered);
        }
        Ok(())
    }
}

/// Typed, fail-closed errors for network zone policy validation and outbound evaluation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkZoneError {
    /// Rule configuration was invalid (wildcard CIDR/hostname, inverted ports, duplicate ID).
    InvalidRule(&'static str),
    /// Invalid or credential-bearing hostname or label.
    InvalidLabel(&'static str),
    /// Allowlist rule capacity exceeded.
    CapacityExceeded,
    /// Model zone unconditionally forbids remote/non-loopback egress (`RISK-026`).
    ModelZoneRemoteEgressForbidden,
    /// Hardened air-gapped profile forbids external update/egress.
    AirGapEgressForbidden,
    /// Plaintext local-only protocol cannot target public IP addresses.
    PlaintextPublicEgressForbidden,
    /// Unconditionally blocked cloud metadata, unspecified, or multicast/broadcast IP.
    MetadataOrBlockedIpDenied,
    /// Target zone is currently quarantined.
    ZoneQuarantined(NetworkZone),
    /// Cross-zone lateral traversal from untrusted/source/lab zone blocked (`RISK-030`).
    CrossZoneCompromiseDenied {
        /// Originating zone.
        from: NetworkZone,
        /// Attempted target zone.
        to: NetworkZone,
    },
    /// Caller's expected policy generation does not match active generation.
    StalePolicyGeneration {
        /// Caller-supplied generation.
        expected: u64,
        /// Active policy generation.
        active: u64,
    },
    /// Resolved IP fell outside the allowlisted CIDR for the declared hostname (anti-DNS-rebinding).
    UndeclaredResolvedIp,
    /// Destination/protocol/port/capability/adapter tuple matched no explicit allowlist rule.
    DestinationNotAllowlisted,
    /// Cooperative cancellation requested.
    Cancelled,
    /// Critical host pressure refused non-operator outbound traffic.
    ResourcePressureRefused,
    /// Mandatory audit write failed; outbound permit failed closed.
    AuditFailClosed(TelemetryError),
    /// Decision receipt digest tampering detected.
    ReceiptTampered,
}

impl NetworkZoneError {
    /// Registered stable error identity.
    #[must_use]
    pub const fn stable_id(&self) -> &'static str {
        match self {
            Self::ModelZoneRemoteEgressForbidden
            | Self::AirGapEgressForbidden
            | Self::PlaintextPublicEgressForbidden
            | Self::MetadataOrBlockedIpDenied
            | Self::ZoneQuarantined(_)
            | Self::CrossZoneCompromiseDenied { .. }
            | Self::UndeclaredResolvedIp
            | Self::DestinationNotAllowlisted => "ERR-AUTH-DENIED-001",
            Self::StalePolicyGeneration { .. } => "ERR-PRECONDITION-STALE-001",
            Self::CapacityExceeded | Self::ResourcePressureRefused => "ERR-BUDGET-EXHAUSTED-001",
            Self::Cancelled => "ERR-QUIESCENCE-001",
            Self::InvalidRule(_)
            | Self::InvalidLabel(_)
            | Self::AuditFailClosed(_)
            | Self::ReceiptTampered => "ERR-OP-EXECUTION-FAILED-001",
        }
    }
}

impl fmt::Display for NetworkZoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.stable_id(), self)
    }
}

impl std::error::Error for NetworkZoneError {}

fn validate_net_label(field: &'static str, text: &str) -> Result<(), NetworkZoneError> {
    if text.is_empty() || text.len() > MAX_NETWORK_LABEL_BYTES {
        return Err(NetworkZoneError::InvalidLabel(field));
    }
    validate_privacy_safe_text(field, text, MAX_NETWORK_LABEL_BYTES)
        .map_err(|_| NetworkZoneError::InvalidLabel(field))
}

fn validate_hostname(host: &str) -> Result<(), NetworkZoneError> {
    validate_net_label("hostname", host)?;
    if host.contains('*')
        || host.contains('@')
        || host.contains('/')
        || host.contains(':')
        || host.contains(' ')
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return Err(NetworkZoneError::InvalidLabel("hostname"));
    }
    if !host
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'.'))
    {
        return Err(NetworkZoneError::InvalidLabel("hostname"));
    }
    if host.split('.').any(|label| {
        label.is_empty() || label.len() > 63 || label.starts_with('-') || label.ends_with('-')
    }) {
        return Err(NetworkZoneError::InvalidLabel("hostname"));
    }
    Ok(())
}

fn compute_policy_digest(p: &NetworkZonePolicy) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(NETWORK_ZONE_DECISION_DOMAIN);
    e.u64(p.policy_generation);
    e.u8(p.profile.tag());
    e.u64(p.rules.len() as u64);
    for r in &p.rules {
        e.text(&r.rule_id);
        e.u8(r.zone.tag());
        e.text(&r.required_capability);
        e.text(&r.allowed_adapter_id);
        e.text(r.protocol.stable_id());
        match &r.exact_hostname {
            Some(h) => {
                e.bool(true);
                e.text(h);
            }
            None => e.bool(false),
        }
        e.u32(r.allowed_cidr.network.to_u32());
        e.u8(r.allowed_cidr.prefix_len);
        e.u32(u32::from(r.min_port));
        e.u32(u32::from(r.max_port));
    }
    e.u64(p.quarantined_zones.len() as u64);
    for z in &p.quarantined_zones {
        e.u8(z.tag());
    }
    ContentDigest::sha256(&e.finish())
}

fn compute_decision_receipt_digest(r: &NetworkZoneDecisionReceipt) -> ContentDigest {
    let mut e = CanonicalEncoder::new();
    e.text(NETWORK_ZONE_DECISION_DOMAIN);
    e.u64(r.policy_generation);
    e.digest(r.policy_digest);
    e.u8(r.caller_zone.tag());
    e.u8(r.target_zone.tag());
    e.text(&r.caller_adapter_id);
    e.text(&r.principal);
    e.text(&r.capability);
    e.text(r.protocol.stable_id());
    e.u32(r.resolved_ip.to_u32());
    e.u32(u32::from(r.port));
    match &r.matched_rule_id {
        Some(id) => {
            e.bool(true);
            e.text(id);
        }
        None => e.bool(false),
    }
    e.u8(r.outcome.tag());
    e.i128(r.evaluated_at.0);
    ContentDigest::sha256(&e.finish())
}

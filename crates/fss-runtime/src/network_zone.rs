#![forbid(unsafe_code)]
//! Network zones, capability/generation-bound destination allowlists, anti-SSRF
//! DNS-pinning enforcement, sanitized decision auditing, and compromise containment
//! (`DOC-007`, bead `fss-x4a.5.7`; mitigates `RISK-030` and `RISK-026`).
//!
//! # Security Architecture
//!
//! Network reachability is **effect authority**. This module enforces seven isolated
//! zones (`source`, `vendor-lab`, `archive`, `model`, `notification`, `update`,
//! `operator`) with fail-closed default deny:
//!
//! 1. **Explicit authority & cancellation:** every evaluation binds a live
//!    [`AuthorityCx`] and [`RegionTree`], enforces zone- and rule-specific
//!    [`RuntimeGrant`] + optional resource scopes, and refuses new outbound egress
//!    when cancellation has been requested.
//! 2. **Pinned immutable generations:** both policy and configuration generations
//!    plus optional adapter/model generations are validated against `ADR-0004`
//!    (strictly refusing `"latest"` aliases). Stale callers fail closed.
//! 3. **No undeclared DNS/IP/protocol paths:** wildcards (`*`), URL userinfo
//!    (`user:pass@`), redirects (`redirect_hop_count > 0`), IPv4-mapped IPv6
//!    obfuscation (`::ffff:x.x.x.x`), unspecified/multicast/broadcast addresses,
//!    plaintext protocols on TLS-only zones, and private/link-local/loopback SSRF
//!    targets (e.g., `169.254.169.254`) on public zones are refused fail-closed.
//!    FQDN destinations require explicit caller-supplied resolved IPs checked
//!    against optional rule-pinned IPs (zero ambient DNS resolution).
//! 4. **Compromise containment (`RISK-030` & `RISK-026`):** `vendor-lab` and
//!    `source` origins can NEVER transitively reach `operator`, `archive`,
//!    `update`, `notification`, or `model` zones, nor bind privileged core grants.
//!    Remote non-loopback `model` egress requires explicit rule approval,
//!    privacy-minimized projection, and zero raw media bytes.
//! 5. **Fail-closed sanitized auditing & tracing:** every allow and deny decision
//!    commits a redacted entry to [`AppendOnlyAuditLog`] (preflighted BEFORE
//!    returning any allow decision) and optionally records `SPAN-POLICY-DECIDE-001`
//!    in [`TraceRecorder`]. Destination targets are represented by non-secret
//!    [`ProtectedHandle`] values so credentials or sensitive hosts never leak.

use core::fmt;
use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

use fss_core::{
    CanonicalDecoder, CanonicalEncoder, ContentDigest, ContractError, ErrorId, IdempotencyKey,
    KnowledgeState, ProvenanceClass, RecoveryClass, RegionTree, ResourcePressure, RuntimeGrant,
    TimestampNs, validate_id,
};

use crate::authority::{AuthorityCx, AuthorityError};
use crate::grant::GrantError;
use crate::observability::{
    AppendOnlyAuditLog, AuditActionKind, AuditAppendOutcome, AuditAppendRequest, AuditChainReceipt,
    AuditConsequence, AuditSinkFault, CorrelationContext, GenerationKind, ObservabilityError,
    ObservabilityIdRegistry, OperationOutcomeClass, PrivacyClassification, PrivacyRedactionGate,
    ProtectedHandle, RetentionClass, SPAN_POLICY_DECIDE_001, SpanCriticality, SpanSubmission,
    TraceRecorder, validate_subsystem_generation,
};

// Internal computation tags (non-`fss.*.v1`).
const POLICY_WIRE_MAGIC: &[u8; 8] = b"FSSNZP01";
const POLICY_WIRE_VERSION: u32 = 1;
const POLICY_DIGEST_TAG: &str = "fss-internal-network-zone-policy-v1";
const DECISION_RECEIPT_TAG: &str = "fss-internal-network-egress-receipt-v1";
const MIGRATION_RECEIPT_TAG: &str = "fss-internal-network-zone-migration-v1";
const DEST_HANDLE_TAG: &str = "fss-internal-network-dest-handle-v1";

/// Maximum destination allowlist rules in one [`NetworkZonePolicy`].
pub const MAX_ZONE_RULES: usize = 2048;
/// Maximum pinned IP addresses per allowlist rule.
pub const MAX_PINNED_IPS_PER_RULE: usize = 64;
/// Maximum retained idempotency entries per [`NetworkZoneEnforcer`].
pub const MAX_RETAINED_EGRESS_IDEMPOTENCY: usize = 2048;
/// Maximum canonical byte size of a serialized [`NetworkZonePolicy`].
pub const MAX_POLICY_WIRE_BYTES: usize = 2 * 1024 * 1024;

/// Stable machine-readable `ERR-*` error IDs for network zone and allowlist enforcement.
pub const ERR_NET_DESTINATION_UNDECLARED_001: &str = "ERR-NET-DESTINATION-UNDECLARED-001";
/// Cross-zone compromise containment boundary violated (`RISK-030`).
pub const ERR_NET_ZONE_ISOLATION_001: &str = "ERR-NET-ZONE-ISOLATION-001";
/// Remote model egress blocked due to missing privacy projection or approval (`RISK-026`).
pub const ERR_NET_REMOTE_MODEL_PRIVACY_001: &str = "ERR-NET-REMOTE-MODEL-PRIVACY-001";
/// Protocol prohibited for target network zone (e.g., plaintext in TLS-only zone).
pub const ERR_NET_PROTOCOL_PROHIBITED_001: &str = "ERR-NET-PROTOCOL-PROHIBITED-001";
/// Resolved IP blocked by anti-SSRF guard or DNS pin mismatch.
pub const ERR_NET_SSRF_OR_DNS_PIN_001: &str = "ERR-NET-SSRF-OR-DNS-PIN-001";
/// Outbound HTTP/network redirect denied fail-closed.
pub const ERR_NET_REDIRECT_DENIED_001: &str = "ERR-NET-REDIRECT-DENIED-001";
/// Matched allowlist rule has been permanently tombstoned.
pub const ERR_NET_RULE_TOMBSTONED_001: &str = "ERR-NET-RULE-TOMBSTONED-001";
/// Policy or adapter generation is stale or uses prohibited `"latest"` alias.
pub const ERR_NET_STALE_GENERATION_001: &str = "ERR-NET-STALE-GENERATION-001";
/// Caller lacks required [`RuntimeGrant`] or resource scope for the destination.
pub const ERR_NET_UNAUTHORIZED_001: &str = "ERR-NET-UNAUTHORIZED-001";
/// Non-essential outbound egress shed under `ResourcePressure::Critical`.
pub const ERR_NET_PRESSURE_SHED_001: &str = "ERR-NET-PRESSURE-SHED-001";
/// Outbound egress refused because runtime region cancellation was requested.
pub const ERR_NET_CANCELLED_001: &str = "ERR-NET-CANCELLED-001";
/// Malformed destination, CIDR, host, URL-userinfo injection, or rule specification.
pub const ERR_NET_INVALID_INPUT_001: &str = "ERR-NET-INVALID-INPUT-001";
/// Consequential network egress decision refused fail-closed on audit failure.
pub const ERR_NET_AUDIT_FAIL_CLOSED_001: &str = "ERR-NET-AUDIT-FAIL-CLOSED-001";
/// Idempotency key reused with conflicting egress request semantics.
pub const ERR_NET_IDEMPOTENCY_CONFLICT_001: &str = "ERR-NET-IDEMPOTENCY-CONFLICT-001";
/// Serialized policy tampered or malformed on crash/restart recovery.
pub const ERR_NET_POLICY_TAMPERED_001: &str = "ERR-NET-POLICY-TAMPERED-001";

/// The seven normative FSS network isolation zones (`DOC-007`).
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum NetworkZone {
    /// Camera and physical sensor local ingest zone (untrusted sensor edge).
    Source,
    /// Sealed vendor/device reverse-engineering and lab oracle isolation zone.
    VendorLab,
    /// Encrypted object-store / S3 / ATP archival replication zone.
    Archive,
    /// Local or explicitly-authorized remote model inference zone.
    Model,
    /// Operator alert webhook / relay / SMTP-TLS notification zone.
    Notification,
    /// Signed software/firmware/model update distribution zone.
    Update,
    /// Trusted local operator control, query, and cockpit zone.
    Operator,
}

impl NetworkZone {
    /// All seven normative zones in deterministic canonical order.
    pub const ALL: [Self; 7] = [
        Self::Source,
        Self::VendorLab,
        Self::Archive,
        Self::Model,
        Self::Notification,
        Self::Update,
        Self::Operator,
    ];

    /// Canonical lowercase kebab-case name matching `DOC-007`.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Source => "source",
            Self::VendorLab => "vendor-lab",
            Self::Archive => "archive",
            Self::Model => "model",
            Self::Notification => "notification",
            Self::Update => "update",
            Self::Operator => "operator",
        }
    }

    /// Canonical wire discriminator tag (`1..=7`).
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

    /// Decodes from canonical wire tag.
    pub const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Source),
            2 => Ok(Self::VendorLab),
            3 => Ok(Self::Archive),
            4 => Ok(Self::Model),
            5 => Ok(Self::Notification),
            6 => Ok(Self::Update),
            7 => Ok(Self::Operator),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }

    /// Whether outbound egress in this zone remains admitted under `ResourcePressure::Critical`.
    ///
    /// Critical pressure sheds non-essential outbound egress (`Update`, `VendorLab`, and remote
    /// `Model` burst) while preserving safety-critical `Notification`, `Operator`, `Source`, and
    /// `Archive` custody paths.
    #[must_use]
    pub const fn admitted_under_critical_pressure(self) -> bool {
        matches!(
            self,
            Self::Notification | Self::Operator | Self::Source | Self::Archive
        )
    }

    /// Whether this zone permits private/RFC1918/loopback targets by default without explicit
    /// public-zone SSRF opt-in.
    #[must_use]
    pub const fn private_addresses_default_allowed(self) -> bool {
        matches!(self, Self::Source | Self::VendorLab | Self::Operator)
    }

    /// Returns whether `grant` is permitted to authorize egress rules in this zone.
    ///
    /// Enforces `RISK-030` defense-in-depth at policy construction time: untrusted
    /// `VendorLab` and `Source` zones may NEVER bind core policy, archive, alert,
    /// retention, delete, or repair grants!
    #[must_use]
    pub const fn permits_grant(self, grant: RuntimeGrant) -> bool {
        match self {
            Self::Source => matches!(
                grant,
                RuntimeGrant::AdapterNet
                    | RuntimeGrant::AdapterAuth
                    | RuntimeGrant::ReadMedia
                    | RuntimeGrant::PtzCommit
                    | RuntimeGrant::PtzPrepare
                    | RuntimeGrant::CameraSettingCommit
                    | RuntimeGrant::CameraSettingPrepare
                    | RuntimeGrant::CameraManagementCommit
                    | RuntimeGrant::CameraManagementPrepare
                    | RuntimeGrant::Calibrate
                    | RuntimeGrant::DroneCapture
                    | RuntimeGrant::DroneFlight
            ),
            Self::VendorLab => {
                matches!(grant, RuntimeGrant::AdapterNet | RuntimeGrant::AdapterAuth)
            }
            Self::Archive => matches!(
                grant,
                RuntimeGrant::ObjectPublish
                    | RuntimeGrant::ObjectStage
                    | RuntimeGrant::ExportCommit
                    | RuntimeGrant::ExportPrepare
            ),
            Self::Model => matches!(grant, RuntimeGrant::ModelInfer),
            Self::Notification => {
                matches!(
                    grant,
                    RuntimeGrant::AlertCommit | RuntimeGrant::AlertPrepare
                )
            }
            Self::Update => matches!(
                grant,
                RuntimeGrant::RepairCommit | RuntimeGrant::RepairPrepare
            ),
            Self::Operator => matches!(
                grant,
                RuntimeGrant::ObserveStatus
                    | RuntimeGrant::ObserveEvent
                    | RuntimeGrant::AgentQuery
                    | RuntimeGrant::AgentSituationRead
                    | RuntimeGrant::AgentSessionRead
                    | RuntimeGrant::AgentSessionWrite
                    | RuntimeGrant::AgentPlanCommit
                    | RuntimeGrant::AgentPlanPrepare
                    | RuntimeGrant::RepairCommit
            ),
        }
    }
}

impl fmt::Display for NetworkZone {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Compromise-containment zone transition matrix (`RISK-030`).
///
/// Proves non-transitivity: a compromised credential or adapter operating in `VendorLab` or
/// `Source` (or any single outbound plane) can NEVER pivot into `Operator`, `Archive`,
/// `Update`, `Notification`, or `Model`. Conversely, `Operator` production authority never
/// crosses into `VendorLab` (preventing production credential leakage into lab sandboxes).
#[must_use]
pub const fn zone_transition_allowed(origin: NetworkZone, target: NetworkZone) -> bool {
    match origin {
        NetworkZone::VendorLab => matches!(target, NetworkZone::VendorLab),
        NetworkZone::Source => matches!(target, NetworkZone::Source),
        NetworkZone::Archive => matches!(target, NetworkZone::Archive),
        NetworkZone::Model => matches!(target, NetworkZone::Model),
        NetworkZone::Notification => matches!(target, NetworkZone::Notification),
        NetworkZone::Update => matches!(target, NetworkZone::Update),
        NetworkZone::Operator => !matches!(target, NetworkZone::VendorLab),
    }
}

/// Typed outbound transport protocol bound to exact allowlist rules.
#[derive(Clone, Copy, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum NetworkProtocol {
    /// Local LAN plaintext RTSP (strictly restricted to `Source` and `VendorLab`).
    Rtsp,
    /// TLS-encrypted RTSPS.
    Rtsps,
    /// ONVIF over HTTPS/TLS.
    OnvifHttps,
    /// TUTK / P2P UDP sensor transport (strictly restricted to `Source` and `VendorLab`).
    TutkUdp,
    /// HTTPS over TLS 1.3.
    HttpsTls13,
    /// S3-compatible object store over TLS 1.3.
    S3Tls13,
    /// SMTP submission over TLS 1.3.
    SmtpsTls13,
    /// MQTT over TLS 1.3.
    MqttTls13,
    /// Local loopback control HTTP/gRPC/MCP transport (`127.0.0.1` / `::1` only).
    LocalLoopbackControl,
    /// Local Unix domain socket IPC transport.
    LocalUnixSocket,
}

impl NetworkProtocol {
    /// Canonical stable string representation.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Rtsp => "rtsp",
            Self::Rtsps => "rtsps",
            Self::OnvifHttps => "onvif-https",
            Self::TutkUdp => "tutk-udp",
            Self::HttpsTls13 => "https-tls13",
            Self::S3Tls13 => "s3-tls13",
            Self::SmtpsTls13 => "smtps-tls13",
            Self::MqttTls13 => "mqtt-tls13",
            Self::LocalLoopbackControl => "local-loopback-control",
            Self::LocalUnixSocket => "local-unix-socket",
        }
    }

    /// Canonical wire tag (`1..=10`).
    #[must_use]
    pub const fn tag(self) -> u8 {
        match self {
            Self::Rtsp => 1,
            Self::Rtsps => 2,
            Self::OnvifHttps => 3,
            Self::TutkUdp => 4,
            Self::HttpsTls13 => 5,
            Self::S3Tls13 => 6,
            Self::SmtpsTls13 => 7,
            Self::MqttTls13 => 8,
            Self::LocalLoopbackControl => 9,
            Self::LocalUnixSocket => 10,
        }
    }

    /// Decodes from canonical wire tag.
    pub const fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            1 => Ok(Self::Rtsp),
            2 => Ok(Self::Rtsps),
            3 => Ok(Self::OnvifHttps),
            4 => Ok(Self::TutkUdp),
            5 => Ok(Self::HttpsTls13),
            6 => Ok(Self::S3Tls13),
            7 => Ok(Self::SmtpsTls13),
            8 => Ok(Self::MqttTls13),
            9 => Ok(Self::LocalLoopbackControl),
            10 => Ok(Self::LocalUnixSocket),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }

    /// Enforces per-zone transport security rules.
    ///
    /// Plaintext sensor protocols (`Rtsp`, `TutkUdp`) are strictly prohibited outside
    /// `Source` and `VendorLab`. `Archive`, `Notification`, and `Update` require TLS 1.3.
    #[must_use]
    pub const fn is_permitted_in_zone(self, zone: NetworkZone) -> bool {
        match zone {
            NetworkZone::Source | NetworkZone::VendorLab => matches!(
                self,
                Self::Rtsp | Self::Rtsps | Self::OnvifHttps | Self::TutkUdp | Self::HttpsTls13
            ),
            NetworkZone::Archive => matches!(self, Self::S3Tls13 | Self::HttpsTls13),
            NetworkZone::Model => matches!(
                self,
                Self::HttpsTls13 | Self::LocalLoopbackControl | Self::LocalUnixSocket
            ),
            NetworkZone::Notification => {
                matches!(self, Self::HttpsTls13 | Self::SmtpsTls13 | Self::MqttTls13)
            }
            NetworkZone::Update => matches!(self, Self::HttpsTls13 | Self::S3Tls13),
            NetworkZone::Operator => matches!(
                self,
                Self::LocalLoopbackControl | Self::LocalUnixSocket | Self::HttpsTls13
            ),
        }
    }
}

impl fmt::Display for NetworkProtocol {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

/// Typed, strictly validated outbound destination selector (zero wildcards, zero URL userinfo).
#[derive(Clone, Debug, Eq, Hash, Ord, PartialEq, PartialOrd)]
pub enum DestinationTarget {
    /// Exact IPv4 or IPv6 address (rejects unspecified, multicast, broadcast, and IPv4-mapped IPv6).
    ExactIp(IpAddr),
    /// Canonical masked IPv4 CIDR block (`prefix_len` in `8..=32`, no `/0` wildcard).
    Ipv4Cidr {
        /// Network prefix octets (host bits MUST be zero).
        network: [u8; 4],
        /// Prefix length (`8..=32`).
        prefix_len: u8,
    },
    /// Exact lowercase RFC-1123 FQDN (no `*`, `@`, `://`, `/`, `?`, whitespace, or credentials).
    ExactFqdn(String),
    /// Normalized absolute Unix domain socket path (no `..` traversal or control bytes).
    UnixSocketPath(String),
}

impl DestinationTarget {
    /// Validates target syntax, normalization, and compatibility with `protocol`.
    pub fn validate(&self, protocol: NetworkProtocol) -> Result<(), NetworkZoneError> {
        match self {
            Self::ExactIp(ip) => {
                if protocol == NetworkProtocol::LocalUnixSocket {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "ExactIp target is incompatible with LocalUnixSocket".to_string(),
                    });
                }
                validate_ip_address(*ip)?;
                if protocol == NetworkProtocol::LocalLoopbackControl && !ip.is_loopback() {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "LocalLoopbackControl requires loopback IP (127.0.0.1 or ::1)"
                            .to_string(),
                    });
                }
                Ok(())
            }
            Self::Ipv4Cidr {
                network,
                prefix_len,
            } => {
                if matches!(
                    protocol,
                    NetworkProtocol::LocalUnixSocket | NetworkProtocol::LocalLoopbackControl
                ) {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "Ipv4Cidr target is incompatible with local-only protocol"
                            .to_string(),
                    });
                }
                if *prefix_len < 8 || *prefix_len > 32 {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: format!(
                            "Ipv4Cidr prefix_len {} outside safe 8..=32 range",
                            prefix_len
                        ),
                    });
                }
                let raw = u32::from_be_bytes(*network);
                let mask = if *prefix_len == 32 {
                    u32::MAX
                } else {
                    !((1_u32 << (32 - *prefix_len)) - 1)
                };
                if (raw & !mask) != 0 {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "Ipv4Cidr network has non-zero host bits".to_string(),
                    });
                }
                let addr = Ipv4Addr::from(*network);
                if addr.is_unspecified() || addr.is_multicast() || addr.is_broadcast() {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "Ipv4Cidr network cannot be unspecified, multicast, or broadcast"
                            .to_string(),
                    });
                }
                Ok(())
            }
            Self::ExactFqdn(host) => {
                if matches!(
                    protocol,
                    NetworkProtocol::LocalUnixSocket | NetworkProtocol::LocalLoopbackControl
                ) {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "ExactFqdn target is incompatible with local-only protocol"
                            .to_string(),
                    });
                }
                validate_exact_fqdn(host)
            }
            Self::UnixSocketPath(path) => {
                if protocol != NetworkProtocol::LocalUnixSocket {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "UnixSocketPath target requires LocalUnixSocket protocol"
                            .to_string(),
                    });
                }
                validate_unix_socket_path(path)
            }
        }
    }

    /// Returns true if this target is strictly loopback or local Unix socket.
    #[must_use]
    pub fn is_strictly_local(&self) -> bool {
        match self {
            Self::ExactIp(ip) => ip.is_loopback(),
            Self::Ipv4Cidr { network, .. } => network[0] == 127,
            Self::ExactFqdn(_) => false,
            Self::UnixSocketPath(_) => true,
        }
    }

    fn matches_request_host(&self, host_or_ip: &str) -> bool {
        match self {
            Self::ExactIp(ip) => host_or_ip
                .parse::<IpAddr>()
                .is_ok_and(|parsed| !is_ipv4_mapped_v6(parsed) && parsed == *ip),
            Self::Ipv4Cidr {
                network,
                prefix_len,
            } => host_or_ip.parse::<Ipv4Addr>().is_ok_and(|parsed| {
                let raw = u32::from_be_bytes(parsed.octets());
                let net = u32::from_be_bytes(*network);
                let mask = if *prefix_len == 32 {
                    u32::MAX
                } else {
                    !((1_u32 << (32 - *prefix_len)) - 1)
                };
                (raw & mask) == net
            }),
            Self::ExactFqdn(fqdn) => host_or_ip == fqdn,
            Self::UnixSocketPath(path) => host_or_ip == path,
        }
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        match self {
            Self::ExactIp(IpAddr::V4(v4)) => {
                enc.tag(1);
                enc.bytes(&v4.octets());
            }
            Self::ExactIp(IpAddr::V6(v6)) => {
                enc.tag(2);
                enc.bytes(&v6.octets());
            }
            Self::Ipv4Cidr {
                network,
                prefix_len,
            } => {
                enc.tag(3);
                enc.bytes(network);
                enc.tag(*prefix_len);
            }
            Self::ExactFqdn(fqdn) => {
                enc.tag(4);
                enc.text(fqdn);
            }
            Self::UnixSocketPath(path) => {
                enc.tag(5);
                enc.text(path);
            }
        }
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, NetworkZoneError> {
        let tag = dec.tag()?;
        match tag {
            1 => {
                let b = dec.bytes()?;
                let arr: [u8; 4] = b.try_into().map_err(|_| NetworkZoneError::PolicyTampered {
                    detail: "invalid IPv4 byte length".to_string(),
                })?;
                Ok(Self::ExactIp(IpAddr::V4(Ipv4Addr::from(arr))))
            }
            2 => {
                let b = dec.bytes()?;
                let arr: [u8; 16] = b.try_into().map_err(|_| NetworkZoneError::PolicyTampered {
                    detail: "invalid IPv6 byte length".to_string(),
                })?;
                Ok(Self::ExactIp(IpAddr::V6(Ipv6Addr::from(arr))))
            }
            3 => {
                let b = dec.bytes()?;
                let arr: [u8; 4] = b.try_into().map_err(|_| NetworkZoneError::PolicyTampered {
                    detail: "invalid IPv4 CIDR byte length".to_string(),
                })?;
                let prefix_len = dec.tag()?;
                Ok(Self::Ipv4Cidr {
                    network: arr,
                    prefix_len,
                })
            }
            4 => Ok(Self::ExactFqdn(dec.text()?.to_string())),
            5 => Ok(Self::UnixSocketPath(dec.text()?.to_string())),
            _ => Err(NetworkZoneError::PolicyTampered {
                detail: format!("unknown DestinationTarget wire tag {tag}"),
            }),
        }
    }
}

/// One capability- and generation-bound destination allowlist rule.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AllowedDestinationRule {
    /// Stable rule ID (never renumbered; superseded rules are tombstoned).
    pub rule_id: String,
    /// Target network zone governed by this rule.
    pub zone: NetworkZone,
    /// Permitted transport protocol.
    pub protocol: NetworkProtocol,
    /// Exact IP, IPv4 CIDR, exact FQDN, or local Unix socket path.
    pub target: DestinationTarget,
    /// Inclusive lower bound of permitted ports (`0` for `LocalUnixSocket`).
    pub port_start: u16,
    /// Inclusive upper bound of permitted ports (`0` for `LocalUnixSocket`).
    pub port_end: u16,
    /// Required runtime capability grant authorizing this destination.
    pub required_grant: RuntimeGrant,
    /// Optional resource scope bound to `required_grant` via `AuthorityCx::require_grant_for`.
    pub required_resource_scope: Option<String>,
    /// Optional pinned immutable adapter/model generation required on requests.
    pub required_adapter_generation: Option<String>,
    /// Optional explicit set of pinned resolved IP addresses (anti-DNS-rebinding).
    pub pinned_ips: BTreeSet<IpAddr>,
    /// Explicit opt-in allowing private/RFC1918/loopback resolved IPs on public zones
    /// (e.g., on-prem MinIO archive or LAN model server). Defaults to `false`.
    pub allow_private_ip: bool,
    /// Explicit operator approval required for non-loopback `Model` zone egress (`RISK-026`).
    pub remote_model_egress_approved: bool,
    /// Whether this rule has been permanently tombstoned (fails closed; never renumbered).
    pub tombstoned: bool,
    /// Optional machine-readable tombstone reason.
    pub tombstone_reason: Option<String>,
}

impl AllowedDestinationRule {
    /// Validates every structural, zone-isolation, protocol, port, generation, and pin invariant.
    pub fn validate(&self) -> Result<(), NetworkZoneError> {
        validate_id(&self.rule_id).map_err(|err| NetworkZoneError::InvalidInput {
            detail: format!("invalid rule_id '{}': {err}", self.rule_id),
        })?;
        if !self.protocol.is_permitted_in_zone(self.zone) {
            return Err(NetworkZoneError::InvalidInput {
                detail: format!(
                    "protocol '{}' is prohibited in network zone '{}'",
                    self.protocol, self.zone
                ),
            });
        }
        if !self.zone.permits_grant(self.required_grant) {
            return Err(NetworkZoneError::InvalidInput {
                detail: format!(
                    "grant '{}' cannot be bound to network zone '{}' (RISK-030 containment)",
                    self.required_grant.as_str(),
                    self.zone
                ),
            });
        }
        self.target.validate(self.protocol)?;
        if self.protocol == NetworkProtocol::LocalUnixSocket {
            if self.port_start != 0 || self.port_end != 0 {
                return Err(NetworkZoneError::InvalidInput {
                    detail: "LocalUnixSocket rules must set port_start=0 and port_end=0"
                        .to_string(),
                });
            }
        } else if self.port_start == 0 || self.port_end == 0 || self.port_start > self.port_end {
            return Err(NetworkZoneError::InvalidInput {
                detail: format!("invalid port range {}..={}", self.port_start, self.port_end),
            });
        }
        if let Some(scope) = &self.required_resource_scope {
            validate_id(scope).map_err(|err| NetworkZoneError::InvalidInput {
                detail: format!("invalid required_resource_scope: {err}"),
            })?;
        }
        if let Some(adapter_gen) = &self.required_adapter_generation {
            validate_subsystem_generation(adapter_gen).map_err(|err| {
                NetworkZoneError::StaleGeneration {
                    expected: "immutable_subsystem_generation".to_string(),
                    observed: format!("{adapter_gen} ({err})"),
                }
            })?;
        }
        if self.pinned_ips.len() > MAX_PINNED_IPS_PER_RULE {
            return Err(NetworkZoneError::InvalidInput {
                detail: format!(
                    "pinned_ips count {} exceeds limit {MAX_PINNED_IPS_PER_RULE}",
                    self.pinned_ips.len()
                ),
            });
        }
        for &ip in &self.pinned_ips {
            validate_ip_address(ip)?;
            if is_cloud_metadata_ip(ip) {
                return Err(NetworkZoneError::InvalidInput {
                    detail:
                        "cloud metadata link-local IP is unconditionally prohibited in pinned_ips"
                            .to_string(),
                });
            }
            if !self.zone.private_addresses_default_allowed()
                && !self.allow_private_ip
                && !self.target.is_strictly_local()
                && is_non_public_ip(ip)
            {
                return Err(NetworkZoneError::InvalidInput {
                    detail: format!(
                        "non-public pinned IP prohibited on zone '{}' when allow_private_ip=false",
                        self.zone
                    ),
                });
            }
        }
        match &self.target {
            DestinationTarget::ExactIp(ip) => {
                if is_cloud_metadata_ip(*ip) {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "cloud metadata link-local IP is unconditionally prohibited"
                            .to_string(),
                    });
                }
                if !self.zone.private_addresses_default_allowed()
                    && !self.allow_private_ip
                    && !self.target.is_strictly_local()
                    && is_non_public_ip(*ip)
                {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: format!(
                            "non-public ExactIp prohibited on zone '{}' when allow_private_ip=false",
                            self.zone
                        ),
                    });
                }
            }
            DestinationTarget::Ipv4Cidr {
                network,
                prefix_len,
            } => {
                if cidr_contains_ipv4(*network, *prefix_len, Ipv4Addr::new(169, 254, 169, 254))
                    || cidr_contains_ipv4(*network, *prefix_len, Ipv4Addr::new(169, 254, 170, 2))
                    || cidr_contains_ipv4(*network, *prefix_len, Ipv4Addr::new(100, 100, 100, 200))
                {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: "Ipv4Cidr must not cover cloud metadata endpoints (169.254.169.254 / 169.254.170.2 / 100.100.100.200)"
                            .to_string(),
                    });
                }
            }
            DestinationTarget::ExactFqdn(_) | DestinationTarget::UnixSocketPath(_) => {}
        }
        if !self.tombstoned && self.tombstone_reason.is_some() {
            return Err(NetworkZoneError::InvalidInput {
                detail: "active (non-tombstoned) rule must not carry tombstone_reason".to_string(),
            });
        }
        if let Some(reason) = &self.tombstone_reason
            && (reason.is_empty() || reason.len() > 256)
        {
            return Err(NetworkZoneError::InvalidInput {
                detail: "tombstone_reason length must be within 1..=256".to_string(),
            });
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.rule_id);
        enc.tag(self.zone.tag());
        enc.tag(self.protocol.tag());
        self.target.encode_canonical(enc);
        enc.u64(u64::from(self.port_start));
        enc.u64(u64::from(self.port_end));
        enc.text(self.required_grant.as_str());
        encode_opt_text(enc, self.required_resource_scope.as_deref());
        encode_opt_text(enc, self.required_adapter_generation.as_deref());
        enc.u64(self.pinned_ips.len() as u64);
        for &ip in &self.pinned_ips {
            match ip {
                IpAddr::V4(v4) => {
                    enc.tag(4);
                    enc.bytes(&v4.octets());
                }
                IpAddr::V6(v6) => {
                    enc.tag(6);
                    enc.bytes(&v6.octets());
                }
            }
        }
        enc.bool(self.allow_private_ip);
        enc.bool(self.remote_model_egress_approved);
        enc.bool(self.tombstoned);
        encode_opt_text(enc, self.tombstone_reason.as_deref());
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, NetworkZoneError> {
        let rule_id = dec.text()?.to_string();
        let zone = NetworkZone::from_tag(dec.tag()?)?;
        let protocol = NetworkProtocol::from_tag(dec.tag()?)?;
        let target = DestinationTarget::decode_canonical(dec)?;
        let port_start =
            u16::try_from(dec.u64()?).map_err(|_| NetworkZoneError::PolicyTampered {
                detail: "port_start out of u16 range".to_string(),
            })?;
        let port_end = u16::try_from(dec.u64()?).map_err(|_| NetworkZoneError::PolicyTampered {
            detail: "port_end out of u16 range".to_string(),
        })?;
        let grant_str = dec.text()?;
        let required_grant =
            RuntimeGrant::from_id(grant_str).map_err(|_| NetworkZoneError::PolicyTampered {
                detail: format!("unknown RuntimeGrant '{grant_str}'"),
            })?;
        let required_resource_scope = decode_opt_text(dec)?;
        let required_adapter_generation = decode_opt_text(dec)?;
        let pin_count = dec.u64()? as usize;
        if pin_count > MAX_PINNED_IPS_PER_RULE {
            return Err(NetworkZoneError::PolicyTampered {
                detail: "pinned_ips exceeds bound".to_string(),
            });
        }
        let mut pinned_ips = BTreeSet::new();
        for _ in 0..pin_count {
            let ip_tag = dec.tag()?;
            let ip =
                match ip_tag {
                    4 => {
                        let arr: [u8; 4] = dec.bytes()?.try_into().map_err(|_| {
                            NetworkZoneError::PolicyTampered {
                                detail: "invalid pinned IPv4".to_string(),
                            }
                        })?;
                        IpAddr::V4(Ipv4Addr::from(arr))
                    }
                    6 => {
                        let arr: [u8; 16] = dec.bytes()?.try_into().map_err(|_| {
                            NetworkZoneError::PolicyTampered {
                                detail: "invalid pinned IPv6".to_string(),
                            }
                        })?;
                        IpAddr::V6(Ipv6Addr::from(arr))
                    }
                    _ => {
                        return Err(NetworkZoneError::PolicyTampered {
                            detail: format!("unknown pinned IP tag {ip_tag}"),
                        });
                    }
                };
            pinned_ips.insert(ip);
        }
        let allow_private_ip = dec.bool()?;
        let remote_model_egress_approved = dec.bool()?;
        let tombstoned = dec.bool()?;
        let tombstone_reason = decode_opt_text(dec)?;
        let rule = Self {
            rule_id,
            zone,
            protocol,
            target,
            port_start,
            port_end,
            required_grant,
            required_resource_scope,
            required_adapter_generation,
            pinned_ips,
            allow_private_ip,
            remote_model_egress_approved,
            tombstoned,
            tombstone_reason,
        };
        rule.validate()?;
        Ok(rule)
    }
}

/// Immutable, versioned network-zone destination allowlist policy with canonical persistence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkZonePolicy {
    policy_generation: String,
    config_generation: String,
    rules: BTreeMap<String, AllowedDestinationRule>,
    policy_digest: ContentDigest,
}

impl NetworkZonePolicy {
    /// Constructs and validates an immutable [`NetworkZonePolicy`].
    pub fn new(
        policy_generation: impl Into<String>,
        config_generation: impl Into<String>,
        rules: Vec<AllowedDestinationRule>,
    ) -> Result<Self, NetworkZoneError> {
        let policy_generation = policy_generation.into();
        let config_generation = config_generation.into();
        validate_subsystem_generation(&policy_generation).map_err(|err| {
            NetworkZoneError::StaleGeneration {
                expected: "immutable_policy_generation".to_string(),
                observed: format!("{policy_generation} ({err})"),
            }
        })?;
        validate_subsystem_generation(&config_generation).map_err(|err| {
            NetworkZoneError::StaleGeneration {
                expected: "immutable_config_generation".to_string(),
                observed: format!("{config_generation} ({err})"),
            }
        })?;
        if rules.len() > MAX_ZONE_RULES {
            return Err(NetworkZoneError::InvalidInput {
                detail: format!(
                    "rule count {} exceeds MAX_ZONE_RULES ({MAX_ZONE_RULES})",
                    rules.len()
                ),
            });
        }
        let mut map = BTreeMap::new();
        for rule in rules {
            rule.validate()?;
            if map.contains_key(&rule.rule_id) {
                return Err(NetworkZoneError::InvalidInput {
                    detail: format!("duplicate rule_id '{}'", rule.rule_id),
                });
            }
            map.insert(rule.rule_id.clone(), rule);
        }
        let digest = compute_policy_digest(&policy_generation, &config_generation, &map);
        Ok(Self {
            policy_generation,
            config_generation,
            rules: map,
            policy_digest: digest,
        })
    }

    /// Returns the pinned immutable policy generation ID.
    #[must_use]
    pub fn policy_generation(&self) -> &str {
        &self.policy_generation
    }

    /// Returns the pinned immutable deployment configuration generation ID.
    #[must_use]
    pub fn config_generation(&self) -> &str {
        &self.config_generation
    }

    /// Returns the deterministic SHA-256 commitment digest of this policy.
    #[must_use]
    pub const fn policy_digest(&self) -> ContentDigest {
        self.policy_digest
    }

    /// Returns all rules in canonical `rule_id` order (including tombstones).
    #[must_use]
    pub const fn rules(&self) -> &BTreeMap<String, AllowedDestinationRule> {
        &self.rules
    }

    /// Returns a new policy at the next immutable generation with `rule_id` permanently tombstoned.
    ///
    /// Rule IDs are NEVER renumbered or hard-deleted (`AGENTS.md` stable-ID doctrine).
    pub fn with_tombstoned_rule(
        &self,
        new_policy_generation: impl Into<String>,
        rule_id: &str,
        reason: impl Into<String>,
    ) -> Result<Self, NetworkZoneError> {
        let new_gen = new_policy_generation.into();
        if new_gen == self.policy_generation {
            return Err(NetworkZoneError::StaleGeneration {
                expected: "strictly_new_policy_generation".to_string(),
                observed: new_gen,
            });
        }
        let mut updated: Vec<AllowedDestinationRule> = self.rules.values().cloned().collect();
        let Some(target) = updated.iter_mut().find(|r| r.rule_id == rule_id) else {
            return Err(NetworkZoneError::InvalidInput {
                detail: format!("cannot tombstone unknown rule_id '{rule_id}'"),
            });
        };
        target.tombstoned = true;
        target.tombstone_reason = Some(reason.into());
        Self::new(new_gen, self.config_generation.clone(), updated)
    }

    /// Builds a migrated policy at `new_policy_generation` / `new_config_generation`, enforcing
    /// that every previously tombstoned rule remains tombstoned and never renumbered or resurrected!
    pub fn build_migration(
        &self,
        new_policy_generation: impl Into<String>,
        new_config_generation: impl Into<String>,
        next_rules: Vec<AllowedDestinationRule>,
    ) -> Result<Self, NetworkZoneError> {
        let new_pgen = new_policy_generation.into();
        let new_cgen = new_config_generation.into();
        if new_pgen == self.policy_generation && new_cgen == self.config_generation {
            return Err(NetworkZoneError::StaleGeneration {
                expected: "advanced_policy_or_config_generation".to_string(),
                observed: new_pgen,
            });
        }
        let candidate = Self::new(new_pgen, new_cgen, next_rules)?;
        // Enforce tombstone monotonicity: tombstoned rules may never disappear or be resurrected!
        for (id, prev) in &self.rules {
            if prev.tombstoned {
                let Some(next) = candidate.rules.get(id) else {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: format!(
                            "migration dropped tombstoned rule_id '{id}' (stable IDs may never be deleted)"
                        ),
                    });
                };
                if !next.tombstoned {
                    return Err(NetworkZoneError::InvalidInput {
                        detail: format!(
                            "migration attempted to resurrect tombstoned rule_id '{id}'"
                        ),
                    });
                }
            }
        }
        Ok(candidate)
    }

    /// Serializes this policy into a self-verifying canonical binary snapshot for crash/restart durability.
    pub fn to_canonical_bytes(&self) -> Result<Vec<u8>, NetworkZoneError> {
        let mut enc = CanonicalEncoder::new();
        enc.bytes(POLICY_WIRE_MAGIC);
        enc.u64(u64::from(POLICY_WIRE_VERSION));
        enc.text(&self.policy_generation);
        enc.text(&self.config_generation);
        enc.u64(self.rules.len() as u64);
        for rule in self.rules.values() {
            rule.encode_canonical(&mut enc);
        }
        enc.digest(self.policy_digest);
        let bytes = enc
            .finish_checked()
            .map_err(|err| NetworkZoneError::InvalidInput {
                detail: err.to_string(),
            })?;
        if bytes.len() > MAX_POLICY_WIRE_BYTES {
            return Err(NetworkZoneError::InvalidInput {
                detail: format!(
                    "policy wire bytes {} exceed MAX_POLICY_WIRE_BYTES",
                    bytes.len()
                ),
            });
        }
        Ok(bytes)
    }

    /// Restores and cryptographically verifies a [`NetworkZonePolicy`] from canonical wire bytes.
    ///
    /// Any 1-byte mutation, truncation, trailing bytes, or tampered digest fails closed with
    /// [`NetworkZoneError::PolicyTampered`].
    pub fn from_canonical_bytes(bytes: &[u8]) -> Result<Self, NetworkZoneError> {
        if bytes.len() > MAX_POLICY_WIRE_BYTES {
            return Err(NetworkZoneError::PolicyTampered {
                detail: "policy wire snapshot exceeds maximum allowed size".to_string(),
            });
        }
        let mut dec = CanonicalDecoder::new(bytes);
        let magic = dec.bytes()?;
        if magic != POLICY_WIRE_MAGIC {
            return Err(NetworkZoneError::PolicyTampered {
                detail: "invalid network zone policy wire magic".to_string(),
            });
        }
        let version = dec.u64()?;
        if version != u64::from(POLICY_WIRE_VERSION) {
            return Err(NetworkZoneError::PolicyTampered {
                detail: format!("unsupported network zone policy wire version {version}"),
            });
        }
        let policy_generation = dec.text()?.to_string();
        let config_generation = dec.text()?.to_string();
        let count = dec.u64()? as usize;
        if count > MAX_ZONE_RULES {
            return Err(NetworkZoneError::PolicyTampered {
                detail: "policy rule count exceeds MAX_ZONE_RULES".to_string(),
            });
        }
        let mut rules = Vec::with_capacity(count);
        for _ in 0..count {
            rules.push(AllowedDestinationRule::decode_canonical(&mut dec)?);
        }
        let stored_digest = dec.digest()?;
        dec.ensure_finished()?;
        let rebuilt = Self::new(policy_generation, config_generation, rules)?;
        if rebuilt.policy_digest != stored_digest {
            return Err(NetworkZoneError::PolicyTampered {
                detail: "policy commitment digest mismatch after decode".to_string(),
            });
        }
        Ok(rebuilt)
    }
}

/// Caller-supplied outbound network egress request evaluated against [`NetworkZonePolicy`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct EgressRequest {
    /// Network zone from which the caller/adapter is originating.
    pub origin_zone: NetworkZone,
    /// Target network zone of the destination.
    pub target_zone: NetworkZone,
    /// Requested transport protocol.
    pub protocol: NetworkProtocol,
    /// Destination host, IP literal, or Unix socket path (validated; never logged raw!).
    pub target_host_or_ip: String,
    /// Explicit resolved IP address supplied by the caller (mandatory for FQDN targets; zero ambient DNS).
    pub resolved_ip: Option<IpAddr>,
    /// Target port (`0` for `LocalUnixSocket`).
    pub port: u16,
    /// Number of redirect hops observed (`0` required; any redirect `> 0` fails closed!).
    pub redirect_hop_count: u8,
    /// Caller's pinned expected policy generation (stale generation fails closed!).
    pub expected_policy_generation: String,
    /// Optional immutable adapter/model generation presented by caller.
    pub adapter_generation: Option<String>,
    /// Optional resource scope verified against `AuthorityCx::require_grant_for`.
    pub resource_scope: Option<String>,
    /// True only when outbound payload has been projected through privacy minimization (`RISK-026`).
    pub privacy_minimized_projection: bool,
    /// True if payload contains raw media frames/audio (prohibited on remote `Model` egress).
    pub contains_raw_media: bool,
    /// Caller-supplied explicit timestamp (no ambient clock).
    pub requested_at: TimestampNs,
}

/// Canonical authority-plane decision receipt emitted for EVERY evaluated outbound egress request
/// (registered in `architecture/semantic_plane_registry.json` under `plane: "authority"`).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct NetworkEgressDecisionReceipt {
    /// Whether outbound egress was authorized (`true`) or denied (`false`).
    pub allowed: bool,
    /// Matched allowlist rule ID if a rule matched (including tombstoned matches).
    pub matched_rule_id: Option<String>,
    /// Originating network zone.
    pub origin_zone: NetworkZone,
    /// Target network zone.
    pub target_zone: NetworkZone,
    /// Transport protocol evaluated.
    pub protocol: NetworkProtocol,
    /// Target port evaluated.
    pub port: u16,
    /// Non-secret SHA-256 handle for the requested destination (never raw credentials/URLs!).
    pub destination_handle: ProtectedHandle,
    /// Exact pinned policy generation evaluated.
    pub policy_generation: String,
    /// Exact pinned configuration generation evaluated.
    pub config_generation: String,
    /// Digest of the evaluated [`NetworkZonePolicy`].
    pub policy_digest: ContentDigest,
    /// Required capability grant checked (if a rule or zone grant applied).
    pub checked_grant: Option<RuntimeGrant>,
    /// Stable `ERR-*` identity if `allowed == false`.
    pub denial_error_id: Option<String>,
    /// Actionable recovery class (`NeverUnchanged`, `RefreshAndRetry`, `Backoff`, etc.).
    pub recovery_class: RecoveryClass,
    /// Orthogonal epistemic knowledge state (`Known`).
    pub knowledge_state: KnowledgeState,
    /// Orthogonal provenance class (`Policy`).
    pub provenance: ProvenanceClass,
    /// Orthogonal operation outcome class (`Succeeded` or `Denied`).
    pub outcome_class: OperationOutcomeClass,
    /// Sequence number of the committed append-only audit entry.
    pub audit_sequence: u64,
    /// Cryptographic digest of the committed append-only audit entry.
    pub audit_entry_digest: ContentDigest,
    /// Whether this receipt was served from idempotency cache.
    pub deduplicated: bool,
    /// Structural invariant: receipts NEVER grant ambient network access (`false`).
    pub grants_ambient_access: bool,
    /// Structural invariant: receipts NEVER carry secret bytes (`false`).
    pub contains_secret_bytes: bool,
    /// Canonical SHA-256 commitment digest across all receipt fields.
    pub receipt_digest: ContentDigest,
}

impl NetworkEgressDecisionReceipt {
    #[allow(clippy::too_many_arguments)]
    fn build(
        allowed: bool,
        matched_rule_id: Option<String>,
        origin_zone: NetworkZone,
        target_zone: NetworkZone,
        protocol: NetworkProtocol,
        port: u16,
        destination_handle: ProtectedHandle,
        policy: &NetworkZonePolicy,
        checked_grant: Option<RuntimeGrant>,
        denial_error_id: Option<String>,
        recovery_class: RecoveryClass,
        audit_sequence: u64,
        audit_entry_digest: ContentDigest,
        deduplicated: bool,
    ) -> Self {
        let outcome_class = if allowed {
            OperationOutcomeClass::Succeeded
        } else {
            OperationOutcomeClass::Denied
        };
        let mut enc = CanonicalEncoder::new();
        enc.text(DECISION_RECEIPT_TAG);
        enc.bool(allowed);
        encode_opt_text(&mut enc, matched_rule_id.as_deref());
        enc.tag(origin_zone.tag());
        enc.tag(target_zone.tag());
        enc.tag(protocol.tag());
        enc.u64(u64::from(port));
        enc.text(&destination_handle.handle_id);
        enc.digest(destination_handle.content_digest);
        enc.text(policy.policy_generation());
        enc.text(policy.config_generation());
        enc.digest(policy.policy_digest());
        encode_opt_text(&mut enc, checked_grant.map(RuntimeGrant::as_str));
        encode_opt_text(&mut enc, denial_error_id.as_deref());
        enc.text(recovery_class.as_str());
        enc.text(KnowledgeState::Known.as_str());
        enc.text(ProvenanceClass::Policy.as_str());
        enc.text(outcome_class.as_str());
        enc.u64(audit_sequence);
        enc.digest(audit_entry_digest);
        enc.bool(false); // grants_ambient_access == false
        enc.bool(false); // contains_secret_bytes == false
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        Self {
            allowed,
            matched_rule_id,
            origin_zone,
            target_zone,
            protocol,
            port,
            destination_handle,
            policy_generation: policy.policy_generation().to_string(),
            config_generation: policy.config_generation().to_string(),
            policy_digest: policy.policy_digest(),
            checked_grant,
            denial_error_id,
            recovery_class,
            knowledge_state: KnowledgeState::Known,
            provenance: ProvenanceClass::Policy,
            outcome_class,
            audit_sequence,
            audit_entry_digest,
            deduplicated,
            grants_ambient_access: false,
            contains_secret_bytes: false,
            receipt_digest,
        }
    }
}

/// Non-secret receipt emitted on audited policy migration or rollback.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct PolicyMigrationReceipt {
    /// Previous policy generation.
    pub previous_policy_generation: String,
    /// Newly activated policy generation.
    pub activated_policy_generation: String,
    /// Digest of the newly activated policy.
    pub activated_policy_digest: ContentDigest,
    /// Whether this transition was a rollback to a prior retained snapshot.
    pub is_rollback: bool,
    /// Sequence number of the committed `GenerationActivation` audit entry.
    pub audit_sequence: u64,
    /// Cryptographic digest of the committed audit entry.
    pub audit_entry_digest: ContentDigest,
    /// Canonical SHA-256 commitment digest.
    pub migration_digest: ContentDigest,
}

/// Typed, redaction-safe error surface for network zone & destination allowlist enforcement.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum NetworkZoneError {
    /// Outbound egress was denied fail-closed; carries the audited non-secret denial receipt!
    EgressDenied {
        /// Audited non-secret denial receipt (`allowed == false`).
        receipt: Box<NetworkEgressDecisionReceipt>,
        /// Stable `ERR-*` identity for this denial.
        error_id: &'static str,
        /// Non-secret actionable denial explanation.
        detail: String,
    },
    /// Runtime authority binding or grant refusal (before egress decision evaluation).
    AuthorityDenied {
        /// Non-secret explanation.
        detail: String,
    },
    /// Runtime region cancellation was requested; new outbound egress refused.
    Cancelled {
        /// Non-secret reason.
        reason: String,
    },
    /// Stale or invalid (`"latest"`) policy/config/adapter generation.
    StaleGeneration {
        /// Expected generation.
        expected: String,
        /// Observed generation.
        observed: String,
    },
    /// Malformed destination, CIDR, host, protocol, or rule input.
    InvalidInput {
        /// Non-secret explanation.
        detail: String,
    },
    /// Serialized policy snapshot failed canonical decode or digest verification.
    PolicyTampered {
        /// Non-secret explanation.
        detail: String,
    },
    /// Consequential decision refused fail-closed because audit commit failed.
    AuditFailClosed {
        /// Underlying audit failure detail.
        detail: String,
    },
    /// Idempotency key reused with conflicting egress request semantics.
    IdempotencyConflict {
        /// Conflicting idempotency key.
        key: String,
    },
    /// Underlying observability/audit subsystem error.
    Observability(ObservabilityError),
}

impl NetworkZoneError {
    /// Returns the stable machine-readable `ERR-*` error identity.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::EgressDenied { error_id, .. } => error_id,
            Self::AuthorityDenied { .. } => ERR_NET_UNAUTHORIZED_001,
            Self::Cancelled { .. } => ERR_NET_CANCELLED_001,
            Self::StaleGeneration { .. } => ERR_NET_STALE_GENERATION_001,
            Self::InvalidInput { .. } => ERR_NET_INVALID_INPUT_001,
            Self::PolicyTampered { .. } => ERR_NET_POLICY_TAMPERED_001,
            Self::AuditFailClosed { .. } => ERR_NET_AUDIT_FAIL_CLOSED_001,
            Self::IdempotencyConflict { .. } => ERR_NET_IDEMPOTENCY_CONFLICT_001,
            Self::Observability(err) => err.error_id(),
        }
    }

    /// Returns safe recovery guidance class.
    #[must_use]
    pub const fn recovery_class(&self) -> RecoveryClass {
        match self {
            Self::EgressDenied { receipt, .. } => receipt.recovery_class,
            Self::AuthorityDenied { .. }
            | Self::Cancelled { .. }
            | Self::InvalidInput { .. }
            | Self::IdempotencyConflict { .. } => RecoveryClass::NeverUnchanged,
            Self::StaleGeneration { .. } => RecoveryClass::RefreshAndRetry,
            Self::PolicyTampered { .. } | Self::AuditFailClosed { .. } => {
                RecoveryClass::OperatorActionRequired
            }
            Self::Observability(err) => err.recovery_class(),
        }
    }

    /// Returns the audited denial receipt if this error is [`Self::EgressDenied`].
    #[must_use]
    pub fn denial_receipt(&self) -> Option<&NetworkEgressDecisionReceipt> {
        match self {
            Self::EgressDenied { receipt, .. } => Some(receipt),
            _ => None,
        }
    }

    /// Formats a diagnostic string sanitized through [`PrivacyRedactionGate`] guaranteeing
    /// zero credentials, tokens, or registered canaries appear in output.
    pub fn redacted_diagnostic(&self, gate: &mut PrivacyRedactionGate) -> String {
        let raw = format!("[{}] {}", self.error_id(), self);
        gate.sanitize_text(
            PrivacyClassification::OperationalInterior,
            RetentionClass::OperationalRing,
            &raw,
        )
        .text
    }
}

impl fmt::Display for NetworkZoneError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::EgressDenied {
                error_id, detail, ..
            } => write!(f, "network egress denied [{error_id}]: {detail}"),
            Self::AuthorityDenied { detail } => write!(f, "authority denied: {detail}"),
            Self::Cancelled { reason } => write!(f, "network egress cancelled: {reason}"),
            Self::StaleGeneration { expected, observed } => write!(
                f,
                "stale network policy generation: expected '{expected}', observed '{observed}'"
            ),
            Self::InvalidInput { detail } => write!(f, "invalid network zone input: {detail}"),
            Self::PolicyTampered { detail } => {
                write!(f, "network zone policy tampered/corrupt: {detail}")
            }
            Self::AuditFailClosed { detail } => {
                write!(f, "network egress refused fail-closed on audit: {detail}")
            }
            Self::IdempotencyConflict { key } => {
                write!(
                    f,
                    "idempotency key '{key}' reused with conflicting egress request"
                )
            }
            Self::Observability(err) => write!(f, "{err}"),
        }
    }
}

impl std::error::Error for NetworkZoneError {}

impl From<AuthorityError> for NetworkZoneError {
    fn from(value: AuthorityError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<GrantError> for NetworkZoneError {
    fn from(value: GrantError) -> Self {
        Self::AuthorityDenied {
            detail: value.to_string(),
        }
    }
}

impl From<ContractError> for NetworkZoneError {
    fn from(value: ContractError) -> Self {
        Self::PolicyTampered {
            detail: value.to_string(),
        }
    }
}

impl From<ObservabilityError> for NetworkZoneError {
    fn from(value: ObservabilityError) -> Self {
        match value {
            ObservabilityError::AuditFailClosed { fault, guidance } => Self::AuditFailClosed {
                detail: format!("{fault}: {guidance}"),
            },
            other => Self::Observability(other),
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct RetainedDecision {
    fingerprint: ContentDigest,
    receipt: NetworkEgressDecisionReceipt,
    denial_detail: Option<(&'static str, String)>,
}

/// Optional tracing sink passed to [`NetworkZoneEnforcer::evaluate_egress`] to emit
/// `SPAN-POLICY-DECIDE-001` spans correlated with the audit trail.
pub struct EgressTraceSink<'a> {
    /// Active trace recorder.
    pub recorder: &'a mut TraceRecorder,
    /// Registered observability ID registry.
    pub registry: &'a ObservabilityIdRegistry,
}

/// Caller-owned authoritative network-zone and destination-allowlist enforcer.
///
/// Wires [`NetworkZonePolicy`] directly to [`AuthorityCx`], [`RegionTree`],
/// [`AppendOnlyAuditLog`], [`PrivacyRedactionGate`], and optional [`TraceRecorder`].
pub struct NetworkZoneEnforcer {
    policy: NetworkZonePolicy,
    previous_policy: Option<NetworkZonePolicy>,
    seen_policy_generations: BTreeSet<String>,
    audit: AppendOnlyAuditLog,
    gate: PrivacyRedactionGate,
    idempotency: BTreeMap<String, RetainedDecision>,
    idempotency_order: VecDeque<String>,
}

impl NetworkZoneEnforcer {
    /// Opens an enforcer with an immutable validated [`NetworkZonePolicy`] and fresh
    /// append-only cryptographic audit log + redaction gate.
    pub fn open(
        policy: NetworkZonePolicy,
        audit_log_id: impl Into<String>,
        max_audit_entries: usize,
    ) -> Result<Self, NetworkZoneError> {
        let audit = AppendOnlyAuditLog::open(audit_log_id, max_audit_entries)?;
        let mut seen = BTreeSet::new();
        seen.insert(policy.policy_generation().to_string());
        Ok(Self {
            policy,
            previous_policy: None,
            seen_policy_generations: seen,
            audit,
            gate: PrivacyRedactionGate::new(),
            idempotency: BTreeMap::new(),
            idempotency_order: VecDeque::new(),
        })
    }

    /// Borrows the active immutable [`NetworkZonePolicy`].
    #[must_use]
    pub const fn policy(&self) -> &NetworkZonePolicy {
        &self.policy
    }

    /// Borrows the append-only cryptographic audit log.
    #[must_use]
    pub const fn audit_log(&self) -> &AppendOnlyAuditLog {
        &self.audit
    }

    /// Borrows the append-only cryptographic audit log mutably (e.g., epoch rotation or fault injection).
    pub fn audit_log_mut(&mut self) -> &mut AppendOnlyAuditLog {
        &mut self.audit
    }

    /// Borrows the privacy redaction gate mutably (e.g., to register secret canaries).
    pub fn redaction_gate_mut(&mut self) -> &mut PrivacyRedactionGate {
        &mut self.gate
    }

    /// Injects or clears an audit sink fault for deterministic fail-closed fault testing.
    pub fn set_audit_sink_fault(&mut self, fault: Option<AuditSinkFault>) {
        self.audit.set_sink_fault(fault);
    }

    /// Verifies the complete cryptographic audit hash chain.
    pub fn verify_audit_chain(&self) -> Result<AuditChainReceipt, NetworkZoneError> {
        Ok(self.audit.verify_chain()?)
    }

    /// Exports the active policy as self-verifying canonical bytes for crash/restart durability.
    pub fn export_policy_bytes(&self) -> Result<Vec<u8>, NetworkZoneError> {
        self.policy.to_canonical_bytes()
    }

    /// Evaluates one outbound [`EgressRequest`] fail-closed under explicit `AuthorityCx` + `RegionTree`.
    ///
    /// * Returns `Ok(NetworkEgressDecisionReceipt)` with `allowed == true` ONLY when every
    ///   zone-isolation, protocol, destination, DNS-pin, anti-SSRF, privacy, generation,
    ///   capability, pressure, and fail-closed audit invariant passes.
    /// * Denials commit a sanitized [`AuditActionKind::Denial`] entry to [`AppendOnlyAuditLog`]
    ///   and return `Err(NetworkZoneError::EgressDenied { receipt, .. })` so callers cannot
    ///   accidentally proceed on a denied decision while retaining the audited receipt.
    #[allow(clippy::too_many_arguments)]
    pub fn evaluate_egress(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        request: &EgressRequest,
        correlation: CorrelationContext,
        idempotency_key: Option<&IdempotencyKey>,
        pressure: ResourcePressure,
        mut trace_sink: Option<EgressTraceSink<'_>>,
    ) -> Result<NetworkEgressDecisionReceipt, NetworkZoneError> {
        // 1. Always verify live authority binding and cancellation BEFORE probing idempotency!
        authority.require_bound(tree)?;
        if authority.is_cancel_requested(tree)? {
            return Err(NetworkZoneError::Cancelled {
                reason: "runtime region cancellation requested; new outbound egress refused"
                    .to_string(),
            });
        }

        // Compute non-secret destination handle up front (never stores raw host/userinfo!).
        let dest_handle = build_destination_handle(
            request.target_zone,
            request.protocol,
            &request.target_host_or_ip,
            request.port,
        );

        let fingerprint = compute_request_fingerprint(
            authority.region().as_str(),
            request,
            &dest_handle,
            &self.policy,
        );
        if let Some(retained) = self.check_idempotency(idempotency_key, fingerprint)? {
            return match retained.denial_detail {
                None => Ok(retained.receipt),
                Some((error_id, detail)) => Err(NetworkZoneError::EgressDenied {
                    receipt: Box::new(retained.receipt),
                    error_id,
                    detail,
                }),
            };
        }

        // 2. Preflight fail-closed audit log AND optional trace registry BEFORE producing any decision!
        self.audit
            .preflight_consequential(authority, tree, &correlation, request.requested_at)?;
        if let Some(sink) = trace_sink.as_ref() {
            let _ = sink.registry.resolve_active_span(SPAN_POLICY_DECIDE_001)?;
        }

        // 3. Evaluate deterministic decision chain.
        let decision = self.decide_core(authority, request, pressure);

        // 4. Commit sanitized consequential audit entry (and optional SPAN-POLICY-DECIDE-001).
        match decision {
            CoreDecision::Allow {
                rule_id,
                checked_grant,
            } => {
                let resource_label = format!(
                    "zone:{}:proto:{}:{}",
                    request.target_zone, request.protocol, dest_handle.handle_id
                );
                let note = format!(
                    "allowed_egress origin={} target={} rule={} gen={}",
                    request.origin_zone,
                    request.target_zone,
                    rule_id,
                    self.policy.policy_generation()
                );
                let (audit_seq, audit_digest) = self.commit_audit_entry(
                    authority,
                    tree,
                    correlation.clone(),
                    AuditActionKind::AuthorityCapabilityCheck {
                        required_grant: checked_grant,
                        resource: resource_label,
                        granted: true,
                    },
                    request.requested_at,
                    note,
                )?;
                if let Some(sink) = trace_sink.as_mut() {
                    self.record_policy_span(
                        sink,
                        correlation,
                        request,
                        &dest_handle,
                        OperationOutcomeClass::Succeeded,
                        None,
                    )?;
                }
                let receipt = NetworkEgressDecisionReceipt::build(
                    true,
                    Some(rule_id),
                    request.origin_zone,
                    request.target_zone,
                    request.protocol,
                    request.port,
                    dest_handle,
                    &self.policy,
                    Some(checked_grant),
                    None,
                    RecoveryClass::NeverUnchanged,
                    audit_seq,
                    audit_digest,
                    false,
                );
                self.record_idempotency(idempotency_key, fingerprint, receipt.clone(), None);
                Ok(receipt)
            }
            CoreDecision::Deny {
                matched_rule_id,
                checked_grant,
                error_id,
                recovery_class,
                reason_code,
                detail,
            } => {
                let parsed_error_id =
                    ErrorId::parse(error_id).map_err(|err| NetworkZoneError::InvalidInput {
                        detail: format!("invalid error_id '{error_id}': {err}"),
                    })?;
                let sanitized_detail = self
                    .gate
                    .sanitize_text(
                        PrivacyClassification::OperationalInterior,
                        RetentionClass::AuditImmutable,
                        &detail,
                    )
                    .text;
                let note = format!(
                    "denied_egress origin={} target={} handle={} reason={}",
                    request.origin_zone, request.target_zone, dest_handle.handle_id, reason_code
                );
                let (audit_seq, audit_digest) = self.commit_audit_entry(
                    authority,
                    tree,
                    correlation.clone(),
                    AuditActionKind::Denial {
                        denied_grant: checked_grant,
                        error_id: parsed_error_id.clone(),
                        reason_code: reason_code.to_string(),
                    },
                    request.requested_at,
                    note,
                )?;
                if let Some(sink) = trace_sink.as_mut() {
                    self.record_policy_span(
                        sink,
                        correlation,
                        request,
                        &dest_handle,
                        OperationOutcomeClass::Denied,
                        Some(parsed_error_id),
                    )?;
                }
                let receipt = NetworkEgressDecisionReceipt::build(
                    false,
                    matched_rule_id,
                    request.origin_zone,
                    request.target_zone,
                    request.protocol,
                    request.port,
                    dest_handle,
                    &self.policy,
                    checked_grant,
                    Some(error_id.to_string()),
                    recovery_class,
                    audit_seq,
                    audit_digest,
                    false,
                );
                // Only cache terminal non-retryable (`NeverUnchanged`) denials; never poison
                // idempotency cache with transient `Backoff`, `RefreshAndRetry`, or operator-action denials!
                if recovery_class == RecoveryClass::NeverUnchanged {
                    self.record_idempotency(
                        idempotency_key,
                        fingerprint,
                        receipt.clone(),
                        Some((error_id, sanitized_detail.clone())),
                    );
                }
                Err(NetworkZoneError::EgressDenied {
                    receipt: Box::new(receipt),
                    error_id,
                    detail: sanitized_detail,
                })
            }
        }
    }

    /// Migrates the active [`NetworkZonePolicy`] to a new validated immutable generation,
    /// enforcing `RuntimeGrant::RepairCommit`, strictly unseen generation ID (preventing
    /// silent replay of retired generations), tombstone monotonicity, fail-closed
    /// `AuditActionKind::GenerationActivation`, and retaining the prior policy for rollback.
    pub fn migrate_policy(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        next_policy: NetworkZonePolicy,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<PolicyMigrationReceipt, NetworkZoneError> {
        authority.require_bound(tree)?;
        if authority.is_cancel_requested(tree)? {
            return Err(NetworkZoneError::Cancelled {
                reason: "cannot migrate network zone policy during cancellation".to_string(),
            });
        }
        authority.require_grant(RuntimeGrant::RepairCommit)?;

        if self
            .seen_policy_generations
            .contains(next_policy.policy_generation())
        {
            return Err(NetworkZoneError::StaleGeneration {
                expected: "strictly_new_unseen_policy_generation".to_string(),
                observed: next_policy.policy_generation().to_string(),
            });
        }

        // Enforce generation advance and tombstone preservation relative to active policy.
        let validated = self.policy.build_migration(
            next_policy.policy_generation().to_string(),
            next_policy.config_generation().to_string(),
            next_policy.rules().values().cloned().collect(),
        )?;

        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let prev_gen = self.policy.policy_generation().to_string();
        let next_gen = validated.policy_generation().to_string();
        let next_digest = validated.policy_digest();

        let (audit_seq, audit_digest) = self.commit_audit_entry(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Policy,
                previous_generation: Some(prev_gen.clone()),
                activated_generation: next_gen.clone(),
                artifact_digest: next_digest,
            },
            recorded_at,
            format!("migrated_network_zone_policy {prev_gen} -> {next_gen}"),
        )?;

        self.seen_policy_generations.insert(next_gen.clone());
        let old = std::mem::replace(&mut self.policy, validated);
        self.previous_policy = Some(old);
        // Clear retained idempotency cache across policy generation boundaries so stale
        // decisions from an older generation can never be replayed.
        self.idempotency.clear();
        self.idempotency_order.clear();

        Ok(build_migration_receipt(
            prev_gen,
            next_gen,
            next_digest,
            false,
            audit_seq,
            audit_digest,
        ))
    }

    /// Atomically rolls back to the immediately preceding retained [`NetworkZonePolicy`] snapshot,
    /// committing a fail-closed `GenerationActivation` audit entry.
    pub fn rollback_policy(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        recorded_at: TimestampNs,
    ) -> Result<PolicyMigrationReceipt, NetworkZoneError> {
        authority.require_bound(tree)?;
        authority.require_grant(RuntimeGrant::RepairCommit)?;
        let Some(prev) = self.previous_policy.clone() else {
            return Err(NetworkZoneError::InvalidInput {
                detail: "no previous network zone policy snapshot available for rollback"
                    .to_string(),
            });
        };
        self.audit
            .preflight_consequential(authority, tree, &correlation, recorded_at)?;

        let current_gen = self.policy.policy_generation().to_string();
        let restored_gen = prev.policy_generation().to_string();
        let restored_digest = prev.policy_digest();

        let (audit_seq, audit_digest) = self.commit_audit_entry(
            authority,
            tree,
            correlation,
            AuditActionKind::GenerationActivation {
                kind: GenerationKind::Policy,
                previous_generation: Some(current_gen.clone()),
                activated_generation: restored_gen.clone(),
                artifact_digest: restored_digest,
            },
            recorded_at,
            format!("rolled_back_network_zone_policy {current_gen} -> {restored_gen}"),
        )?;

        self.policy = prev;
        self.previous_policy = None;
        self.idempotency.clear();
        self.idempotency_order.clear();

        Ok(build_migration_receipt(
            current_gen,
            restored_gen,
            restored_digest,
            true,
            audit_seq,
            audit_digest,
        ))
    }

    fn decide_core(
        &self,
        authority: &AuthorityCx,
        request: &EgressRequest,
        pressure: ResourcePressure,
    ) -> CoreDecision {
        // Check 1: Pinned policy generation match (reject `"latest"` or stale caller!).
        if validate_subsystem_generation(&request.expected_policy_generation).is_err()
            || request.expected_policy_generation != self.policy.policy_generation()
        {
            return CoreDecision::Deny {
                matched_rule_id: None,
                checked_grant: None,
                error_id: ERR_NET_STALE_GENERATION_001,
                recovery_class: RecoveryClass::RefreshAndRetry,
                reason_code: "stale_policy_generation",
                detail: format!(
                    "expected policy generation '{}', active is '{}'",
                    request.expected_policy_generation,
                    self.policy.policy_generation()
                ),
            };
        }

        // Check 2: Redirects are unconditionally forbidden (prevents allowlist bypass via 301/302!).
        if request.redirect_hop_count > 0 {
            return CoreDecision::Deny {
                matched_rule_id: None,
                checked_grant: None,
                error_id: ERR_NET_REDIRECT_DENIED_001,
                recovery_class: RecoveryClass::NeverUnchanged,
                reason_code: "redirect_forbidden",
                detail: format!(
                    "outbound redirects are prohibited (observed {} hops)",
                    request.redirect_hop_count
                ),
            };
        }

        // Check 3: Reject malformed destination strings (wildcards, URL userinfo `@`, schemes, control bytes).
        if let Err(reason) =
            validate_request_host_or_ip(&request.target_host_or_ip, request.protocol)
        {
            return CoreDecision::Deny {
                matched_rule_id: None,
                checked_grant: None,
                error_id: ERR_NET_INVALID_INPUT_001,
                recovery_class: RecoveryClass::NeverUnchanged,
                reason_code: "malformed_destination",
                detail: reason,
            };
        }

        // Check 4: Compromise-containment cross-zone isolation matrix (`RISK-030`).
        if !zone_transition_allowed(request.origin_zone, request.target_zone) {
            return CoreDecision::Deny {
                matched_rule_id: None,
                checked_grant: None,
                error_id: ERR_NET_ZONE_ISOLATION_001,
                recovery_class: RecoveryClass::NeverUnchanged,
                reason_code: "cross_zone_compromise_containment",
                detail: format!(
                    "origin zone '{}' is prohibited from reaching target zone '{}' (RISK-030)",
                    request.origin_zone, request.target_zone
                ),
            };
        }

        // Check 5: Zone-level protocol policy (e.g., no plaintext RTSP in Archive/Notification/Update/Model).
        if !request.protocol.is_permitted_in_zone(request.target_zone) {
            return CoreDecision::Deny {
                matched_rule_id: None,
                checked_grant: None,
                error_id: ERR_NET_PROTOCOL_PROHIBITED_001,
                recovery_class: RecoveryClass::NeverUnchanged,
                reason_code: "protocol_prohibited_in_zone",
                detail: format!(
                    "protocol '{}' is prohibited in zone '{}'",
                    request.protocol, request.target_zone
                ),
            };
        }

        // Check 6: Critical resource pressure shedding for non-essential egress zones.
        if pressure == ResourcePressure::Critical
            && !request.target_zone.admitted_under_critical_pressure()
        {
            return CoreDecision::Deny {
                matched_rule_id: None,
                checked_grant: None,
                error_id: ERR_NET_PRESSURE_SHED_001,
                recovery_class: RecoveryClass::Backoff,
                reason_code: "critical_pressure_egress_shed",
                detail: format!(
                    "non-essential outbound egress to zone '{}' shed under Critical resource pressure",
                    request.target_zone
                ),
            };
        }

        // Check 7: Collect ALL candidate rules matching (zone, protocol, port, target) in
        // deterministic canonical specificity order (exact targets before CIDR, then rule_id).
        // Evaluating every active candidate ensures overlapping CIDR/scope/generation rules
        // do not shadow a legitimate authorized rule.
        let mut tombstoned_match: Option<&AllowedDestinationRule> = None;
        let mut active_candidates: Vec<&AllowedDestinationRule> = Vec::new();

        for rule in self.policy.rules().values() {
            if rule.zone != request.target_zone || rule.protocol != request.protocol {
                continue;
            }
            if request.port < rule.port_start || request.port > rule.port_end {
                continue;
            }
            if !rule.target.matches_request_host(&request.target_host_or_ip) {
                continue;
            }
            if rule.tombstoned {
                if tombstoned_match.is_none() {
                    tombstoned_match = Some(rule);
                }
            } else {
                active_candidates.push(rule);
            }
        }

        if active_candidates.is_empty() {
            if let Some(tomb) = tombstoned_match {
                return CoreDecision::Deny {
                    matched_rule_id: Some(tomb.rule_id.clone()),
                    checked_grant: Some(tomb.required_grant),
                    error_id: ERR_NET_RULE_TOMBSTONED_001,
                    recovery_class: RecoveryClass::RefreshAndRetry,
                    reason_code: "allowlist_rule_tombstoned",
                    detail: format!(
                        "destination rule '{}' is tombstoned: {}",
                        tomb.rule_id,
                        tomb.tombstone_reason
                            .as_deref()
                            .unwrap_or("superseded by policy migration")
                    ),
                };
            }
            return CoreDecision::Deny {
                matched_rule_id: None,
                checked_grant: None,
                error_id: ERR_NET_DESTINATION_UNDECLARED_001,
                recovery_class: RecoveryClass::NeverUnchanged,
                reason_code: "undeclared_destination",
                detail: format!(
                    "undeclared destination for zone '{}' protocol '{}' port {}",
                    request.target_zone, request.protocol, request.port
                ),
            };
        }

        // Sort exact targets ahead of CIDR rules (tie-break by canonical `rule_id`).
        active_candidates.sort_by(|a, b| {
            let a_cidr = matches!(a.target, DestinationTarget::Ipv4Cidr { .. });
            let b_cidr = matches!(b.target, DestinationTarget::Ipv4Cidr { .. });
            a_cidr.cmp(&b_cidr).then_with(|| a.rule_id.cmp(&b.rule_id))
        });

        let mut first_denial: Option<CoreDecision> = None;
        for rule in active_candidates {
            match evaluate_single_rule(authority, rule, request) {
                allow @ CoreDecision::Allow { .. } => return allow,
                deny @ CoreDecision::Deny { .. } => {
                    if first_denial.is_none() {
                        first_denial = Some(deny);
                    }
                }
            }
        }
        first_denial.unwrap_or(CoreDecision::Deny {
            matched_rule_id: None,
            checked_grant: None,
            error_id: ERR_NET_DESTINATION_UNDECLARED_001,
            recovery_class: RecoveryClass::NeverUnchanged,
            reason_code: "undeclared_destination",
            detail: "no matching active allowlist rule satisfied authorization".to_string(),
        })
    }

    fn commit_audit_entry(
        &mut self,
        authority: &AuthorityCx,
        tree: &RegionTree,
        correlation: CorrelationContext,
        action: AuditActionKind,
        recorded_at: TimestampNs,
        raw_note: String,
    ) -> Result<(u64, ContentDigest), NetworkZoneError> {
        let outcome = self.audit.append(
            authority,
            tree,
            &mut self.gate,
            AuditAppendRequest {
                correlation,
                action,
                consequence: AuditConsequence::Consequential,
                retention: RetentionClass::AuditImmutable,
                recorded_at,
                raw_note,
            },
        )?;
        match outcome {
            AuditAppendOutcome::Committed(entry) => Ok((entry.sequence, entry.entry_digest)),
            AuditAppendOutcome::DegradedReadOnly { fault, .. } => {
                Err(NetworkZoneError::AuditFailClosed {
                    detail: format!("consequential network decision degraded on {fault}"),
                })
            }
        }
    }

    fn record_policy_span(
        &mut self,
        sink: &mut EgressTraceSink<'_>,
        correlation: CorrelationContext,
        request: &EgressRequest,
        dest_handle: &ProtectedHandle,
        outcome: OperationOutcomeClass,
        error_id: Option<ErrorId>,
    ) -> Result<(), NetworkZoneError> {
        let _ = sink.recorder.record_span(
            sink.registry,
            &mut self.gate,
            SpanSubmission {
                registered_span_id: SPAN_POLICY_DECIDE_001.to_string(),
                parent: None,
                correlation,
                criticality: SpanCriticality::SecurityDecision,
                started_at: request.requested_at,
                ended_at: request.requested_at,
                outcome,
                error_id,
                retention: RetentionClass::AuditImmutable,
                attributes: vec![
                    (
                        "origin_zone".to_string(),
                        PrivacyClassification::PublicMetadata,
                        request.origin_zone.as_str().to_string(),
                    ),
                    (
                        "target_zone".to_string(),
                        PrivacyClassification::PublicMetadata,
                        request.target_zone.as_str().to_string(),
                    ),
                    (
                        "protocol".to_string(),
                        PrivacyClassification::PublicMetadata,
                        request.protocol.as_str().to_string(),
                    ),
                    (
                        "policy_generation".to_string(),
                        PrivacyClassification::PublicMetadata,
                        self.policy.policy_generation().to_string(),
                    ),
                ],
                protected_handles: vec![dest_handle.clone()],
            },
        )?;
        Ok(())
    }

    fn check_idempotency(
        &self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
    ) -> Result<Option<RetainedDecision>, NetworkZoneError> {
        let Some(k) = key else {
            return Ok(None);
        };
        if let Some(retained) = self.idempotency.get(k.as_str()) {
            if retained.fingerprint != fingerprint {
                return Err(NetworkZoneError::IdempotencyConflict {
                    key: k.as_str().to_string(),
                });
            }
            let mut dedup = retained.clone();
            dedup.receipt.deduplicated = true;
            return Ok(Some(dedup));
        }
        Ok(None)
    }

    fn record_idempotency(
        &mut self,
        key: Option<&IdempotencyKey>,
        fingerprint: ContentDigest,
        receipt: NetworkEgressDecisionReceipt,
        denial_detail: Option<(&'static str, String)>,
    ) {
        let Some(k) = key else {
            return;
        };
        let key_str = k.as_str().to_string();
        if !self.idempotency.contains_key(&key_str) {
            if self.idempotency_order.len() >= MAX_RETAINED_EGRESS_IDEMPOTENCY
                && let Some(oldest) = self.idempotency_order.pop_front()
            {
                self.idempotency.remove(&oldest);
            }
            self.idempotency_order.push_back(key_str.clone());
        }
        self.idempotency.insert(
            key_str,
            RetainedDecision {
                fingerprint,
                receipt,
                denial_detail,
            },
        );
    }
}

enum CoreDecision {
    Allow {
        rule_id: String,
        checked_grant: RuntimeGrant,
    },
    Deny {
        matched_rule_id: Option<String>,
        checked_grant: Option<RuntimeGrant>,
        error_id: &'static str,
        recovery_class: RecoveryClass,
        reason_code: &'static str,
        detail: String,
    },
}

fn evaluate_single_rule(
    authority: &AuthorityCx,
    rule: &AllowedDestinationRule,
    request: &EgressRequest,
) -> CoreDecision {
    // Check 8: Explicit resolved IP validation, DNS pinning, cloud IMDS block, and anti-SSRF guard!
    if let Err(detail) = verify_resolved_ip_and_ssrf(rule, request) {
        return CoreDecision::Deny {
            matched_rule_id: Some(rule.rule_id.clone()),
            checked_grant: Some(rule.required_grant),
            error_id: ERR_NET_SSRF_OR_DNS_PIN_001,
            recovery_class: RecoveryClass::NeverUnchanged,
            reason_code: "ssrf_or_dns_pin_blocked",
            detail,
        };
    }

    // Check 9: Remote model privacy & approval gate (`RISK-026`)!
    if request.target_zone == NetworkZone::Model && !rule.target.is_strictly_local() {
        if !rule.remote_model_egress_approved {
            return CoreDecision::Deny {
                matched_rule_id: Some(rule.rule_id.clone()),
                checked_grant: Some(rule.required_grant),
                error_id: ERR_NET_REMOTE_MODEL_PRIVACY_001,
                recovery_class: RecoveryClass::OperatorActionRequired,
                reason_code: "remote_model_egress_unapproved",
                detail: format!(
                    "remote model destination '{}' lacks explicit remote_model_egress_approved (RISK-026)",
                    rule.rule_id
                ),
            };
        }
        if !request.privacy_minimized_projection || request.contains_raw_media {
            return CoreDecision::Deny {
                matched_rule_id: Some(rule.rule_id.clone()),
                checked_grant: Some(rule.required_grant),
                error_id: ERR_NET_REMOTE_MODEL_PRIVACY_001,
                recovery_class: RecoveryClass::NeverUnchanged,
                reason_code: "remote_model_raw_or_unprojected_payload",
                detail: "remote model egress requires privacy_minimized_projection=true and contains_raw_media=false (RISK-026)".to_string(),
            };
        }
    }

    // Check 10: Pinned immutable adapter/model generation match!
    if let Some(expected_adapter_gen) = &rule.required_adapter_generation {
        let matches = request
            .adapter_generation
            .as_deref()
            .is_some_and(|presented| {
                validate_subsystem_generation(presented).is_ok()
                    && presented == expected_adapter_gen
            });
        if !matches {
            return CoreDecision::Deny {
                matched_rule_id: Some(rule.rule_id.clone()),
                checked_grant: Some(rule.required_grant),
                error_id: ERR_NET_STALE_GENERATION_001,
                recovery_class: RecoveryClass::RefreshAndRetry,
                reason_code: "stale_adapter_generation",
                detail: format!(
                    "rule '{}' requires adapter generation '{}'",
                    rule.rule_id, expected_adapter_gen
                ),
            };
        }
    }

    // Check 11: Exact capability grant and optional resource scope on `AuthorityCx`!
    let grant_result = match (&rule.required_resource_scope, &request.resource_scope) {
        (Some(required_scope), Some(presented_scope)) if presented_scope == required_scope => {
            authority.require_grant_for(rule.required_grant, required_scope)
        }
        (Some(required_scope), _) => {
            return CoreDecision::Deny {
                matched_rule_id: Some(rule.rule_id.clone()),
                checked_grant: Some(rule.required_grant),
                error_id: ERR_NET_UNAUTHORIZED_001,
                recovery_class: RecoveryClass::NeverUnchanged,
                reason_code: "resource_scope_mismatch",
                detail: format!(
                    "rule '{}' requires exact resource scope '{}'",
                    rule.rule_id, required_scope
                ),
            };
        }
        (None, Some(presented_scope)) => {
            authority.require_grant_for(rule.required_grant, presented_scope)
        }
        (None, None) => authority.require_grant(rule.required_grant),
    };
    if let Err(err) = grant_result {
        return CoreDecision::Deny {
            matched_rule_id: Some(rule.rule_id.clone()),
            checked_grant: Some(rule.required_grant),
            error_id: ERR_NET_UNAUTHORIZED_001,
            recovery_class: RecoveryClass::NeverUnchanged,
            reason_code: "missing_capability_grant",
            detail: err.to_string(),
        };
    }

    CoreDecision::Allow {
        rule_id: rule.rule_id.clone(),
        checked_grant: rule.required_grant,
    }
}

/// Returns true if `ip` is a well-known cloud instance metadata endpoint (`169.254.169.254`,
/// `169.254.170.2`, `100.100.100.200`, or AWS IPv6 IMDS `fd00:ec2::254`). Blocked across ALL zones!
#[must_use]
pub const fn is_cloud_metadata_ip(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            (o[0] == 169 && o[1] == 254 && o[2] == 169 && o[3] == 254)
                || (o[0] == 169 && o[1] == 254 && o[2] == 170 && o[3] == 2)
                || (o[0] == 100 && o[1] == 100 && o[2] == 100 && o[3] == 200)
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0xfd00
                && s[1] == 0x0ec2
                && s[2] == 0
                && s[3] == 0
                && s[4] == 0
                && s[5] == 0
                && s[6] == 0
                && s[7] == 0x0254
        }
    }
}

const fn cidr_contains_ipv4(network: [u8; 4], prefix_len: u8, target: Ipv4Addr) -> bool {
    if prefix_len > 32 {
        return false;
    }
    let mask = if prefix_len == 32 {
        u32::MAX
    } else if prefix_len == 0 {
        0
    } else {
        !((1_u32 << (32 - prefix_len)) - 1)
    };
    let net = u32::from_be_bytes(network) & mask;
    let tgt = u32::from_be_bytes(target.octets()) & mask;
    net == tgt
}

/// Validates an IP address against unspecified, multicast, broadcast, and IPv4-mapped IPv6 bypasses.
fn validate_ip_address(ip: IpAddr) -> Result<(), NetworkZoneError> {
    if is_ipv4_mapped_v6(ip) {
        return Err(NetworkZoneError::InvalidInput {
            detail: "IPv4-mapped IPv6 addresses (::ffff:x.x.x.x) are prohibited".to_string(),
        });
    }
    match ip {
        IpAddr::V4(v4) => {
            if v4.is_unspecified() || v4.is_multicast() || v4.is_broadcast() {
                return Err(NetworkZoneError::InvalidInput {
                    detail: "IPv4 unspecified, multicast, or broadcast address prohibited"
                        .to_string(),
                });
            }
        }
        IpAddr::V6(v6) => {
            if v6.is_unspecified() || v6.is_multicast() {
                return Err(NetworkZoneError::InvalidInput {
                    detail: "IPv6 unspecified or multicast address prohibited".to_string(),
                });
            }
        }
    }
    Ok(())
}

/// Detects IPv4-mapped IPv6 addresses (`::ffff:0:0/96`) commonly used to bypass IPv4 SSRF filters.
#[must_use]
pub const fn is_ipv4_mapped_v6(ip: IpAddr) -> bool {
    match ip {
        IpAddr::V4(_) => false,
        IpAddr::V6(v6) => {
            let s = v6.segments();
            s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0xffff
        }
    }
}

/// Returns true if `ip` is private, loopback, link-local (including cloud metadata `169.254.169.254`),
/// CGNAT (`100.64.0.0/10`), ULA (`fc00::/7`), NAT64 (`64:ff9b::/96`), IPv4-compatible IPv6,
/// 6to4 (`2002::/16`), Teredo (`2001::/32`), reserved/benchmarking, or unspecified/multicast/broadcast.
#[must_use]
pub const fn is_non_public_ip(ip: IpAddr) -> bool {
    if is_ipv4_mapped_v6(ip) || is_cloud_metadata_ip(ip) {
        return true;
    }
    match ip {
        IpAddr::V4(v4) => {
            let o = v4.octets();
            v4.is_private()
                || v4.is_loopback()
                || v4.is_link_local()
                || v4.is_unspecified()
                || v4.is_broadcast()
                || v4.is_multicast()
                || (o[0] == 100 && (o[1] & 0xc0) == 64) // RFC 6598 CGNAT 100.64.0.0/10
                || o[0] == 0 // "this network" 0.0.0.0/8
                || (o[0] == 192 && o[1] == 0 && o[2] == 0) // RFC 6890 IETF protocol 192.0.0.0/24
                || (o[0] == 198 && (o[1] == 18 || o[1] == 19)) // RFC 2544 benchmarking 198.18.0.0/15
                || o[0] >= 240 // Class E reserved 240.0.0.0/4
        }
        IpAddr::V6(v6) => {
            let s = v6.segments();
            v6.is_loopback()
                || v6.is_unspecified()
                || v6.is_multicast()
                || (s[0] & 0xfe00) == 0xfc00 // RFC 4193 ULA fc00::/7
                || (s[0] & 0xffc0) == 0xfe80 // RFC 4291 link-local fe80::/10
                || (s[0] == 0x0064 && s[1] == 0xff9b && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) // RFC 6052 NAT64 64:ff9b::/96
                || (s[0] == 0 && s[1] == 0 && s[2] == 0 && s[3] == 0 && s[4] == 0 && s[5] == 0) // IPv4-compatible ::a.b.c.d
                || s[0] == 0x2002 // RFC 3056 6to4 2002::/16
                || (s[0] == 0x2001 && s[1] == 0x0000) // RFC 4380 Teredo 2001::/32
        }
    }
}

fn validate_exact_fqdn(host: &str) -> Result<(), NetworkZoneError> {
    if host.is_empty() || host.len() > 253 {
        return Err(NetworkZoneError::InvalidInput {
            detail: "FQDN length must be within 1..=253".to_string(),
        });
    }
    if host.contains('*')
        || host.contains('@')
        || host.contains("://")
        || host.contains('/')
        || host.contains('?')
        || host.contains('#')
        || host.contains(':')
        || host.starts_with('.')
        || host.ends_with('.')
    {
        return Err(NetworkZoneError::InvalidInput {
            detail: "FQDN must not contain wildcards, userinfo, scheme, port, or path characters"
                .to_string(),
        });
    }
    if host.parse::<IpAddr>().is_ok() {
        return Err(NetworkZoneError::InvalidInput {
            detail: "IP literal must use ExactIp instead of ExactFqdn".to_string(),
        });
    }
    let mut label_count = 0usize;
    for label in host.split('.') {
        label_count += 1;
        if label.is_empty() || label.len() > 63 {
            return Err(NetworkZoneError::InvalidInput {
                detail: "FQDN label length must be within 1..=63".to_string(),
            });
        }
        let b = label.as_bytes();
        if b[0] == b'-' || b[b.len() - 1] == b'-' {
            return Err(NetworkZoneError::InvalidInput {
                detail: "FQDN label cannot start or end with '-'".to_string(),
            });
        }
        if !b
            .iter()
            .all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || *c == b'-')
        {
            return Err(NetworkZoneError::InvalidInput {
                detail: "FQDN must contain lowercase ASCII letters, digits, '-' and '.' only"
                    .to_string(),
            });
        }
    }
    if label_count < 2 {
        return Err(NetworkZoneError::InvalidInput {
            detail: "FQDN must include at least two DNS labels (bare hostnames prohibited)"
                .to_string(),
        });
    }
    Ok(())
}

fn validate_unix_socket_path(path: &str) -> Result<(), NetworkZoneError> {
    if !path.starts_with('/') || path.ends_with('/') || path.len() < 2 || path.len() > 256 {
        return Err(NetworkZoneError::InvalidInput {
            detail: "Unix socket path must be normalized absolute file path with length 2..=256"
                .to_string(),
        });
    }
    if path.contains("..") || path.contains("//") || path.contains('\0') || path.contains('@') {
        return Err(NetworkZoneError::InvalidInput {
            detail: "Unix socket path must not contain traversal, '//', NUL, or '@' characters"
                .to_string(),
        });
    }
    if !path.bytes().all(|b| (0x21..=0x7e).contains(&b)) {
        return Err(NetworkZoneError::InvalidInput {
            detail: "Unix socket path must contain printable non-whitespace ASCII only".to_string(),
        });
    }
    Ok(())
}

fn validate_request_host_or_ip(host: &str, protocol: NetworkProtocol) -> Result<(), String> {
    if host.is_empty() || host.len() > 256 {
        return Err("destination host/path length must be within 1..=256".to_string());
    }
    if host.contains('@') || host.contains("://") || host.contains('*') {
        return Err(
            "destination host must not contain URL userinfo ('@'), scheme, or wildcard ('*')"
                .to_string(),
        );
    }
    if protocol == NetworkProtocol::LocalUnixSocket {
        return validate_unix_socket_path(host).map_err(|e| e.to_string());
    }
    if let Ok(ip) = host.parse::<IpAddr>() {
        return validate_ip_address(ip).map_err(|e| e.to_string());
    }
    validate_exact_fqdn(host).map_err(|e| e.to_string())
}

fn verify_resolved_ip_and_ssrf(
    rule: &AllowedDestinationRule,
    request: &EgressRequest,
) -> Result<(), String> {
    if request.protocol == NetworkProtocol::LocalUnixSocket {
        return Ok(());
    }
    let effective_ip = match &rule.target {
        DestinationTarget::ExactIp(ip) => {
            if let Some(res) = request.resolved_ip
                && res != *ip
            {
                return Err("resolved_ip disagrees with ExactIp target".to_string());
            }
            *ip
        }
        DestinationTarget::Ipv4Cidr { .. } => {
            let parsed = request
                .target_host_or_ip
                .parse::<IpAddr>()
                .map_err(|_| "CIDR rule requires exact IPv4 literal in request".to_string())?;
            if let Some(res) = request.resolved_ip
                && res != parsed
            {
                return Err("resolved_ip disagrees with requested IPv4 address".to_string());
            }
            parsed
        }
        DestinationTarget::ExactFqdn(_) => {
            // Zero ambient DNS: FQDN requests MUST carry an explicit resolved IP!
            let Some(res) = request.resolved_ip else {
                return Err(
                    "FQDN destination requires explicit caller-supplied resolved_ip (no ambient DNS)"
                        .to_string(),
                );
            };
            res
        }
        DestinationTarget::UnixSocketPath(_) => return Ok(()),
    };

    validate_ip_address(effective_ip).map_err(|e| e.to_string())?;

    if is_cloud_metadata_ip(effective_ip) {
        return Err(
            "cloud metadata endpoint is unconditionally prohibited across all zones".to_string(),
        );
    }

    if !rule.pinned_ips.is_empty() && !rule.pinned_ips.contains(&effective_ip) {
        return Err(format!(
            "resolved IP is not in rule '{}' pinned_ips allowlist (DNS rebinding blocked)",
            rule.rule_id
        ));
    }

    if request.protocol == NetworkProtocol::LocalLoopbackControl && !effective_ip.is_loopback() {
        return Err("LocalLoopbackControl resolved to non-loopback address".to_string());
    }

    // Anti-SSRF guard on public-egress zones (`Archive`, `Notification`, `Update`, remote `Model`):
    if !request.target_zone.private_addresses_default_allowed()
        && !rule.allow_private_ip
        && !rule.target.is_strictly_local()
        && is_non_public_ip(effective_ip)
    {
        return Err(format!(
            "resolved non-public/SSRF IP blocked on zone '{}' rule '{}' (allow_private_ip=false)",
            request.target_zone, rule.rule_id
        ));
    }
    Ok(())
}

/// Derives a deterministic, non-secret [`ProtectedHandle`] for a requested destination without
/// exposing raw hostnames, URL userinfo, or credentials in audit trails or receipts.
#[must_use]
pub fn build_destination_handle(
    zone: NetworkZone,
    protocol: NetworkProtocol,
    target_host_or_ip: &str,
    port: u16,
) -> ProtectedHandle {
    let mut enc = CanonicalEncoder::new();
    enc.text(DEST_HANDLE_TAG);
    enc.tag(zone.tag());
    enc.tag(protocol.tag());
    enc.text(target_host_or_ip);
    enc.u64(u64::from(port));
    let bytes = enc.finish();
    ProtectedHandle::from_raw_bytes(
        PrivacyClassification::OperationalInterior,
        RetentionClass::AuditImmutable,
        &bytes,
    )
}

fn compute_policy_digest(
    policy_generation: &str,
    config_generation: &str,
    rules: &BTreeMap<String, AllowedDestinationRule>,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(POLICY_DIGEST_TAG);
    enc.text(policy_generation);
    enc.text(config_generation);
    enc.u64(rules.len() as u64);
    for rule in rules.values() {
        rule.encode_canonical(&mut enc);
    }
    ContentDigest::sha256(&enc.finish())
}

fn compute_request_fingerprint(
    actor_region: &str,
    request: &EgressRequest,
    dest_handle: &ProtectedHandle,
    policy: &NetworkZonePolicy,
) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(DECISION_RECEIPT_TAG);
    enc.text("idempotency");
    enc.text(actor_region);
    enc.tag(request.origin_zone.tag());
    enc.tag(request.target_zone.tag());
    enc.tag(request.protocol.tag());
    enc.digest(dest_handle.content_digest);
    enc.u64(u64::from(request.port));
    enc.tag(request.redirect_hop_count);
    enc.text(&request.expected_policy_generation);
    enc.digest(policy.policy_digest());
    encode_opt_text(&mut enc, request.adapter_generation.as_deref());
    encode_opt_text(&mut enc, request.resource_scope.as_deref());
    enc.bool(request.privacy_minimized_projection);
    enc.bool(request.contains_raw_media);
    match request.resolved_ip {
        Some(IpAddr::V4(v4)) => {
            enc.tag(4);
            enc.bytes(&v4.octets());
        }
        Some(IpAddr::V6(v6)) => {
            enc.tag(6);
            enc.bytes(&v6.octets());
        }
        None => enc.tag(0),
    }
    ContentDigest::sha256(&enc.finish())
}

fn build_migration_receipt(
    previous_policy_generation: String,
    activated_policy_generation: String,
    activated_policy_digest: ContentDigest,
    is_rollback: bool,
    audit_sequence: u64,
    audit_entry_digest: ContentDigest,
) -> PolicyMigrationReceipt {
    let mut enc = CanonicalEncoder::new();
    enc.text(MIGRATION_RECEIPT_TAG);
    enc.text(&previous_policy_generation);
    enc.text(&activated_policy_generation);
    enc.digest(activated_policy_digest);
    enc.bool(is_rollback);
    enc.u64(audit_sequence);
    enc.digest(audit_entry_digest);
    let migration_digest = ContentDigest::sha256(&enc.finish());
    PolicyMigrationReceipt {
        previous_policy_generation,
        activated_policy_generation,
        activated_policy_digest,
        is_rollback,
        audit_sequence,
        audit_entry_digest,
        migration_digest,
    }
}

fn encode_opt_text(enc: &mut CanonicalEncoder, value: Option<&str>) {
    match value {
        Some(s) => {
            enc.bool(true);
            enc.text(s);
        }
        None => enc.bool(false),
    }
}

fn decode_opt_text(dec: &mut CanonicalDecoder<'_>) -> Result<Option<String>, NetworkZoneError> {
    if dec.bool()? {
        Ok(Some(dec.text()?.to_string()))
    } else {
        Ok(None)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn seven_normative_zones_and_containment_matrix() {
        assert_eq!(NetworkZone::ALL.len(), 7);
        // VendorLab and Source are strictly contained (RISK-030).
        for target in NetworkZone::ALL {
            assert_eq!(
                zone_transition_allowed(NetworkZone::VendorLab, target),
                target == NetworkZone::VendorLab
            );
            assert_eq!(
                zone_transition_allowed(NetworkZone::Source, target),
                target == NetworkZone::Source
            );
        }
        // Production Operator never crosses into VendorLab.
        assert!(!zone_transition_allowed(
            NetworkZone::Operator,
            NetworkZone::VendorLab
        ));
        assert!(zone_transition_allowed(
            NetworkZone::Operator,
            NetworkZone::Archive
        ));
    }

    #[test]
    fn non_public_ip_and_ipv4_mapped_v6_detection() {
        // Cloud metadata endpoint 169.254.169.254 MUST be flagged non-public!
        assert!(is_non_public_ip(IpAddr::V4(Ipv4Addr::new(
            169, 254, 169, 254
        ))));
        assert!(is_non_public_ip(IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1))));
        assert!(is_non_public_ip(IpAddr::V4(Ipv4Addr::new(100, 64, 0, 1))));
        assert!(is_non_public_ip(IpAddr::V4(Ipv4Addr::LOCALHOST)));
        assert!(!is_non_public_ip(IpAddr::V4(Ipv4Addr::new(
            198, 51, 100, 7
        ))));

        let mapped = IpAddr::V6(Ipv6Addr::new(0, 0, 0, 0, 0, 0xffff, 0x7f00, 0x0001));
        assert!(is_ipv4_mapped_v6(mapped));
        assert!(is_non_public_ip(mapped));
        assert!(validate_ip_address(mapped).is_err());
    }

    #[test]
    fn fqdn_rejects_wildcards_userinfo_and_latest_generation() {
        assert!(validate_exact_fqdn("*.example.invalid").is_err());
        assert!(validate_exact_fqdn("user:pass@hooks.example.invalid").is_err());
        assert!(validate_exact_fqdn("https://hooks.example.invalid").is_err());
        assert!(validate_exact_fqdn("localhost").is_err());
        assert!(validate_exact_fqdn("hooks.example.invalid").is_ok());

        let bad_policy = NetworkZonePolicy::new("policy:latest", "cfg:site:v1", Vec::new());
        assert!(matches!(
            bad_policy,
            Err(NetworkZoneError::StaleGeneration { .. })
        ));
    }
}

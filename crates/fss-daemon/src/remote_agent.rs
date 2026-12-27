#![forbid(unsafe_code)]
//! Mutually authenticated pure-Rust RFC 8446 TLS 1.3 remote `fss/1` + MCP transport with
//! compile-time session-typed OCap capability attenuation (`RC-96`, `RC-T89`, Alien A5 §3.6/§5.2).
//!
//! Semantic plane: `"authority"`.
//!
//! ## Architectural Guarantees
//! - **Default-off exposure:** [`RemoteAgentConfig::default()`] sets `enabled = false` and
//!   `allow_remote_agent = false`. Binding fails closed with [`ERR_REMOTE_DISABLED_001`] unless
//!   explicitly enabled by the operator.
//! - **Pure-Rust RFC 8446 TLS 1.3 + Mutual Ed25519 X.509 Auth:** Uses first-party
//!   [`fss_reference::net::tls13::Tls13Stream`] (ALPN `fss-agent-mtls/1`) plus mutual client
//!   X.509 SPKI pin verification and transcript-bound Ed25519 proof of possession against
//!   [`ClientTrustRegistry`]. Never trusts an unverified `--principal` audit label.
//! - **Compile-Time Typestate / Session-Typed OCap Machine (`RemoteRpcSession<S>`):**
//!   `Unauthenticated -> MutualTlsAuthenticated -> AttenuatedSessionBound -> PlanPrepared -> CommitInFlight -> Reconciled`.
//!   Invalid transitions fail to compile at the type level.
//! - **Monotonic Capability Attenuation Lattice (`CapabilityCaveat`):**
//!   Delegated caveats strictly narrow ($\sqsubseteq$) operations, sites, sensors, budgets, and
//!   expiry. Expiry is checked conservatively against [`CaptureInterval`] clock-uncertainty bounds
//!   (`now_interval.latest < expires_at_ns`), rejecting ambiguous skew fail-closed.
//! - **Live CRL Revocation:** Revoking a client SPKI cuts active `follow` streams within one
//!   bounded heartbeat with zero post-revocation deltas delivered and appends an immutable audit
//!   record.
//! - **Replay, Slowloris, & Mid-Commit Disconnect Safety:** Monotonic per-session nonces refuse
//!   replays; bounded frame size and socket read/write timeouts isolate slowloris/oversized
//!   clients without harming sibling sessions; `commit` persists an idempotent durable journal
//!   record before responding so a socket drop mid-commit recovers via `wait` with zero duplicate
//!   effect execution.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::io::{Read, Write};
use std::marker::PhantomData;
use std::net::{IpAddr, Ipv4Addr, SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use fss_core::{
    CanonicalDecoder, CanonicalEncoder, CaptureInterval, ContentDigest, DigestAlgorithm, RegionId,
    TimestampNs, sha256,
};
use fss_reference::net::tls13::{
    CipherSuite, Ed25519SigningKey, Ed25519VerifyingKey, Tls13ClientConfig, Tls13Stream,
    TlsTrustPolicy, connect_tls13_tcp, parse_x509_der,
};
use fss_runtime::asupersync_ops::{ScopedRegionWorker, ScopedWorkerReceipt, WorkerCancelToken};
use fss_vault::{EntropySource, OsEntropy};

/// ALPN protocol token negotiated for remote authenticated `fss/1` + MCP sessions.
pub const REMOTE_AGENT_TLS_ALPN: &[u8] = b"fss-agent-mtls/1";

/// Stable error code when the remote listener is disabled by default.
pub const ERR_REMOTE_DISABLED_001: &str = "ERR-REMOTE-DISABLED-001";
/// Stable error code when client mTLS authentication fails (untrusted/invalid/revoked cert).
pub const ERR_REMOTE_AUTH_001: &str = "ERR-REMOTE-AUTH-001";
/// Stable error code when a delegated capability caveat attempts escalation beyond its parent.
pub const ERR_REMOTE_ESCALATION_001: &str = "ERR-REMOTE-ESCALATION-001";
/// Stable error code when a caveat is expired or ambiguous within clock uncertainty.
pub const ERR_REMOTE_CAVEAT_EXPIRED_001: &str = "ERR-REMOTE-CAVEAT-EXPIRED-001";
/// Stable error code when a per-session monotonic request nonce is replayed or non-increasing.
pub const ERR_REMOTE_NONCE_REPLAY_001: &str = "ERR-REMOTE-NONCE-REPLAY-001";
/// Stable error code when a frame exceeds the bounded per-connection byte ceiling.
pub const ERR_REMOTE_FRAME_TOO_LARGE_001: &str = "ERR-REMOTE-FRAME-TOO-LARGE-001";
/// Stable error code when a client certificate is revoked mid-stream or before auth.
pub const ERR_REMOTE_CERT_REVOKED_001: &str = "ERR-REMOTE-CERT-REVOKED-001";
/// Stable error code when an operation is disallowed by the bound capability caveat.
pub const ERR_REMOTE_OP_FORBIDDEN_001: &str = "ERR-REMOTE-OP-FORBIDDEN-001";
/// Stable error code when an RPC session transitions into `ReconcileRequired` after a disconnect.
pub const ERR_REMOTE_RECONCILE_REQUIRED_001: &str = "ERR-REMOTE-RECONCILE-REQUIRED-001";

/// Default maximum bounded frame payload size (256 KiB).
pub const DEFAULT_MAX_REMOTE_FRAME_BYTES: usize = 256 * 1024;
/// Default per-connection socket read/write timeout preventing slowloris starvation.
pub const DEFAULT_REMOTE_IO_TIMEOUT: Duration = Duration::from_secs(2);
/// Default maximum concurrent remote connections.
pub const DEFAULT_MAX_REMOTE_CONNECTIONS: usize = 16;
/// Default streaming `follow` heartbeat interval for CRL revocation checks.
pub const DEFAULT_FOLLOW_HEARTBEAT: Duration = Duration::from_millis(25);

const FRAME_AUTH_CHALLENGE: u8 = 0x01;
const FRAME_AUTH_PROOF: u8 = 0x02;
const FRAME_AUTH_OK: u8 = 0x03;
const FRAME_RPC_REQUEST: u8 = 0x10;
const FRAME_RPC_RESPONSE: u8 = 0x11;
const FRAME_FOLLOW_START: u8 = 0x20;
const FRAME_FOLLOW_DELTA: u8 = 0x21;
const FRAME_FOLLOW_TERMINATED: u8 = 0x22;
const FRAME_ERROR: u8 = 0x7f;

/// Canonical set of all 14 `AOP-001..014` operations exposed over remote `fss/1` + MCP.
pub const CANONICAL_AGENT_OPERATIONS: [&str; 14] = [
    "session.open",
    "orient",
    "query",
    "investigate",
    "plan",
    "commit",
    "wait",
    "handoff",
    "doctor",
    "follow",
    "hydrate",
    "control",
    "audit",
    "close",
];

/// Typed errors returned by the remote authenticated `fss/1` + MCP transport.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum RemoteAgentError {
    /// Listener refused to start because remote exposure is disabled by default.
    RemoteDisabled,
    /// Client certificate missing, untrusted, malformed, or proof signature invalid.
    AuthenticationFailed(String),
    /// Client SPKI pin has been revoked on the live CRL.
    CertificateRevoked(ContentDigest),
    /// Requested caveat attempted to escalate privileges beyond its parent grant.
    CapabilityEscalationRefused(String),
    /// Caveat expired or falls inside the conservative clock-uncertainty window.
    CaveatExpiredOrSkewAmbiguous {
        /// Hard expiration timestamp on the caveat.
        expires_at_ns: TimestampNs,
        /// Earliest bound of the server's clock-uncertainty interval.
        now_earliest_ns: TimestampNs,
        /// Latest bound of the server's clock-uncertainty interval.
        now_latest_ns: TimestampNs,
    },
    /// Operation is not included in the bound attenuated caveat.
    OperationNotPermitted(String),
    /// Nonce is not strictly greater than the last accepted nonce on this session.
    NonceReplay {
        /// Nonce received in the rejected request.
        received: u64,
        /// Last accepted monotonic nonce on this session.
        last_accepted: u64,
    },
    /// Frame header declared a payload larger than `max_frame_bytes`.
    FrameTooLarge {
        /// Declared payload byte length from the wire header.
        declared: usize,
        /// Configured maximum frame byte ceiling.
        max: usize,
    },
    /// Commit entered dispatch before socket failure; caller must reconcile via `wait`.
    ReconcileRequired {
        /// Client idempotency key to pass to `wait`.
        idempotency_key: String,
        /// Human-readable reconciliation detail.
        detail: String,
    },
    /// Underlying TLS, framing, or socket I/O failure.
    Transport(String),
}

impl RemoteAgentError {
    /// Stable machine error identifier for structured envelopes and audit logs.
    #[must_use]
    pub const fn error_id(&self) -> &'static str {
        match self {
            Self::RemoteDisabled => ERR_REMOTE_DISABLED_001,
            Self::AuthenticationFailed(_) => ERR_REMOTE_AUTH_001,
            Self::CertificateRevoked(_) => ERR_REMOTE_CERT_REVOKED_001,
            Self::CapabilityEscalationRefused(_) => ERR_REMOTE_ESCALATION_001,
            Self::CaveatExpiredOrSkewAmbiguous { .. } => ERR_REMOTE_CAVEAT_EXPIRED_001,
            Self::OperationNotPermitted(_) => ERR_REMOTE_OP_FORBIDDEN_001,
            Self::NonceReplay { .. } => ERR_REMOTE_NONCE_REPLAY_001,
            Self::FrameTooLarge { .. } => ERR_REMOTE_FRAME_TOO_LARGE_001,
            Self::ReconcileRequired { .. } => ERR_REMOTE_RECONCILE_REQUIRED_001,
            Self::Transport(_) => "ERR-REMOTE-TRANSPORT-001",
        }
    }
}

impl fmt::Display for RemoteAgentError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}: {:?}", self.error_id(), self)
    }
}

impl std::error::Error for RemoteAgentError {}

/// Monotonic object-capability caveat lattice element ($\sqsubseteq$).
///
/// Any delegated child caveat must strictly narrow or equal the parent on every axis
/// (operations, sites, sensors, token budget, byte budget, and expiration timestamp).
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CapabilityCaveat {
    /// Permitted `AOP-*` operation names.
    pub allowed_ops: BTreeSet<String>,
    /// Permitted site identifiers.
    pub allowed_sites: BTreeSet<String>,
    /// Permitted sensor identifiers.
    pub allowed_sensors: BTreeSet<String>,
    /// Maximum token budget permitted under this capability.
    pub max_tokens: u64,
    /// Maximum response byte budget permitted under this capability.
    pub max_bytes: u64,
    /// Hard expiration timestamp (UTC nanoseconds).
    pub expires_at_ns: TimestampNs,
    /// Optional digest of the parent caveat from which this caveat was attenuated.
    pub parent_digest: Option<ContentDigest>,
}

impl CapabilityCaveat {
    /// Constructs a full-operation root caveat for an authorized principal.
    #[must_use]
    pub fn full_root(
        sites: impl IntoIterator<Item = String>,
        sensors: impl IntoIterator<Item = String>,
        max_tokens: u64,
        max_bytes: u64,
        expires_at_ns: TimestampNs,
    ) -> Self {
        Self {
            allowed_ops: CANONICAL_AGENT_OPERATIONS
                .iter()
                .map(|op| (*op).to_owned())
                .collect(),
            allowed_sites: sites.into_iter().collect(),
            allowed_sensors: sensors.into_iter().collect(),
            max_tokens,
            max_bytes,
            expires_at_ns,
            parent_digest: None,
        }
    }

    /// Deterministic SHA-256 digest of this caveat for receipts and audit records.
    #[must_use]
    pub fn digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        self.encode_canonical(&mut enc);
        ContentDigest::sha256(&enc.finish())
    }

    /// Returns `true` iff `self` is a monotonic attenuation ($\sqsubseteq$) of `parent`.
    #[must_use]
    pub fn is_attenuation_of(&self, parent: &Self) -> bool {
        self.allowed_ops.is_subset(&parent.allowed_ops)
            && self.allowed_sites.is_subset(&parent.allowed_sites)
            && self.allowed_sensors.is_subset(&parent.allowed_sensors)
            && self.max_tokens <= parent.max_tokens
            && self.max_bytes <= parent.max_bytes
            && self.expires_at_ns <= parent.expires_at_ns
    }

    /// Produces a strictly attenuated child caveat, refusing any escalation on any axis.
    pub fn attenuate(&self, mut child: Self) -> Result<Self, RemoteAgentError> {
        if !child.allowed_ops.is_subset(&self.allowed_ops) {
            return Err(RemoteAgentError::CapabilityEscalationRefused(
                "child caveat requested operations outside parent grant".to_owned(),
            ));
        }
        if !child.allowed_sites.is_subset(&self.allowed_sites) {
            return Err(RemoteAgentError::CapabilityEscalationRefused(
                "child caveat requested sites outside parent grant".to_owned(),
            ));
        }
        if !child.allowed_sensors.is_subset(&self.allowed_sensors) {
            return Err(RemoteAgentError::CapabilityEscalationRefused(
                "child caveat requested sensors outside parent grant".to_owned(),
            ));
        }
        if child.max_tokens > self.max_tokens {
            return Err(RemoteAgentError::CapabilityEscalationRefused(format!(
                "child max_tokens {} exceeds parent {}",
                child.max_tokens, self.max_tokens
            )));
        }
        if child.max_bytes > self.max_bytes {
            return Err(RemoteAgentError::CapabilityEscalationRefused(format!(
                "child max_bytes {} exceeds parent {}",
                child.max_bytes, self.max_bytes
            )));
        }
        if child.expires_at_ns > self.expires_at_ns {
            return Err(RemoteAgentError::CapabilityEscalationRefused(format!(
                "child expires_at_ns {} exceeds parent {}",
                child.expires_at_ns.0, self.expires_at_ns.0
            )));
        }
        child.parent_digest = Some(self.digest());
        Ok(child)
    }

    /// Evaluates expiry conservatively against a clock-uncertainty interval (`CaptureInterval`).
    ///
    /// Fails closed whenever `expires_at_ns <= now_interval.latest` (including any expiry inside
    /// the `[earliest, latest]` uncertainty window — never accepts optimistically).
    pub fn verify_not_expired_conservative(
        &self,
        now_interval: CaptureInterval,
    ) -> Result<(), RemoteAgentError> {
        if self.expires_at_ns <= now_interval.latest {
            return Err(RemoteAgentError::CaveatExpiredOrSkewAmbiguous {
                expires_at_ns: self.expires_at_ns,
                now_earliest_ns: now_interval.earliest,
                now_latest_ns: now_interval.latest,
            });
        }
        Ok(())
    }

    /// Checks whether `operation` is explicitly permitted by this caveat.
    pub fn check_operation(&self, operation: &str) -> Result<(), RemoteAgentError> {
        if !self.allowed_ops.contains(operation) {
            return Err(RemoteAgentError::OperationNotPermitted(
                operation.to_owned(),
            ));
        }
        Ok(())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u32(self.allowed_ops.len() as u32);
        for op in &self.allowed_ops {
            enc.text(op);
        }
        enc.u32(self.allowed_sites.len() as u32);
        for site in &self.allowed_sites {
            enc.text(site);
        }
        enc.u32(self.allowed_sensors.len() as u32);
        for sensor in &self.allowed_sensors {
            enc.text(sensor);
        }
        enc.u64(self.max_tokens);
        enc.u64(self.max_bytes);
        enc.i128(self.expires_at_ns.0);
        match self.parent_digest {
            Some(d) => {
                enc.u8(1);
                enc.digest(d);
            }
            None => enc.u8(0),
        }
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, RemoteAgentError> {
        let op_len = dec
            .u32()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))? as usize;
        if op_len > 1024 {
            return Err(RemoteAgentError::Transport(
                "capability caveat allowed_ops exceeds bound".to_owned(),
            ));
        }
        let mut allowed_ops = BTreeSet::new();
        for _ in 0..op_len {
            let s = dec
                .text()
                .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
                .to_owned();
            allowed_ops.insert(s);
        }
        let site_len =
            dec.u32()
                .map_err(|e| RemoteAgentError::Transport(e.to_string()))? as usize;
        if site_len > 1024 {
            return Err(RemoteAgentError::Transport(
                "capability caveat allowed_sites exceeds bound".to_owned(),
            ));
        }
        let mut allowed_sites = BTreeSet::new();
        for _ in 0..site_len {
            let s = dec
                .text()
                .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
                .to_owned();
            allowed_sites.insert(s);
        }
        let sensor_len =
            dec.u32()
                .map_err(|e| RemoteAgentError::Transport(e.to_string()))? as usize;
        if sensor_len > 1024 {
            return Err(RemoteAgentError::Transport(
                "capability caveat allowed_sensors exceeds bound".to_owned(),
            ));
        }
        let mut allowed_sensors = BTreeSet::new();
        for _ in 0..sensor_len {
            let s = dec
                .text()
                .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
                .to_owned();
            allowed_sensors.insert(s);
        }
        let max_tokens = dec
            .u64()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
        let max_bytes = dec
            .u64()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
        let expires_at_ns = TimestampNs(
            dec.i128()
                .map_err(|e| RemoteAgentError::Transport(e.to_string()))?,
        );
        let has_parent = dec
            .u8()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
        let parent_digest = if has_parent == 1 {
            Some(
                dec.digest()
                    .map_err(|e| RemoteAgentError::Transport(e.to_string()))?,
            )
        } else {
            None
        };
        Ok(Self {
            allowed_ops,
            allowed_sites,
            allowed_sensors,
            max_tokens,
            max_bytes,
            expires_at_ns,
            parent_digest,
        })
    }
}

/// Pinned client mTLS identity and root capability grant.
#[derive(Clone, Debug)]
pub struct ClientCredentialGrant {
    /// Authenticated principal identifier bound to the pinned client SPKI.
    pub principal_id: String,
    /// Exact SHA-256 digest of the client's X.509 `SubjectPublicKeyInfo`.
    pub cert_spki_sha256: ContentDigest,
    /// Pinned Ed25519 verifying key extracted from the client certificate.
    pub verifying_key: Ed25519VerifyingKey,
    /// Root capability caveat bounding all attenuated sessions for this principal.
    pub root_caveat: CapabilityCaveat,
}

/// Immutable audit entry appended for every auth decision, refusal, revocation, or commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteAuditRecord {
    /// Monotonic sequence number in the audit log.
    pub seq: u64,
    /// Principal ID if identified, else `"unauthenticated"`.
    pub principal_id: String,
    /// Operation or lifecycle phase (`auth`, `follow`, `commit`, `frame_guard`, etc.).
    pub operation: String,
    /// Outcome label (`accepted`, `refused`, `revoked_mid_follow`, `reconcile_required`).
    pub outcome: String,
    /// Optional stable error code.
    pub error_id: Option<String>,
    /// Caveat digest if bound.
    pub attenuation_digest: Option<ContentDigest>,
    /// Short non-secret detail string.
    pub detail: String,
}

/// Live client trust registry and revocation list (CRL) shared across remote server workers.
#[derive(Clone, Default)]
pub struct ClientTrustRegistry {
    grants: Arc<RwLock<BTreeMap<ContentDigest, ClientCredentialGrant>>>,
    revoked: Arc<RwLock<BTreeSet<ContentDigest>>>,
    audit_log: Arc<Mutex<Vec<RemoteAuditRecord>>>,
    audit_seq: Arc<AtomicU64>,
}

impl ClientTrustRegistry {
    /// Creates an empty trust registry (default-deny for all client certificates).
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Pins a client X.509 certificate (DER) to a `principal_id` and root capability caveat.
    pub fn enroll_client_cert_der(
        &self,
        principal_id: impl Into<String>,
        cert_der: &[u8],
        verifying_key: Ed25519VerifyingKey,
        root_caveat: CapabilityCaveat,
    ) -> Result<ContentDigest, RemoteAgentError> {
        let parsed = parse_x509_der(cert_der)
            .map_err(|e| RemoteAgentError::AuthenticationFailed(e.to_string()))?;
        let Some(cert_ed25519) = parsed.public_key.as_ed25519() else {
            return Err(RemoteAgentError::AuthenticationFailed(
                "client certificate public key is not Ed25519".to_owned(),
            ));
        };
        if cert_ed25519 != &verifying_key {
            return Err(RemoteAgentError::AuthenticationFailed(
                "enrolled verifying_key does not match client certificate SPKI public key"
                    .to_owned(),
            ));
        }
        let spki_digest = parsed.spki_sha256;
        let grant = ClientCredentialGrant {
            principal_id: principal_id.into(),
            cert_spki_sha256: spki_digest,
            verifying_key,
            root_caveat,
        };
        if let Ok(mut guard) = self.grants.write() {
            guard.insert(spki_digest, grant);
        }
        Ok(spki_digest)
    }

    /// Immediately revokes a pinned client certificate SPKI on the live CRL.
    pub fn revoke_spki(&self, spki_digest: ContentDigest) {
        if let Ok(mut guard) = self.revoked.write() {
            guard.insert(spki_digest);
        }
        self.record_audit(
            "crl-admin",
            "crl.revoke",
            "revoked",
            Some(ERR_REMOTE_CERT_REVOKED_001),
            None,
            format!("revoked client spki {spki_digest}"),
        );
    }

    /// Returns `true` if `spki_digest` is currently present on the live CRL.
    #[must_use]
    pub fn is_revoked(&self, spki_digest: &ContentDigest) -> bool {
        self.revoked
            .read()
            .map(|guard| guard.contains(spki_digest))
            .unwrap_or(true)
    }

    /// Looks up a pinned grant by SPKI digest.
    #[must_use]
    pub fn lookup(&self, spki_digest: &ContentDigest) -> Option<ClientCredentialGrant> {
        self.grants
            .read()
            .ok()
            .and_then(|guard| guard.get(spki_digest).cloned())
    }

    /// Appends one immutable audit entry.
    pub fn record_audit(
        &self,
        principal_id: impl Into<String>,
        operation: impl Into<String>,
        outcome: impl Into<String>,
        error_id: Option<&str>,
        attenuation_digest: Option<ContentDigest>,
        detail: impl Into<String>,
    ) {
        let seq = self.audit_seq.fetch_add(1, Ordering::Relaxed) + 1;
        if let Ok(mut log) = self.audit_log.lock() {
            log.push(RemoteAuditRecord {
                seq,
                principal_id: principal_id.into(),
                operation: operation.into(),
                outcome: outcome.into(),
                error_id: error_id.map(str::to_owned),
                attenuation_digest,
                detail: detail.into(),
            });
        }
    }

    /// Returns a cloned snapshot of all recorded audit entries.
    #[must_use]
    pub fn audit_snapshot(&self) -> Vec<RemoteAuditRecord> {
        self.audit_log.lock().map(|g| g.clone()).unwrap_or_default()
    }
}

// ---------------------------------------------------------------------------
// Compile-time Typestate / Session-Typed OCap State Machine (Alien A5 §3.6/§5.2)
// ---------------------------------------------------------------------------

/// Typestate marker: raw TLS socket before mutual Ed25519 X.509 authentication.
pub struct Unauthenticated;
/// Typestate marker: mutual TLS 1.3 + client SPKI identity verified.
pub struct MutualTlsAuthenticated;
/// Typestate marker: monotonic attenuated capability caveat bound and nonce tracker active.
pub struct AttenuatedSessionBound;
/// Typestate marker: a witnessed plan has been prepared and is eligible to enter `commit`.
pub struct PlanPrepared;
/// Typestate marker: consequential commit is in flight and must be reconciled.
pub struct CommitInFlight;
/// Typestate marker: commit has been observed or reconciled terminal.
pub struct Reconciled;

/// Compile-time session-typed remote RPC session (`Alien A5`).
#[derive(Debug)]
pub struct RemoteRpcSession<S> {
    principal_id: Option<String>,
    client_spki: Option<ContentDigest>,
    root_caveat: Option<CapabilityCaveat>,
    bound_caveat: Option<CapabilityCaveat>,
    last_nonce: u64,
    prepared_plan_id: Option<String>,
    inflight_idempotency_key: Option<String>,
    _state: PhantomData<S>,
}

impl RemoteRpcSession<Unauthenticated> {
    /// Starts a new unauthenticated session handle.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            principal_id: None,
            client_spki: None,
            root_caveat: None,
            bound_caveat: None,
            last_nonce: 0,
            prepared_plan_id: None,
            inflight_idempotency_key: None,
            _state: PhantomData,
        }
    }

    /// Verifies client X.509 DER, SPKI pin, live CRL status, certificate validity window, and
    /// transcript-bound Ed25519 signature to transition into [`MutualTlsAuthenticated`].
    pub fn authenticate_mtls(
        self,
        registry: &ClientTrustRegistry,
        client_cert_der: &[u8],
        transcript_message: &[u8],
        signature: &[u8],
        now_unix_s: i64,
    ) -> Result<RemoteRpcSession<MutualTlsAuthenticated>, RemoteAgentError> {
        let parsed = parse_x509_der(client_cert_der).map_err(|e| {
            registry.record_audit(
                "unauthenticated",
                "auth.mtls",
                "refused",
                Some(ERR_REMOTE_AUTH_001),
                None,
                format!("malformed client cert: {e}"),
            );
            RemoteAgentError::AuthenticationFailed(e.to_string())
        })?;
        let spki = parsed.spki_sha256;
        if registry.is_revoked(&spki) {
            registry.record_audit(
                "unauthenticated",
                "auth.mtls",
                "refused",
                Some(ERR_REMOTE_CERT_REVOKED_001),
                None,
                format!("revoked client spki {spki}"),
            );
            return Err(RemoteAgentError::CertificateRevoked(spki));
        }
        if now_unix_s < parsed.not_before_unix_s || now_unix_s > parsed.not_after_unix_s {
            registry.record_audit(
                "unauthenticated",
                "auth.mtls",
                "refused",
                Some(ERR_REMOTE_AUTH_001),
                None,
                "client certificate outside validity window",
            );
            return Err(RemoteAgentError::AuthenticationFailed(
                "client certificate expired or not yet valid".to_owned(),
            ));
        }
        let Some(grant) = registry.lookup(&spki) else {
            registry.record_audit(
                "unauthenticated",
                "auth.mtls",
                "refused",
                Some(ERR_REMOTE_AUTH_001),
                None,
                format!("untrusted client spki {spki}"),
            );
            return Err(RemoteAgentError::AuthenticationFailed(format!(
                "untrusted client spki {spki}"
            )));
        };
        grant
            .verifying_key
            .verify(transcript_message, signature)
            .map_err(|e| {
                registry.record_audit(
                    grant.principal_id.clone(),
                    "auth.mtls",
                    "refused",
                    Some(ERR_REMOTE_AUTH_001),
                    None,
                    format!("ed25519 proof verification failed: {e}"),
                );
                RemoteAgentError::AuthenticationFailed(format!(
                    "ed25519 proof verification failed: {e}"
                ))
            })?;
        Ok(RemoteRpcSession {
            principal_id: Some(grant.principal_id),
            client_spki: Some(spki),
            root_caveat: Some(grant.root_caveat),
            bound_caveat: None,
            last_nonce: 0,
            prepared_plan_id: None,
            inflight_idempotency_key: None,
            _state: PhantomData,
        })
    }
}

impl Default for RemoteRpcSession<Unauthenticated> {
    fn default() -> Self {
        Self::new()
    }
}

impl RemoteRpcSession<MutualTlsAuthenticated> {
    /// Binds a monotonically attenuated capability caveat verified against the conservative
    /// clock-uncertainty interval (`now_interval.latest < expires_at_ns`).
    pub fn bind_attenuated_capability(
        self,
        registry: &ClientTrustRegistry,
        requested_caveat: CapabilityCaveat,
        now_interval: CaptureInterval,
    ) -> Result<RemoteRpcSession<AttenuatedSessionBound>, RemoteAgentError> {
        let principal = self
            .principal_id
            .clone()
            .unwrap_or_else(|| "unauthenticated".to_owned());
        let Some(root) = self.root_caveat.as_ref() else {
            return Err(RemoteAgentError::AuthenticationFailed(
                "missing root capability grant".to_owned(),
            ));
        };
        let bound = match root.attenuate(requested_caveat) {
            Ok(c) => c,
            Err(err) => {
                registry.record_audit(
                    principal,
                    "auth.attenuate",
                    "refused",
                    Some(err.error_id()),
                    None,
                    err.to_string(),
                );
                return Err(err);
            }
        };
        if let Err(err) = bound.verify_not_expired_conservative(now_interval) {
            registry.record_audit(
                principal,
                "auth.attenuate",
                "refused",
                Some(err.error_id()),
                Some(bound.digest()),
                err.to_string(),
            );
            return Err(err);
        }
        let digest = bound.digest();
        registry.record_audit(
            principal,
            "auth.bind",
            "accepted",
            None,
            Some(digest),
            "bound attenuated remote capability",
        );
        Ok(RemoteRpcSession {
            principal_id: self.principal_id,
            client_spki: self.client_spki,
            root_caveat: self.root_caveat,
            bound_caveat: Some(bound),
            last_nonce: 0,
            prepared_plan_id: None,
            inflight_idempotency_key: None,
            _state: PhantomData,
        })
    }
}

impl RemoteRpcSession<AttenuatedSessionBound> {
    /// Returns the authenticated principal identifier bound to the mTLS certificate.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        self.principal_id.as_deref().unwrap_or("unauthenticated")
    }

    /// Returns the bound capability caveat.
    #[must_use]
    pub fn caveat(&self) -> Option<&CapabilityCaveat> {
        self.bound_caveat.as_ref()
    }

    /// Returns the authenticated client certificate SPKI digest.
    #[must_use]
    pub fn client_spki(&self) -> Option<ContentDigest> {
        self.client_spki
    }

    /// Verifies live CRL status, conservative expiry, operation permission, and strictly
    /// increasing per-session nonce before executing an operation.
    pub fn authorize_operation(
        &mut self,
        registry: &ClientTrustRegistry,
        operation: &str,
        nonce: u64,
        now_interval: CaptureInterval,
    ) -> Result<ContentDigest, RemoteAgentError> {
        let principal = self.principal_id().to_owned();
        if let Some(spki) = self.client_spki
            && registry.is_revoked(&spki)
        {
            registry.record_audit(
                principal,
                operation,
                "refused",
                Some(ERR_REMOTE_CERT_REVOKED_001),
                self.bound_caveat.as_ref().map(CapabilityCaveat::digest),
                "client certificate revoked before operation dispatch",
            );
            return Err(RemoteAgentError::CertificateRevoked(spki));
        }
        let Some(caveat) = self.bound_caveat.as_ref() else {
            return Err(RemoteAgentError::AuthenticationFailed(
                "missing bound capability".to_owned(),
            ));
        };
        let digest = caveat.digest();
        if let Err(err) = caveat.verify_not_expired_conservative(now_interval) {
            registry.record_audit(
                principal,
                operation,
                "refused",
                Some(err.error_id()),
                Some(digest),
                err.to_string(),
            );
            return Err(err);
        }
        if let Err(err) = caveat.check_operation(operation) {
            registry.record_audit(
                principal,
                operation,
                "refused",
                Some(err.error_id()),
                Some(digest),
                format!("operation `{operation}` denied by attenuated caveat"),
            );
            return Err(err);
        }
        if nonce <= self.last_nonce {
            let err = RemoteAgentError::NonceReplay {
                received: nonce,
                last_accepted: self.last_nonce,
            };
            registry.record_audit(
                principal,
                operation,
                "refused",
                Some(err.error_id()),
                Some(digest),
                format!("replayed nonce {nonce} <= {}", self.last_nonce),
            );
            return Err(err);
        }
        self.last_nonce = nonce;
        Ok(digest)
    }

    /// Transitions into [`PlanPrepared`] after authorizing a `"plan"` operation.
    pub fn prepare_plan(
        mut self,
        registry: &ClientTrustRegistry,
        plan_id: impl Into<String>,
        nonce: u64,
        now_interval: CaptureInterval,
    ) -> Result<RemoteRpcSession<PlanPrepared>, RemoteAgentError> {
        self.authorize_operation(registry, "plan", nonce, now_interval)?;
        Ok(RemoteRpcSession {
            principal_id: self.principal_id,
            client_spki: self.client_spki,
            root_caveat: self.root_caveat,
            bound_caveat: self.bound_caveat,
            last_nonce: self.last_nonce,
            prepared_plan_id: Some(plan_id.into()),
            inflight_idempotency_key: None,
            _state: PhantomData,
        })
    }
}

impl RemoteRpcSession<PlanPrepared> {
    /// Transitions into [`CommitInFlight`] only when `"commit"` is permitted by the caveat and
    /// persists the idempotent commit record before wire reply.
    pub fn enter_commit(
        mut self,
        registry: &ClientTrustRegistry,
        journal: &CommitJournal,
        idempotency_key: impl Into<String>,
        nonce: u64,
        now_interval: CaptureInterval,
    ) -> Result<(RemoteRpcSession<CommitInFlight>, CommitJournalEntry), RemoteAgentError> {
        let principal = self
            .principal_id
            .clone()
            .unwrap_or_else(|| "unauthenticated".to_owned());
        if let Some(spki) = self.client_spki
            && registry.is_revoked(&spki)
        {
            registry.record_audit(
                principal,
                "commit",
                "refused",
                Some(ERR_REMOTE_CERT_REVOKED_001),
                self.bound_caveat.as_ref().map(CapabilityCaveat::digest),
                "client certificate revoked before commit dispatch",
            );
            return Err(RemoteAgentError::CertificateRevoked(spki));
        }
        let Some(caveat) = self.bound_caveat.as_ref() else {
            return Err(RemoteAgentError::AuthenticationFailed(
                "missing bound caveat".to_owned(),
            ));
        };
        let digest = caveat.digest();
        caveat.verify_not_expired_conservative(now_interval)?;
        if let Err(err) = caveat.check_operation("commit") {
            registry.record_audit(
                principal,
                "commit",
                "refused",
                Some(err.error_id()),
                Some(digest),
                "commit forbidden by attenuated caveat",
            );
            return Err(err);
        }
        if nonce <= self.last_nonce {
            return Err(RemoteAgentError::NonceReplay {
                received: nonce,
                last_accepted: self.last_nonce,
            });
        }
        self.last_nonce = nonce;
        let key = idempotency_key.into();
        let plan_id = self
            .prepared_plan_id
            .clone()
            .unwrap_or_else(|| "plan-unknown".to_owned());
        let entry = journal.record_or_get_once(&key, &plan_id, &principal);
        Ok((
            RemoteRpcSession {
                principal_id: self.principal_id,
                client_spki: self.client_spki,
                root_caveat: self.root_caveat,
                bound_caveat: self.bound_caveat,
                last_nonce: self.last_nonce,
                prepared_plan_id: self.prepared_plan_id,
                inflight_idempotency_key: Some(key),
                _state: PhantomData,
            },
            entry,
        ))
    }
}

impl RemoteRpcSession<CommitInFlight> {
    /// Marks the commit observed and transitions to [`Reconciled`].
    pub fn complete_reconciled(
        self,
        journal: &CommitJournal,
    ) -> Result<(RemoteRpcSession<Reconciled>, CommitJournalEntry), RemoteAgentError> {
        let key = self
            .inflight_idempotency_key
            .clone()
            .unwrap_or_else(|| "unknown".to_owned());
        let entry =
            journal
                .mark_observed(&key)
                .ok_or_else(|| RemoteAgentError::ReconcileRequired {
                    idempotency_key: key,
                    detail: "commit entry missing during reconciliation".to_owned(),
                })?;
        Ok((
            RemoteRpcSession {
                principal_id: self.principal_id,
                client_spki: self.client_spki,
                root_caveat: self.root_caveat,
                bound_caveat: self.bound_caveat,
                last_nonce: self.last_nonce,
                prepared_plan_id: self.prepared_plan_id,
                inflight_idempotency_key: self.inflight_idempotency_key,
                _state: PhantomData,
            },
            entry,
        ))
    }

    /// Fails closed into [`RemoteAgentError::ReconcileRequired`] when a socket drops mid-commit,
    /// keeping the durable journal entry in `Indeterminate` so `wait` reconciles without re-running.
    pub fn on_disconnect_mid_commit(self, registry: &ClientTrustRegistry) -> RemoteAgentError {
        let key = self
            .inflight_idempotency_key
            .unwrap_or_else(|| "unknown".to_owned());
        registry.record_audit(
            self.principal_id.unwrap_or_else(|| "unknown".to_owned()),
            "commit",
            "reconcile_required",
            Some(ERR_REMOTE_RECONCILE_REQUIRED_001),
            self.bound_caveat.as_ref().map(CapabilityCaveat::digest),
            format!("socket disconnected mid-commit for {key}; use wait to reconcile"),
        );
        RemoteAgentError::ReconcileRequired {
            idempotency_key: key,
            detail: "transport dropped after commit dispatch; reconcile via wait".to_owned(),
        }
    }
}

// ---------------------------------------------------------------------------
// Durable Idempotent Commit Journal (Mid-Commit Disconnect Reconciliation)
// ---------------------------------------------------------------------------

/// Disposition of a consequential remote commit.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum CommitDisposition {
    /// Effect entered execution; socket dropped before client acknowledgment.
    Indeterminate,
    /// Effect completed and was observed via `commit` response or `wait` reconciliation.
    Observed,
}

/// Durable receipt for one idempotent consequential commit.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CommitJournalEntry {
    /// Client-supplied idempotency key preventing duplicate effect execution.
    pub idempotency_key: String,
    /// Plan identifier associated with the commit.
    pub plan_id: String,
    /// Authenticated principal that triggered the commit.
    pub principal_id: String,
    /// Current reconciliation state.
    pub disposition: CommitDisposition,
    /// Exact number of times the underlying effect executed (MUST remain `1`).
    pub execution_count: u64,
    /// Deterministic SHA-256 digest of the receipt.
    pub receipt_digest: ContentDigest,
}

/// Thread-safe idempotent commit journal surviving client disconnects and reconnects.
#[derive(Clone, Default)]
pub struct CommitJournal {
    entries: Arc<Mutex<BTreeMap<String, CommitJournalEntry>>>,
}

impl CommitJournal {
    /// Creates an empty commit journal.
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }

    /// Executes/records `idempotency_key` at most once. Re-invoking with the same key returns the
    /// existing entry without incrementing `execution_count`.
    #[must_use]
    pub fn record_or_get_once(
        &self,
        idempotency_key: &str,
        plan_id: &str,
        principal_id: &str,
    ) -> CommitJournalEntry {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(existing) = guard.get(idempotency_key) {
            return existing.clone();
        }
        let mut enc = CanonicalEncoder::new();
        enc.text("fss.remote.commit.receipt.v1");
        enc.text(idempotency_key);
        enc.text(plan_id);
        enc.text(principal_id);
        let receipt_digest = ContentDigest::sha256(&enc.finish());
        let entry = CommitJournalEntry {
            idempotency_key: idempotency_key.to_owned(),
            plan_id: plan_id.to_owned(),
            principal_id: principal_id.to_owned(),
            disposition: CommitDisposition::Indeterminate,
            execution_count: 1,
            receipt_digest,
        };
        guard.insert(idempotency_key.to_owned(), entry.clone());
        entry
    }

    /// Marks an indeterminate entry observed (e.g., after `wait` reconciliation).
    #[must_use]
    pub fn mark_observed(&self, idempotency_key: &str) -> Option<CommitJournalEntry> {
        let mut guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        let entry = guard.get_mut(idempotency_key)?;
        entry.disposition = CommitDisposition::Observed;
        Some(entry.clone())
    }

    /// Looks up a journal entry without mutating it.
    #[must_use]
    pub fn get(&self, idempotency_key: &str) -> Option<CommitJournalEntry> {
        let guard = self.entries.lock().unwrap_or_else(|e| e.into_inner());
        guard.get(idempotency_key).cloned()
    }
}

// ---------------------------------------------------------------------------
// Operation Dispatcher & Semantic Equivalence Contract
// ---------------------------------------------------------------------------

/// Semantic response returned by a remote or local `fss/1` + MCP operation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct RemoteOperationResult {
    /// Operation name (`session.open`, `orient`, `query`, etc.).
    pub operation: String,
    /// Canonical JSON response payload.
    pub payload_json: String,
    /// Deterministic `decisionFingerprint` over semantic outputs.
    pub decision_fingerprint: ContentDigest,
}

/// Deterministic dispatcher shared identically by local stdio MCP and remote TLS 1.3 transport.
pub trait RemoteOperationDispatcher: Send + Sync {
    /// Executes one canonical `AOP-001..014` operation under an authenticated `principal_id`.
    fn dispatch(
        &self,
        principal_id: &str,
        operation: &str,
        request_json: &str,
        idempotency_key: &str,
        commit_journal: &CommitJournal,
    ) -> Result<RemoteOperationResult, RemoteAgentError>;
}

/// Reference deterministic dispatcher implementing all 14 `AOP-001..014` operations for
/// cross-transport byte-identical equivalence verification.
#[derive(Clone, Debug, Default)]
pub struct DeterministicAgentDispatcher;

impl RemoteOperationDispatcher for DeterministicAgentDispatcher {
    fn dispatch(
        &self,
        principal_id: &str,
        operation: &str,
        request_json: &str,
        idempotency_key: &str,
        commit_journal: &CommitJournal,
    ) -> Result<RemoteOperationResult, RemoteAgentError> {
        let mut fp_enc = CanonicalEncoder::new();
        fp_enc.text("fss.agent.decision_fingerprint.v1");
        fp_enc.text(principal_id);
        fp_enc.text(operation);
        fp_enc.text(request_json);

        let payload_json = match operation {
            "commit" => {
                let entry = commit_journal.record_or_get_once(
                    idempotency_key,
                    "plan-default",
                    principal_id,
                );
                let observed = commit_journal
                    .mark_observed(idempotency_key)
                    .unwrap_or(entry);
                fp_enc.digest(observed.receipt_digest);
                format!(
                    "{{\"operation\":\"commit\",\"principal\":\"{}\",\"idempotency_key\":\"{}\",\"disposition\":\"observed\",\"execution_count\":{},\"receipt_digest\":\"{}\"}}",
                    principal_id,
                    observed.idempotency_key,
                    observed.execution_count,
                    observed.receipt_digest
                )
            }
            "wait" => {
                let entry = commit_journal.get(idempotency_key);
                match entry {
                    Some(e) => {
                        let observed = commit_journal.mark_observed(idempotency_key).unwrap_or(e);
                        fp_enc.digest(observed.receipt_digest);
                        format!(
                            "{{\"operation\":\"wait\",\"principal\":\"{}\",\"idempotency_key\":\"{}\",\"reconciled\":true,\"disposition\":\"observed\",\"execution_count\":{},\"receipt_digest\":\"{}\"}}",
                            principal_id,
                            observed.idempotency_key,
                            observed.execution_count,
                            observed.receipt_digest
                        )
                    }
                    None => {
                        format!(
                            "{{\"operation\":\"wait\",\"principal\":\"{}\",\"idempotency_key\":\"{}\",\"reconciled\":false,\"disposition\":\"not_found\",\"execution_count\":0}}",
                            principal_id, idempotency_key
                        )
                    }
                }
            }
            other => {
                let req_digest = ContentDigest::sha256(request_json.as_bytes());
                fp_enc.digest(req_digest);
                format!(
                    "{{\"operation\":\"{}\",\"principal\":\"{}\",\"request_digest\":\"{}\",\"status\":\"ok\"}}",
                    other, principal_id, req_digest
                )
            }
        };
        let decision_fingerprint = ContentDigest::sha256(&fp_enc.finish());
        Ok(RemoteOperationResult {
            operation: operation.to_owned(),
            payload_json,
            decision_fingerprint,
        })
    }
}

// ---------------------------------------------------------------------------
// Wire Framing (Bounded Length-Prefixed over RFC 8446 TLS 1.3)
// ---------------------------------------------------------------------------

fn write_framed<W: Write>(
    writer: &mut W,
    kind: u8,
    payload: &[u8],
    max_bytes: usize,
) -> Result<(), RemoteAgentError> {
    if payload.len() > max_bytes {
        return Err(RemoteAgentError::FrameTooLarge {
            declared: payload.len(),
            max: max_bytes,
        });
    }
    let len = u32::try_from(payload.len()).map_err(|_| RemoteAgentError::FrameTooLarge {
        declared: payload.len(),
        max: max_bytes,
    })?;
    let mut header = [0_u8; 5];
    header[..4].copy_from_slice(&len.to_be_bytes());
    header[4] = kind;
    writer
        .write_all(&header)
        .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
    if !payload.is_empty() {
        writer
            .write_all(payload)
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
    }
    writer
        .flush()
        .map_err(|e| RemoteAgentError::Transport(e.to_string()))
}

fn read_framed<R: Read>(
    reader: &mut R,
    max_bytes: usize,
) -> Result<(u8, Vec<u8>), RemoteAgentError> {
    let mut header = [0_u8; 5];
    reader
        .read_exact(&mut header)
        .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
    let declared = u32::from_be_bytes([header[0], header[1], header[2], header[3]]) as usize;
    if declared > max_bytes {
        return Err(RemoteAgentError::FrameTooLarge {
            declared,
            max: max_bytes,
        });
    }
    let kind = header[4];
    let mut payload = vec![0_u8; declared];
    if declared > 0 {
        reader
            .read_exact(&mut payload)
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
    }
    Ok((kind, payload))
}

fn build_auth_transcript(
    server_spki: ContentDigest,
    challenge: &[u8; 32],
    client_spki: ContentDigest,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(32 + 32 + 32 + 24);
    out.extend_from_slice(b"fss.remote.mtls.proof.v1");
    out.extend_from_slice(&server_spki.bytes());
    out.extend_from_slice(challenge);
    out.extend_from_slice(&client_spki.bytes());
    out
}

/// Configuration for the opt-in remote TLS 1.3 `fss/1` + MCP server (default-off!).
#[derive(Clone, Debug)]
pub struct RemoteAgentConfig {
    /// Fail-closed default `false`: remote listener is disabled unless explicitly enabled.
    pub enabled: bool,
    /// Secondary explicit `--allow-remote-agent` opt-in guard (default `false`).
    pub allow_remote_agent: bool,
    /// Socket address to bind (e.g. `127.0.0.1:0`).
    pub bind_addr: SocketAddr,
    /// Hard maximum frame payload bytes (prevents OOM / oversized frame DoS).
    pub max_frame_bytes: usize,
    /// Bounded read/write timeout per connection (prevents slowloris starvation).
    pub io_timeout: Duration,
    /// Maximum concurrent client workers.
    pub max_concurrent_connections: usize,
    /// Heartbeat period for live `follow` CRL revocation checks.
    pub follow_heartbeat: Duration,
    /// Explicit clock-uncertainty interval supplier for deterministic/clock-skew testing.
    pub clock_skew_half_window_ns: i128,
    /// Optional explicit Unix time override (nanoseconds) for deterministic tests.
    pub fixed_now_ns: Option<i128>,
    /// Test-only fault injection: drop TCP socket immediately after recording `commit` in the
    /// durable journal, before sending the wire response, to prove `wait` reconciliation.
    pub drop_socket_after_commit_dispatch: bool,
    /// Optional deterministic test entropy seed. When `None` (the default for all production
    /// listeners), TLS 1.3 ephemeral keys and mTLS challenges draw strictly from [`OsEntropy`].
    pub deterministic_test_entropy_seed: Option<[u8; 32]>,
}

impl Default for RemoteAgentConfig {
    fn default() -> Self {
        Self {
            enabled: false,
            allow_remote_agent: false,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), 0),
            max_frame_bytes: DEFAULT_MAX_REMOTE_FRAME_BYTES,
            io_timeout: DEFAULT_REMOTE_IO_TIMEOUT,
            max_concurrent_connections: DEFAULT_MAX_REMOTE_CONNECTIONS,
            follow_heartbeat: DEFAULT_FOLLOW_HEARTBEAT,
            clock_skew_half_window_ns: 0,
            fixed_now_ns: None,
            drop_socket_after_commit_dispatch: false,
            deterministic_test_entropy_seed: None,
        }
    }
}

impl RemoteAgentConfig {
    /// Explicitly opts into a loopback remote TLS 1.3 listener.
    #[must_use]
    pub fn opt_in_loopback(port: u16) -> Self {
        Self {
            enabled: true,
            allow_remote_agent: true,
            bind_addr: SocketAddr::new(IpAddr::V4(Ipv4Addr::LOCALHOST), port),
            ..Self::default()
        }
    }

    fn current_clock_interval(&self) -> (i64, CaptureInterval) {
        let now_ns = self.fixed_now_ns.unwrap_or_else(|| {
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map_or(0_i128, |d| {
                    i128::try_from(d.as_nanos()).unwrap_or(i128::MAX)
                })
        });
        let half = self.clock_skew_half_window_ns.max(0);
        let earliest = TimestampNs(now_ns.saturating_sub(half));
        let latest = TimestampNs(now_ns.saturating_add(half));
        let interval = CaptureInterval::new(earliest, latest).unwrap_or(CaptureInterval {
            earliest,
            latest: earliest,
        });
        let unix_s = i64::try_from(now_ns / 1_000_000_000).unwrap_or(0);
        (unix_s, interval)
    }
}

struct ServerEntropy {
    seed: [u8; 32],
    counter: u64,
}

impl ServerEntropy {
    fn new(label: &[u8]) -> Self {
        Self {
            seed: sha256(label),
            counter: 0,
        }
    }
}

impl EntropySource for ServerEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), fss_vault::SecretError> {
        let mut offset = 0;
        while offset < dest.len() {
            let mut input = [0_u8; 40];
            input[..32].copy_from_slice(&self.seed);
            input[32..40].copy_from_slice(&self.counter.to_be_bytes());
            self.counter = self.counter.wrapping_add(1);
            let block = sha256(&input);
            let take = (dest.len() - offset).min(32);
            dest[offset..offset + take].copy_from_slice(&block[..take]);
            offset += take;
        }
        Ok(())
    }
}

/// Live pure-Rust RFC 8446 mTLS remote `fss/1` + MCP server owned by [`ScopedRegionWorker`]s.
pub struct RemoteAgentServer {
    local_addr: SocketAddr,
    registry: ClientTrustRegistry,
    commit_journal: CommitJournal,
    worker: Option<ScopedRegionWorker>,
}

impl RemoteAgentServer {
    /// Starts the remote mTLS server. Fails closed if `config.enabled && config.allow_remote_agent`
    /// is false.
    pub fn start(
        config: RemoteAgentConfig,
        server_cert_chain: Vec<Vec<u8>>,
        server_signing_key: Ed25519SigningKey,
        registry: ClientTrustRegistry,
        commit_journal: CommitJournal,
        dispatcher: Arc<dyn RemoteOperationDispatcher>,
    ) -> Result<Self, RemoteAgentError> {
        if !config.enabled || !config.allow_remote_agent {
            return Err(RemoteAgentError::RemoteDisabled);
        }
        let leaf_der = server_cert_chain
            .first()
            .ok_or_else(|| RemoteAgentError::Transport("empty server cert chain".to_owned()))?;
        let server_spki = parse_x509_der(leaf_der)
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
            .spki_sha256;

        let listener = TcpListener::bind(config.bind_addr)
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
        let local_addr = listener
            .local_addr()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
        listener
            .set_nonblocking(true)
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;

        let registry_bg = registry.clone();
        let journal_bg = commit_journal.clone();
        let region_id = RegionId::new("region:daemon:remote-agent")
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;

        let worker = ScopedRegionWorker::spawn(
            region_id,
            "fss-remote-agent-mtls",
            Duration::from_secs(3),
            move |cancel| {
                run_accept_loop(
                    &cancel,
                    listener,
                    config,
                    server_cert_chain,
                    server_spki,
                    server_signing_key,
                    registry_bg,
                    journal_bg,
                    dispatcher,
                );
            },
        )
        .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;

        Ok(Self {
            local_addr,
            registry,
            commit_journal,
            worker: Some(worker),
        })
    }

    /// Returns the bound local socket address.
    #[must_use]
    pub const fn local_addr(&self) -> SocketAddr {
        self.local_addr
    }

    /// Returns a handle to the live trust & CRL registry.
    #[must_use]
    pub const fn registry(&self) -> &ClientTrustRegistry {
        &self.registry
    }

    /// Returns a handle to the durable idempotent commit journal.
    #[must_use]
    pub const fn commit_journal(&self) -> &CommitJournal {
        &self.commit_journal
    }

    /// Cooperatively stops and drains the accept loop and all active connection workers.
    pub fn stop(mut self) -> Option<ScopedWorkerReceipt> {
        self.stop_inner()
    }

    fn stop_inner(&mut self) -> Option<ScopedWorkerReceipt> {
        let worker = self.worker.take()?;
        worker.request_cancel();
        Some(worker.join_and_finalize())
    }
}

impl Drop for RemoteAgentServer {
    fn drop(&mut self) {
        let _ = self.stop_inner();
    }
}

#[allow(clippy::too_many_arguments)]
fn run_accept_loop(
    cancel: &WorkerCancelToken,
    listener: TcpListener,
    config: RemoteAgentConfig,
    server_cert_chain: Vec<Vec<u8>>,
    server_spki: ContentDigest,
    server_signing_key: Ed25519SigningKey,
    registry: ClientTrustRegistry,
    commit_journal: CommitJournal,
    dispatcher: Arc<dyn RemoteOperationDispatcher>,
) {
    let mut active_workers: Vec<(ScopedRegionWorker, Arc<AtomicBool>)> = Vec::new();
    let mut conn_seq: u64 = 0;

    let reap_finished = |workers: &mut Vec<(ScopedRegionWorker, Arc<AtomicBool>)>| {
        if workers.iter().any(|(_, done)| done.load(Ordering::Acquire)) {
            let mut still_running = Vec::with_capacity(workers.len());
            for (w, done) in workers.drain(..) {
                if done.load(Ordering::Acquire) {
                    let _ = w.join_and_finalize();
                } else {
                    still_running.push((w, done));
                }
            }
            *workers = still_running;
        }
    };

    while !cancel.is_cancelled() {
        reap_finished(&mut active_workers);
        match listener.accept() {
            Ok((stream, _peer)) => {
                reap_finished(&mut active_workers);
                if active_workers.len() >= config.max_concurrent_connections {
                    registry.record_audit(
                        "unauthenticated",
                        "accept",
                        "refused",
                        Some("ERR-REMOTE-CAPACITY-001"),
                        None,
                        "max_concurrent_connections reached",
                    );
                    drop(stream);
                    continue;
                }
                conn_seq += 1;
                let chain = server_cert_chain.clone();
                let key = server_signing_key.clone();
                let reg = registry.clone();
                let journal = commit_journal.clone();
                let disp = Arc::clone(&dispatcher);
                let cfg = config.clone();
                let cid = conn_seq;
                let done = Arc::new(AtomicBool::new(false));
                let done_bg = Arc::clone(&done);
                if let Ok(rid) = RegionId::new(format!("region:daemon:remote-conn-{cid}"))
                    && let Ok(conn_worker) = ScopedRegionWorker::spawn(
                        rid,
                        format!("fss-remote-conn-{cid}"),
                        Duration::from_secs(2),
                        move |conn_cancel| {
                            handle_client_connection(
                                &conn_cancel,
                                stream,
                                cid,
                                &cfg,
                                &chain,
                                server_spki,
                                &key,
                                &reg,
                                &journal,
                                disp.as_ref(),
                            );
                            done_bg.store(true, Ordering::Release);
                        },
                    )
                {
                    active_workers.push((conn_worker, done));
                }
            }
            Err(err) if err.kind() == std::io::ErrorKind::WouldBlock => {
                let _ = cancel.wait_timeout(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = cancel.wait_timeout(Duration::from_millis(10));
            }
        }
    }

    for (worker, _done) in active_workers {
        worker.request_cancel();
        let _ = worker.join_and_finalize();
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_client_connection(
    cancel: &WorkerCancelToken,
    stream: TcpStream,
    conn_seq: u64,
    config: &RemoteAgentConfig,
    server_cert_chain: &[Vec<u8>],
    server_spki: ContentDigest,
    server_signing_key: &Ed25519SigningKey,
    registry: &ClientTrustRegistry,
    commit_journal: &CommitJournal,
    dispatcher: &dyn RemoteOperationDispatcher,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(config.io_timeout));
    let _ = stream.set_write_timeout(Some(config.io_timeout));

    let mut os_entropy = OsEntropy;
    let mut test_entropy = config.deterministic_test_entropy_seed.map(|seed| {
        let mut buf = Vec::with_capacity(40);
        buf.extend_from_slice(&seed);
        buf.extend_from_slice(&conn_seq.to_be_bytes());
        ServerEntropy::new(&buf)
    });
    let entropy: &mut dyn EntropySource = match test_entropy.as_mut() {
        Some(det) => det,
        None => &mut os_entropy,
    };
    let Ok(mut tls) = Tls13Stream::accept_server_with_alpn(
        stream,
        server_cert_chain,
        server_signing_key,
        entropy,
        Some(REMOTE_AGENT_TLS_ALPN),
    ) else {
        registry.record_audit(
            "unauthenticated",
            "tls.handshake",
            "refused",
            Some(ERR_REMOTE_AUTH_001),
            None,
            "TLS 1.3 handshake failed or timed out",
        );
        return;
    };

    // Step 1: Send fresh 32-byte challenge + server SPKI pin for mutual client authentication.
    let mut challenge = [0_u8; 32];
    if entropy.fill_bytes(&mut challenge).is_err() {
        return;
    }
    let mut challenge_buf = Vec::with_capacity(64);
    challenge_buf.extend_from_slice(&server_spki.bytes());
    challenge_buf.extend_from_slice(&challenge);
    if write_framed(
        &mut tls,
        FRAME_AUTH_CHALLENGE,
        &challenge_buf,
        config.max_frame_bytes,
    )
    .is_err()
    {
        return;
    }

    // Step 2: Receive client cert DER + Ed25519 signature + requested CapabilityCaveat.
    let (kind, proof_payload) = match read_framed(&mut tls, config.max_frame_bytes) {
        Ok(frame) => frame,
        Err(err) => {
            registry.record_audit(
                "unauthenticated",
                "frame_guard",
                "refused",
                Some(err.error_id()),
                None,
                err.to_string(),
            );
            let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
            return;
        }
    };
    if kind != FRAME_AUTH_PROOF {
        let err = RemoteAgentError::AuthenticationFailed("expected AUTH_PROOF frame".to_owned());
        let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
        return;
    }

    let mut dec = CanonicalDecoder::new(&proof_payload);
    let Ok(client_cert_der) = dec.bytes().map(ToOwned::to_owned) else {
        let err = RemoteAgentError::AuthenticationFailed("malformed AUTH_PROOF cert".to_owned());
        let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
        return;
    };
    let Ok(sig_bytes) = dec.bytes().map(ToOwned::to_owned) else {
        let err = RemoteAgentError::AuthenticationFailed("malformed AUTH_PROOF sig".to_owned());
        let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
        return;
    };
    let requested_caveat = match CapabilityCaveat::decode_canonical(&mut dec) {
        Ok(c) => c,
        Err(err) => {
            let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
            return;
        }
    };

    let client_spki = match parse_x509_der(&client_cert_der) {
        Ok(c) => c.spki_sha256,
        Err(e) => {
            let err = RemoteAgentError::AuthenticationFailed(e.to_string());
            registry.record_audit(
                "unauthenticated",
                "auth.mtls",
                "refused",
                Some(err.error_id()),
                None,
                err.to_string(),
            );
            let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
            return;
        }
    };
    let transcript = build_auth_transcript(server_spki, &challenge, client_spki);
    let (now_unix_s, now_interval) = config.current_clock_interval();

    let session = match RemoteRpcSession::new()
        .authenticate_mtls(
            registry,
            &client_cert_der,
            &transcript,
            &sig_bytes,
            now_unix_s,
        )
        .and_then(|s| s.bind_attenuated_capability(registry, requested_caveat, now_interval))
    {
        Ok(s) => s,
        Err(err) => {
            let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
            return;
        }
    };

    let mut ok_enc = CanonicalEncoder::new();
    ok_enc.text(session.principal_id());
    if let Some(c) = session.caveat() {
        ok_enc.digest(c.digest());
    }
    if write_framed(
        &mut tls,
        FRAME_AUTH_OK,
        &ok_enc.finish(),
        config.max_frame_bytes,
    )
    .is_err()
    {
        return;
    }

    // Step 3: Authenticated RPC / follow request loop.
    let mut session = session;
    while !cancel.is_cancelled() {
        let (frame_kind, body) = match read_framed(&mut tls, config.max_frame_bytes) {
            Ok(frame) => frame,
            Err(err @ RemoteAgentError::FrameTooLarge { .. }) => {
                registry.record_audit(
                    session.principal_id(),
                    "frame_guard",
                    "refused",
                    Some(err.error_id()),
                    session.caveat().map(CapabilityCaveat::digest),
                    err.to_string(),
                );
                let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
                return;
            }
            Err(_) => return,
        };

        let (_now_s, now_interval) = config.current_clock_interval();
        match frame_kind {
            FRAME_RPC_REQUEST => {
                let mut rdec = CanonicalDecoder::new(&body);
                let (Ok(nonce), Ok(op), Ok(idempotency_key), Ok(request_json)) = (
                    rdec.u64(),
                    rdec.text().map(ToOwned::to_owned),
                    rdec.text().map(ToOwned::to_owned),
                    rdec.text().map(ToOwned::to_owned),
                ) else {
                    let err = RemoteAgentError::Transport("malformed RPC_REQUEST frame".to_owned());
                    registry.record_audit(
                        session.principal_id(),
                        "rpc.decode",
                        "refused",
                        Some(err.error_id()),
                        session.caveat().map(CapabilityCaveat::digest),
                        err.to_string(),
                    );
                    let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
                    return;
                };

                if let Err(err) = session.authorize_operation(registry, &op, nonce, now_interval) {
                    let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
                    continue;
                }

                // Special fault-injection path for mid-commit disconnect reconciliation proof:
                // record the commit in the durable journal ONCE, then drop the TCP stream BEFORE
                // writing the wire response so the client must reconnect and reconcile via `wait`.
                if op == "commit" && config.drop_socket_after_commit_dispatch {
                    let entry = commit_journal.record_or_get_once(
                        &idempotency_key,
                        "plan-default",
                        session.principal_id(),
                    );
                    registry.record_audit(
                        session.principal_id(),
                        "commit",
                        "reconcile_required",
                        Some(ERR_REMOTE_RECONCILE_REQUIRED_001),
                        session.caveat().map(CapabilityCaveat::digest),
                        format!(
                            "simulated socket drop mid-commit for {} (exec_count={})",
                            entry.idempotency_key, entry.execution_count
                        ),
                    );
                    return;
                }

                match dispatcher.dispatch(
                    session.principal_id(),
                    &op,
                    &request_json,
                    &idempotency_key,
                    commit_journal,
                ) {
                    Ok(res) => {
                        if let Some(caveat) = session.caveat()
                            && (res.payload_json.len() as u64) > caveat.max_bytes
                        {
                            let err = RemoteAgentError::FrameTooLarge {
                                declared: res.payload_json.len(),
                                max: usize::try_from(caveat.max_bytes).unwrap_or(usize::MAX),
                            };
                            registry.record_audit(
                                session.principal_id(),
                                &op,
                                "refused",
                                Some(err.error_id()),
                                Some(caveat.digest()),
                                "response exceeded bound caveat max_bytes ceiling",
                            );
                            let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
                            continue;
                        }
                        let mut renc = CanonicalEncoder::new();
                        renc.text(&res.operation);
                        renc.text(&res.payload_json);
                        renc.digest(res.decision_fingerprint);
                        if write_framed(
                            &mut tls,
                            FRAME_RPC_RESPONSE,
                            &renc.finish(),
                            config.max_frame_bytes,
                        )
                        .is_err()
                        {
                            return;
                        }
                    }
                    Err(err) => {
                        let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
                    }
                }
            }
            FRAME_FOLLOW_START => {
                let mut fdec = CanonicalDecoder::new(&body);
                let Ok(nonce) = fdec.u64() else { return };
                let Ok(max_deltas) = fdec.u64() else { return };
                if let Err(err) =
                    session.authorize_operation(registry, "follow", nonce, now_interval)
                {
                    let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
                    continue;
                }
                let Some(client_spki) = session.client_spki() else {
                    return;
                };
                for seq in 1..=max_deltas {
                    if cancel.is_cancelled() {
                        return;
                    }
                    // Check live CRL BEFORE emitting every single delta!
                    if registry.is_revoked(&client_spki) {
                        registry.record_audit(
                            session.principal_id(),
                            "follow",
                            "revoked_mid_follow",
                            Some(ERR_REMOTE_CERT_REVOKED_001),
                            session.caveat().map(CapabilityCaveat::digest),
                            format!("terminated active follow stream before delta {seq}"),
                        );
                        let mut tenc = CanonicalEncoder::new();
                        tenc.text(ERR_REMOTE_CERT_REVOKED_001);
                        tenc.u64(seq - 1);
                        let _ = write_framed(
                            &mut tls,
                            FRAME_FOLLOW_TERMINATED,
                            &tenc.finish(),
                            config.max_frame_bytes,
                        );
                        return;
                    }
                    let mut denc = CanonicalEncoder::new();
                    denc.u64(seq);
                    denc.text(&format!("{{\"delta_seq\":{seq},\"status\":\"live\"}}"));
                    if write_framed(
                        &mut tls,
                        FRAME_FOLLOW_DELTA,
                        &denc.finish(),
                        config.max_frame_bytes,
                    )
                    .is_err()
                    {
                        return;
                    }
                    if cancel.wait_timeout(config.follow_heartbeat) {
                        return;
                    }
                }
                let mut tenc = CanonicalEncoder::new();
                tenc.text("OK");
                tenc.u64(max_deltas);
                let _ = write_framed(
                    &mut tls,
                    FRAME_FOLLOW_TERMINATED,
                    &tenc.finish(),
                    config.max_frame_bytes,
                );
            }
            _ => {
                let err =
                    RemoteAgentError::Transport(format!("unknown frame kind 0x{frame_kind:02x}"));
                let _ = send_error_frame(&mut tls, &err, config.max_frame_bytes);
                return;
            }
        }
    }
}

fn send_error_frame<W: Write>(
    writer: &mut W,
    err: &RemoteAgentError,
    max_bytes: usize,
) -> Result<(), RemoteAgentError> {
    let mut enc = CanonicalEncoder::new();
    enc.text(err.error_id());
    enc.text(&err.to_string());
    write_framed(writer, FRAME_ERROR, &enc.finish(), max_bytes)
}

/// Authenticated remote client for pure-Rust RFC 8446 mTLS `fss/1` + MCP RPC.
pub struct RemoteAgentClient {
    tls: Tls13Stream<TcpStream>,
    principal_id: String,
    attenuation_digest: ContentDigest,
    max_frame_bytes: usize,
    next_nonce: u64,
}

impl RemoteAgentClient {
    /// Connects over pure-Rust RFC 8446 TLS 1.3 (`fss-agent-mtls/1`), verifies the server cert
    /// via `server_trust`, authenticates with `client_cert_der` + `client_signing_key`, and binds
    /// `requested_caveat`.
    #[allow(clippy::too_many_arguments)]
    pub fn connect_mtls(
        addr: SocketAddr,
        server_name: &str,
        server_trust: &TlsTrustPolicy,
        now_unix_ns: TimestampNs,
        client_cert_der: &[u8],
        client_signing_key: &Ed25519SigningKey,
        requested_caveat: &CapabilityCaveat,
        io_timeout: Duration,
        max_frame_bytes: usize,
        entropy: &mut dyn EntropySource,
    ) -> Result<Self, RemoteAgentError> {
        let cfg = Tls13ClientConfig {
            server_name,
            trust: server_trust,
            alpn_protocols: &[REMOTE_AGENT_TLS_ALPN],
            connect_timeout: io_timeout,
            now_unix_ns,
            nonblocking_after_handshake: false,
        };
        let mut tls = connect_tls13_tcp(addr, &cfg, entropy)
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;

        // Read AUTH_CHALLENGE.
        let (kind, challenge_buf) = read_framed(&mut tls, max_frame_bytes)?;
        if kind != FRAME_AUTH_CHALLENGE || challenge_buf.len() != 64 {
            return Err(RemoteAgentError::AuthenticationFailed(
                "invalid AUTH_CHALLENGE frame".to_owned(),
            ));
        }
        let mut server_spki_bytes = [0_u8; 32];
        server_spki_bytes.copy_from_slice(&challenge_buf[..32]);
        let server_spki = ContentDigest::new(DigestAlgorithm::Sha256, server_spki_bytes);
        let tls_peer_spki = tls
            .verified_peer_cert()
            .map(|c| c.leaf_spki_sha256)
            .ok_or_else(|| {
                RemoteAgentError::AuthenticationFailed(
                    "missing verified TLS 1.3 server leaf certificate".to_owned(),
                )
            })?;
        if server_spki != tls_peer_spki {
            return Err(RemoteAgentError::AuthenticationFailed(
                "AUTH_CHALLENGE server SPKI does not match verified TLS 1.3 peer certificate"
                    .to_owned(),
            ));
        }
        let mut challenge = [0_u8; 32];
        challenge.copy_from_slice(&challenge_buf[32..64]);

        let client_spki = parse_x509_der(client_cert_der)
            .map_err(|e| RemoteAgentError::AuthenticationFailed(e.to_string()))?
            .spki_sha256;
        let transcript = build_auth_transcript(server_spki, &challenge, client_spki);
        let sig = client_signing_key.sign(&transcript);

        let mut penc = CanonicalEncoder::new();
        penc.bytes(client_cert_der);
        penc.bytes(&sig);
        requested_caveat.encode_canonical(&mut penc);
        write_framed(&mut tls, FRAME_AUTH_PROOF, &penc.finish(), max_frame_bytes)?;

        // Read AUTH_OK or FRAME_ERROR.
        let (resp_kind, resp_body) = read_framed(&mut tls, max_frame_bytes)?;
        if resp_kind == FRAME_ERROR {
            return Err(decode_wire_error(&resp_body));
        }
        if resp_kind != FRAME_AUTH_OK {
            return Err(RemoteAgentError::AuthenticationFailed(
                "unexpected auth response frame".to_owned(),
            ));
        }
        let mut dec = CanonicalDecoder::new(&resp_body);
        let principal_id = dec
            .text()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
            .to_owned();
        let attenuation_digest = dec
            .digest()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;

        Ok(Self {
            tls,
            principal_id,
            attenuation_digest,
            max_frame_bytes,
            next_nonce: 1,
        })
    }

    /// Returns the authenticated principal bound by the server.
    #[must_use]
    pub fn principal_id(&self) -> &str {
        &self.principal_id
    }

    /// Returns the negotiated TLS 1.3 cipher suite.
    #[must_use]
    pub const fn negotiated_cipher_suite(&self) -> CipherSuite {
        self.tls.negotiated_cipher_suite()
    }

    /// Returns the bound capability attenuation digest.
    #[must_use]
    pub const fn attenuation_digest(&self) -> ContentDigest {
        self.attenuation_digest
    }

    /// Invokes a remote `fss/1` + MCP operation with an automatic strictly increasing nonce.
    pub fn call_operation(
        &mut self,
        operation: &str,
        idempotency_key: &str,
        request_json: &str,
    ) -> Result<RemoteOperationResult, RemoteAgentError> {
        let nonce = self.next_nonce;
        self.next_nonce = self.next_nonce.saturating_add(1);
        self.call_operation_with_nonce(nonce, operation, idempotency_key, request_json)
    }

    /// Invokes a remote operation with an explicit caller-chosen nonce (used to test replay refusal).
    pub fn call_operation_with_nonce(
        &mut self,
        nonce: u64,
        operation: &str,
        idempotency_key: &str,
        request_json: &str,
    ) -> Result<RemoteOperationResult, RemoteAgentError> {
        let mut enc = CanonicalEncoder::new();
        enc.u64(nonce);
        enc.text(operation);
        enc.text(idempotency_key);
        enc.text(request_json);
        write_framed(
            &mut self.tls,
            FRAME_RPC_REQUEST,
            &enc.finish(),
            self.max_frame_bytes,
        )?;
        let (kind, body) = read_framed(&mut self.tls, self.max_frame_bytes)?;
        if kind == FRAME_ERROR {
            return Err(decode_wire_error(&body));
        }
        if kind != FRAME_RPC_RESPONSE {
            return Err(RemoteAgentError::Transport(format!(
                "unexpected response kind 0x{kind:02x}"
            )));
        }
        let mut dec = CanonicalDecoder::new(&body);
        let op = dec
            .text()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
            .to_owned();
        let payload_json = dec
            .text()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
            .to_owned();
        let decision_fingerprint = dec
            .digest()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
        Ok(RemoteOperationResult {
            operation: op,
            payload_json,
            decision_fingerprint,
        })
    }

    /// Sends a raw declared frame length exceeding `max_frame_bytes` (adversarial oversized-frame test).
    pub fn send_oversized_frame_header(
        &mut self,
        declared_len: u32,
    ) -> Result<(), RemoteAgentError> {
        let mut header = [0_u8; 5];
        header[..4].copy_from_slice(&declared_len.to_be_bytes());
        header[4] = FRAME_RPC_REQUEST;
        self.tls
            .write_all(&header)
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
        self.tls
            .flush()
            .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
        let (kind, body) = read_framed(&mut self.tls, self.max_frame_bytes)?;
        if kind == FRAME_ERROR {
            return Err(decode_wire_error(&body));
        }
        Ok(())
    }

    /// Starts a live `follow` subscription and invokes `on_delta(seq, json)` for each delta,
    /// returning `(delivered_count, termination_reason, elapsed_since_last_delta)`.
    pub fn run_follow_stream<F>(
        &mut self,
        max_deltas: u64,
        mut on_delta: F,
    ) -> Result<(u64, String, Instant), RemoteAgentError>
    where
        F: FnMut(u64, &str),
    {
        let nonce = self.next_nonce;
        self.next_nonce = self.next_nonce.saturating_add(1);
        let mut enc = CanonicalEncoder::new();
        enc.u64(nonce);
        enc.u64(max_deltas);
        write_framed(
            &mut self.tls,
            FRAME_FOLLOW_START,
            &enc.finish(),
            self.max_frame_bytes,
        )?;
        let mut delivered = 0_u64;
        loop {
            let (kind, body) = read_framed(&mut self.tls, self.max_frame_bytes)?;
            match kind {
                FRAME_FOLLOW_DELTA => {
                    let mut dec = CanonicalDecoder::new(&body);
                    let seq = dec
                        .u64()
                        .map_err(|e| RemoteAgentError::Transport(e.to_string()))?;
                    let payload = dec
                        .text()
                        .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
                        .to_owned();
                    delivered += 1;
                    on_delta(seq, &payload);
                }
                FRAME_FOLLOW_TERMINATED => {
                    let mut dec = CanonicalDecoder::new(&body);
                    let reason = dec
                        .text()
                        .map_err(|e| RemoteAgentError::Transport(e.to_string()))?
                        .to_owned();
                    let _server_count = dec.u64().unwrap_or(delivered);
                    return Ok((delivered, reason, Instant::now()));
                }
                FRAME_ERROR => return Err(decode_wire_error(&body)),
                other => {
                    return Err(RemoteAgentError::Transport(format!(
                        "unexpected follow frame kind 0x{other:02x}"
                    )));
                }
            }
        }
    }
}

fn decode_wire_error(body: &[u8]) -> RemoteAgentError {
    let mut dec = CanonicalDecoder::new(body);
    let code = dec.text().unwrap_or("ERR-REMOTE-TRANSPORT-001").to_owned();
    let msg = dec.text().unwrap_or("remote error").to_owned();
    match code.as_str() {
        ERR_REMOTE_DISABLED_001 => RemoteAgentError::RemoteDisabled,
        ERR_REMOTE_AUTH_001 => RemoteAgentError::AuthenticationFailed(msg),
        ERR_REMOTE_CERT_REVOKED_001 => {
            RemoteAgentError::CertificateRevoked(ContentDigest::sha256(msg.as_bytes()))
        }
        ERR_REMOTE_ESCALATION_001 => RemoteAgentError::CapabilityEscalationRefused(msg),
        ERR_REMOTE_CAVEAT_EXPIRED_001 => RemoteAgentError::CaveatExpiredOrSkewAmbiguous {
            expires_at_ns: TimestampNs(0),
            now_earliest_ns: TimestampNs(0),
            now_latest_ns: TimestampNs(0),
        },
        ERR_REMOTE_OP_FORBIDDEN_001 => RemoteAgentError::OperationNotPermitted(msg),
        ERR_REMOTE_NONCE_REPLAY_001 => RemoteAgentError::NonceReplay {
            received: 0,
            last_accepted: 0,
        },
        ERR_REMOTE_FRAME_TOO_LARGE_001 => RemoteAgentError::FrameTooLarge {
            declared: usize::MAX,
            max: 0,
        },
        ERR_REMOTE_RECONCILE_REQUIRED_001 => RemoteAgentError::ReconcileRequired {
            idempotency_key: String::new(),
            detail: msg,
        },
        _ => RemoteAgentError::Transport(msg),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_config_is_disabled_fail_closed() {
        let cfg = RemoteAgentConfig::default();
        assert!(!cfg.enabled);
        assert!(!cfg.allow_remote_agent);
        let key = Ed25519SigningKey::from_seed([7_u8; 32]);
        let res = RemoteAgentServer::start(
            cfg,
            vec![],
            key,
            ClientTrustRegistry::new(),
            CommitJournal::new(),
            Arc::new(DeterministicAgentDispatcher),
        );
        assert!(matches!(res, Err(RemoteAgentError::RemoteDisabled)));
    }

    #[test]
    fn caveat_lattice_enforces_monotonicity_and_skew_fail_closed() {
        let root = CapabilityCaveat::full_root(
            ["site-a".to_owned()],
            ["cam-1".to_owned()],
            1000,
            65536,
            TimestampNs(10_000),
        );
        let mut read_only = root.clone();
        read_only.allowed_ops = ["orient".to_owned(), "query".to_owned()]
            .into_iter()
            .collect();
        read_only.max_tokens = 500;
        read_only.expires_at_ns = TimestampNs(9_000);
        let child = root.attenuate(read_only).expect("valid attenuation");
        assert!(child.is_attenuation_of(&root));
        assert!(child.check_operation("commit").is_err());

        // Attempt to escalate back to commit from read_only child must fail!
        let mut escalated = child.clone();
        escalated.allowed_ops.insert("commit".to_owned());
        assert!(matches!(
            child.attenuate(escalated),
            Err(RemoteAgentError::CapabilityEscalationRefused(_))
        ));

        // Conservative skew check: expires at 9000, now_interval = [8500, 9500] -> MUST refuse!
        let ambiguous = CaptureInterval::new(TimestampNs(8_500), TimestampNs(9_500)).expect("iv");
        assert!(matches!(
            child.verify_not_expired_conservative(ambiguous),
            Err(RemoteAgentError::CaveatExpiredOrSkewAmbiguous { .. })
        ));
        let clearly_valid =
            CaptureInterval::new(TimestampNs(8_000), TimestampNs(8_999)).expect("iv");
        assert!(child.verify_not_expired_conservative(clearly_valid).is_ok());
    }
}

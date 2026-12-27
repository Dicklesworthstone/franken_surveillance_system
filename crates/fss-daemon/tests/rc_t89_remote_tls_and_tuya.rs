#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `RC-T89` Proof Suite: Mutually Authenticated Pure-Rust TLS 1.3 Remote `fss/1` + MCP
//! Equivalence, OCap Monotonic Attenuation & Clock-Skew Refusal, Live CRL Mid-Follow Cut,
//! Mid-Commit Disconnect Reconciliation, Slowloris/Oversized Frame Isolation, and Live
//! `fss-daemon` Tuya Supervision with Zero Secret Leakage.

use std::collections::BTreeSet;
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::net::{IpAddr, Ipv4Addr, TcpStream};
use std::path::PathBuf;
use std::sync::Arc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use fss_core::{CaptureInterval, ContentDigest, SensorId, TimestampNs, sha256};
use fss_daemon::remote_agent::{
    CANONICAL_AGENT_OPERATIONS, CapabilityCaveat, ClientTrustRegistry, CommitDisposition,
    CommitJournal, DeterministicAgentDispatcher, ERR_REMOTE_CERT_REVOKED_001, RemoteAgentClient,
    RemoteAgentConfig, RemoteAgentError, RemoteAgentServer, RemoteOperationDispatcher,
    RemoteRpcSession,
};
use fss_daemon::sensor::BackoffSchedule;
use fss_daemon::{
    TuyaDaemonDriver, TuyaDaemonError, TuyaEnrollmentConfig, TuyaLoopbackSimServer,
    TuyaSessionHealth,
};
use fss_reference::net::tls13::{
    CertBuilderParams, Ed25519SigningKey, TlsTrustPolicy, build_ed25519_x509_der, parse_x509_der,
};
use fss_tuya::client::Proto as TuyaProto;
use fss_tuya::sim::{ModelFixture, SimConfig};
use fss_vault::{EntropySource, SecretBytes, SecretError};

type TestResult = Result<(), Box<dyn std::error::Error>>;

const BASE_NOW_UNIX_S: i64 = 1_750_000_000;
const BASE_NOW_NS: i128 = 1_750_000_000_i128 * 1_000_000_000;

struct DeterministicEntropy {
    seed: [u8; 32],
    counter: u64,
}

impl DeterministicEntropy {
    fn new(label: &[u8]) -> Self {
        Self {
            seed: sha256(label),
            counter: 0,
        }
    }
}

impl EntropySource for DeterministicEntropy {
    fn fill_bytes(&mut self, dest: &mut [u8]) -> Result<(), SecretError> {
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

struct JsonlLogger {
    path: Option<PathBuf>,
}

impl JsonlLogger {
    fn open() -> Result<Self, Box<dyn std::error::Error>> {
        let path = match env::var("FSS_TEST_LOG_DIR") {
            Ok(dir) if !dir.trim().is_empty() => {
                let d = PathBuf::from(dir);
                fs::create_dir_all(&d)?;
                Some(d.join("rc_t89_remote_tls_and_tuya.jsonl"))
            }
            _ => None,
        };
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn log(
        &self,
        scenario: &str,
        transport: &str,
        principal_id: &str,
        tls_cipher: &str,
        attenuation_digest: &str,
        operation_id: &str,
        outcome: &str,
        error_id: Option<&str>,
        secret_leak_hits: usize,
        elapsed_us: u128,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ts_ns = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u128, |d| d.as_nanos());
        let err_json = match error_id {
            Some(e) => format!("\"{e}\""),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"timestamp_ns\":{ts_ns},\"scenario\":\"{scenario}\",\"transport\":\"{transport}\",\"principal_id\":\"{principal_id}\",\"tls_cipher\":\"{tls_cipher}\",\"attenuation_digest\":\"{attenuation_digest}\",\"operation_id\":\"{operation_id}\",\"outcome\":\"{outcome}\",\"error_id\":{err_json},\"secret_leak_hits\":{secret_leak_hits},\"elapsed_us\":{elapsed_us}}}"
        );
        if let Some(p) = &self.path {
            let mut f = OpenOptions::new().create(true).append(true).open(p)?;
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

fn make_cert(
    seed: [u8; 32],
    cn: &str,
    san_dns: &[&str],
) -> Result<(Vec<u8>, Ed25519SigningKey, ContentDigest), Box<dyn std::error::Error>> {
    let key = Ed25519SigningKey::from_seed(seed);
    let cert_der = build_ed25519_x509_der(
        &CertBuilderParams {
            serial: u64::from(seed[0]) + 1,
            issuer_cn: cn,
            subject_cn: cn,
            san_dns,
            san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
            not_before_unix_s: BASE_NOW_UNIX_S - 3600,
            not_after_unix_s: BASE_NOW_UNIX_S + 86_400,
            is_ca: false,
        },
        &key.verifying_key(),
        &key,
    );
    let spki = parse_x509_der(&cert_der)?.spki_sha256;
    Ok((cert_der, key, spki))
}

fn default_root_caveat() -> CapabilityCaveat {
    CapabilityCaveat::full_root(
        ["site-alpha".to_owned()],
        ["cam-front".to_owned(), "cam-tuya-01".to_owned()],
        4096,
        1_048_576,
        TimestampNs(BASE_NOW_NS + 3_600_i128 * 1_000_000_000),
    )
}

#[test]
fn case_1_cross_transport_equivalence_all_14_ops_and_default_off() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    // Default config MUST refuse to expose remote transport (fail-closed default-off).
    let (srv_cert, srv_key, srv_spki) = make_cert([0x11; 32], "fss-remote.local", &["localhost"])?;
    let default_attempt = RemoteAgentServer::start(
        RemoteAgentConfig::default(),
        vec![srv_cert.clone()],
        srv_key.clone(),
        ClientTrustRegistry::new(),
        CommitJournal::new(),
        Arc::new(DeterministicAgentDispatcher),
    );
    assert!(matches!(
        default_attempt,
        Err(RemoteAgentError::RemoteDisabled)
    ));

    // Opt-in loopback mTLS server.
    let (cli_cert, cli_key, _cli_spki) = make_cert([0x22; 32], "operator-alice", &["localhost"])?;
    let registry = ClientTrustRegistry::new();
    let root_caveat = default_root_caveat();
    registry.enroll_client_cert_der(
        "principal:alice",
        &cli_cert,
        cli_key.verifying_key(),
        root_caveat.clone(),
    )?;

    let mut cfg = RemoteAgentConfig::opt_in_loopback(0);
    cfg.fixed_now_ns = Some(BASE_NOW_NS);
    let server = RemoteAgentServer::start(
        cfg,
        vec![srv_cert.clone()],
        srv_key,
        registry,
        CommitJournal::new(),
        Arc::new(DeterministicAgentDispatcher),
    )?;

    let trust = TlsTrustPolicy {
        trusted_ca_certs_der: vec![srv_cert],
        pinned_leaf_spki_sha256: vec![srv_spki],
    };
    let mut entropy = DeterministicEntropy::new(b"rc-t89-case1-client");
    let mut client = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &cli_cert,
        &cli_key,
        &root_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut entropy,
    )?;
    assert_eq!(client.principal_id(), "principal:alice");

    // Compare all 14 AOP-001..014 operations between local direct dispatcher and remote mTLS.
    let local_dispatcher = DeterministicAgentDispatcher;
    let local_journal = CommitJournal::new();
    for (idx, op) in CANONICAL_AGENT_OPERATIONS.iter().enumerate() {
        let req = format!("{{\"op_index\":{idx},\"site\":\"site-alpha\"}}");
        let idem = format!("idem-op-{idx}");
        let local_res =
            local_dispatcher.dispatch("principal:alice", op, &req, &idem, &local_journal)?;
        let remote_res = client.call_operation(op, &idem, &req)?;
        assert_eq!(
            remote_res.payload_json, local_res.payload_json,
            "payload mismatch on operation {op}"
        );
        assert_eq!(
            remote_res.decision_fingerprint, local_res.decision_fingerprint,
            "decisionFingerprint mismatch on operation {op}"
        );
        logger.log(
            "case_1_cross_transport_equivalence",
            "tls13_mtls_loopback",
            client.principal_id(),
            &format!("{:?}", client.negotiated_cipher_suite()),
            &client.attenuation_digest().to_string(),
            op,
            "byte_identical",
            None,
            0,
            start.elapsed().as_micros(),
        )?;
    }

    let _ = server.stop();
    Ok(())
}

#[test]
fn case_2_auth_attenuation_and_replay_refusals() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let (srv_cert, srv_key, srv_spki) = make_cert([0x31; 32], "fss-remote.local", &["localhost"])?;
    let (good_cert, good_key, _good_spki) = make_cert([0x32; 32], "operator-bob", &["localhost"])?;
    let (rogue_cert, rogue_key, _rogue_spki) =
        make_cert([0x33; 32], "rogue-client", &["localhost"])?;
    let (revoked_cert, revoked_key, revoked_spki) =
        make_cert([0x34; 32], "revoked-client", &["localhost"])?;

    let registry = ClientTrustRegistry::new();
    let root_caveat = default_root_caveat();
    registry.enroll_client_cert_der(
        "principal:bob",
        &good_cert,
        good_key.verifying_key(),
        root_caveat.clone(),
    )?;
    registry.enroll_client_cert_der(
        "principal:revoked",
        &revoked_cert,
        revoked_key.verifying_key(),
        root_caveat.clone(),
    )?;
    registry.revoke_spki(revoked_spki);

    let mut cfg = RemoteAgentConfig::opt_in_loopback(0);
    cfg.fixed_now_ns = Some(BASE_NOW_NS);
    let server = RemoteAgentServer::start(
        cfg,
        vec![srv_cert.clone()],
        srv_key,
        registry.clone(),
        CommitJournal::new(),
        Arc::new(DeterministicAgentDispatcher),
    )?;
    let trust = TlsTrustPolicy {
        trusted_ca_certs_der: vec![srv_cert],
        pinned_leaf_spki_sha256: vec![srv_spki],
    };

    // 2a. Untrusted client cert -> fail closed.
    let mut e1 = DeterministicEntropy::new(b"rc-t89-case2-untrusted");
    let untrusted_res = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &rogue_cert,
        &rogue_key,
        &root_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut e1,
    );
    assert!(matches!(
        untrusted_res,
        Err(RemoteAgentError::AuthenticationFailed(_))
    ));

    // 2b. Revoked client cert -> fail closed.
    let mut e2 = DeterministicEntropy::new(b"rc-t89-case2-revoked");
    let revoked_res = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &revoked_cert,
        &revoked_key,
        &root_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut e2,
    );
    assert!(matches!(
        revoked_res,
        Err(RemoteAgentError::CertificateRevoked(_))
    ));

    // 2c. Expired caveat -> fail closed.
    let mut expired_caveat = root_caveat.clone();
    expired_caveat.expires_at_ns = TimestampNs(BASE_NOW_NS - 1);
    let mut e3 = DeterministicEntropy::new(b"rc-t89-case2-expired");
    let expired_res = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &good_cert,
        &good_key,
        &expired_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut e3,
    );
    assert!(matches!(
        expired_res,
        Err(RemoteAgentError::CaveatExpiredOrSkewAmbiguous { .. })
    ));

    // 2d. Escalating caveat beyond root grant (more tokens than root) -> fail closed.
    let mut escalated_caveat = root_caveat.clone();
    escalated_caveat.max_tokens = root_caveat.max_tokens + 1;
    let mut e4 = DeterministicEntropy::new(b"rc-t89-case2-escalated");
    let esc_res = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &good_cert,
        &good_key,
        &escalated_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut e4,
    );
    assert!(matches!(
        esc_res,
        Err(RemoteAgentError::CapabilityEscalationRefused(_))
    ));

    // 2e. Read-only attenuated token asking for `commit` + replayed nonce -> both fail closed!
    let mut readonly_caveat = root_caveat.clone();
    readonly_caveat.allowed_ops = ["orient".to_owned(), "query".to_owned()]
        .into_iter()
        .collect::<BTreeSet<_>>();
    readonly_caveat.max_tokens = 512;
    let mut e5 = DeterministicEntropy::new(b"rc-t89-case2-readonly");
    let mut ro_client = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &good_cert,
        &good_key,
        &readonly_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut e5,
    )?;

    // Allowed read op with nonce 1 succeeds.
    let ok_res = ro_client.call_operation_with_nonce(1, "orient", "idem-1", "{}")?;
    assert_eq!(ok_res.operation, "orient");

    // Asking for `commit` on read-only caveat fails closed.
    let commit_err = ro_client.call_operation_with_nonce(2, "commit", "idem-2", "{}");
    assert!(matches!(
        commit_err,
        Err(RemoteAgentError::OperationNotPermitted(_))
    ));

    // Replaying nonce 1 fails closed.
    let replay_err = ro_client.call_operation_with_nonce(1, "query", "idem-3", "{}");
    assert!(matches!(
        replay_err,
        Err(RemoteAgentError::NonceReplay { .. })
    ));

    // Audit log MUST contain immutable records for every refusal.
    let audits = registry.audit_snapshot();
    assert!(
        audits
            .iter()
            .any(|a| a.error_id.as_deref() == Some("ERR-REMOTE-AUTH-001"))
    );
    assert!(
        audits
            .iter()
            .any(|a| a.error_id.as_deref() == Some("ERR-REMOTE-CERT-REVOKED-001"))
    );
    assert!(
        audits
            .iter()
            .any(|a| a.error_id.as_deref() == Some("ERR-REMOTE-CAVEAT-EXPIRED-001"))
    );
    assert!(
        audits
            .iter()
            .any(|a| a.error_id.as_deref() == Some("ERR-REMOTE-ESCALATION-001"))
    );
    assert!(
        audits
            .iter()
            .any(|a| a.error_id.as_deref() == Some("ERR-REMOTE-OP-FORBIDDEN-001"))
    );
    assert!(
        audits
            .iter()
            .any(|a| a.error_id.as_deref() == Some("ERR-REMOTE-NONCE-REPLAY-001"))
    );

    logger.log(
        "case_2_auth_attenuation_replay",
        "tls13_mtls_loopback",
        "principal:bob",
        &format!("{:?}", ro_client.negotiated_cipher_suite()),
        &ro_client.attenuation_digest().to_string(),
        "commit+replay",
        "refused_fail_closed",
        Some("ERR-REMOTE-OP-FORBIDDEN-001"),
        0,
        start.elapsed().as_micros(),
    )?;

    let _ = server.stop();
    Ok(())
}

#[test]
fn case_3_mid_commit_socket_reset_reconciles_with_zero_duplicate_execution() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let (srv_cert, srv_key, srv_spki) = make_cert([0x41; 32], "fss-remote.local", &["localhost"])?;
    let (cli_cert, cli_key, _cli_spki) = make_cert([0x42; 32], "operator-carol", &["localhost"])?;

    let registry = ClientTrustRegistry::new();
    let root_caveat = default_root_caveat();
    registry.enroll_client_cert_der(
        "principal:carol",
        &cli_cert,
        cli_key.verifying_key(),
        root_caveat.clone(),
    )?;
    let journal = CommitJournal::new();

    // First verify compile-time typestate transition chain directly:
    // Unauthenticated -> MutualTlsAuthenticated -> AttenuatedSessionBound -> PlanPrepared -> CommitInFlight -> ReconcileRequired.
    let now_iv = CaptureInterval::new(TimestampNs(BASE_NOW_NS), TimestampNs(BASE_NOW_NS))?;
    let transcript = b"typestate-proof-transcript";
    let sig = cli_key.sign(transcript);
    let ts_session = RemoteRpcSession::new()
        .authenticate_mtls(&registry, &cli_cert, transcript, &sig, BASE_NOW_UNIX_S)?
        .bind_attenuated_capability(&registry, root_caveat.clone(), now_iv)?
        .prepare_plan(&registry, "plan-ts-1", 1, now_iv)?;
    let (inflight, entry) =
        ts_session.enter_commit(&registry, &journal, "idem-typestate-1", 2, now_iv)?;
    assert_eq!(entry.disposition, CommitDisposition::Indeterminate);
    assert_eq!(entry.execution_count, 1);
    let disc_err = inflight.on_disconnect_mid_commit(&registry);
    assert!(matches!(
        disc_err,
        RemoteAgentError::ReconcileRequired { .. }
    ));

    // Now test real loopback mTLS mid-commit socket drop + reconnect + `wait` reconciliation.
    let mut cfg = RemoteAgentConfig::opt_in_loopback(0);
    cfg.fixed_now_ns = Some(BASE_NOW_NS);
    cfg.drop_socket_after_commit_dispatch = true;
    let server = RemoteAgentServer::start(
        cfg,
        vec![srv_cert.clone()],
        srv_key,
        registry.clone(),
        journal.clone(),
        Arc::new(DeterministicAgentDispatcher),
    )?;
    let trust = TlsTrustPolicy {
        trusted_ca_certs_der: vec![srv_cert],
        pinned_leaf_spki_sha256: vec![srv_spki],
    };

    let mut e1 = DeterministicEntropy::new(b"rc-t89-case3-c1");
    let mut client1 = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &cli_cert,
        &cli_key,
        &root_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut e1,
    )?;

    let commit_res = client1.call_operation("commit", "idem-drop-96", "{\"plan\":\"p1\"}");
    assert!(
        commit_res.is_err(),
        "expected transport drop after commit entered dispatch"
    );
    let mid_entry = journal
        .get("idem-drop-96")
        .ok_or("missing durable commit journal entry")?;
    assert_eq!(mid_entry.disposition, CommitDisposition::Indeterminate);
    assert_eq!(mid_entry.execution_count, 1);

    // Reconnect on a fresh mTLS session and reconcile via `wait`.
    let mut e2 = DeterministicEntropy::new(b"rc-t89-case3-c2");
    let mut client2 = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &cli_cert,
        &cli_key,
        &root_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut e2,
    )?;
    let wait_res = client2.call_operation("wait", "idem-drop-96", "{}")?;
    assert!(wait_res.payload_json.contains("\"reconciled\":true"));
    assert!(wait_res.payload_json.contains("\"execution_count\":1"));

    let final_entry = journal
        .get("idem-drop-96")
        .ok_or("missing reconciled commit entry")?;
    assert_eq!(final_entry.disposition, CommitDisposition::Observed);
    assert_eq!(final_entry.execution_count, 1);

    logger.log(
        "case_3_mid_commit_socket_reset",
        "tls13_mtls_loopback",
        client2.principal_id(),
        &format!("{:?}", client2.negotiated_cipher_suite()),
        &client2.attenuation_digest().to_string(),
        "commit->wait",
        "reconciled_single_execution",
        None,
        0,
        start.elapsed().as_micros(),
    )?;

    let _ = server.stop();
    Ok(())
}

#[test]
fn case_4_slowloris_and_oversized_frame_do_not_starve_siblings() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let (srv_cert, srv_key, srv_spki) = make_cert([0x51; 32], "fss-remote.local", &["localhost"])?;
    let (cli_cert, cli_key, _cli_spki) = make_cert([0x52; 32], "operator-dave", &["localhost"])?;
    let registry = ClientTrustRegistry::new();
    let root_caveat = default_root_caveat();
    registry.enroll_client_cert_der(
        "principal:dave",
        &cli_cert,
        cli_key.verifying_key(),
        root_caveat.clone(),
    )?;

    let mut cfg = RemoteAgentConfig::opt_in_loopback(0);
    cfg.fixed_now_ns = Some(BASE_NOW_NS);
    cfg.max_frame_bytes = 4096;
    cfg.io_timeout = Duration::from_millis(250);
    let server = RemoteAgentServer::start(
        cfg,
        vec![srv_cert.clone()],
        srv_key,
        registry.clone(),
        CommitJournal::new(),
        Arc::new(DeterministicAgentDispatcher),
    )?;
    let trust = TlsTrustPolicy {
        trusted_ca_certs_der: vec![srv_cert],
        pinned_leaf_spki_sha256: vec![srv_spki],
    };

    // 4a. Slowloris raw TCP peer sends only 2 partial TLS bytes and stalls.
    let mut slowloris = TcpStream::connect(server.local_addr())?;
    slowloris.write_all(&[0x16, 0x03])?;
    slowloris.flush()?;

    // 4b. Oversized-frame authenticated peer declares 1 MiB > 4 KiB ceiling -> rejected immediately.
    let mut e_over = DeterministicEntropy::new(b"rc-t89-case4-oversized");
    let mut bad_client = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &cli_cert,
        &cli_key,
        &root_caveat,
        Duration::from_secs(2),
        4096,
        &mut e_over,
    )?;
    let over_err = bad_client.send_oversized_frame_header(1_048_576);
    assert!(matches!(
        over_err,
        Err(RemoteAgentError::FrameTooLarge { .. })
    ));

    // 4c. Sibling healthy client MUST succeed immediately despite slowloris + oversized peers!
    let mut e_sib = DeterministicEntropy::new(b"rc-t89-case4-sibling");
    let mut sibling = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &cli_cert,
        &cli_key,
        &root_caveat,
        Duration::from_secs(2),
        4096,
        &mut e_sib,
    )?;
    let sib_res = sibling.call_operation("orient", "idem-sib", "{\"healthy\":true}")?;
    assert!(sib_res.payload_json.contains("\"status\":\"ok\""));

    drop(slowloris);
    logger.log(
        "case_4_slowloris_and_oversized_frame",
        "tls13_mtls_loopback",
        sibling.principal_id(),
        &format!("{:?}", sibling.negotiated_cipher_suite()),
        &sibling.attenuation_digest().to_string(),
        "frame_guard+orient",
        "sibling_isolated",
        Some("ERR-REMOTE-FRAME-TOO-LARGE-001"),
        0,
        start.elapsed().as_micros(),
    )?;

    let _ = server.stop();
    Ok(())
}

#[test]
fn case_5_live_daemon_tuya_supervision_quarantine_reconnect_and_zero_secret_leak() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let sim_cfg = SimConfig::v35_homebase();
    let secret_bytes = sim_cfg.local_key;
    let secret_ascii = String::from_utf8_lossy(&secret_bytes).into_owned();
    let secret_hex = secret_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();

    let sim_server = TuyaLoopbackSimServer::start(sim_cfg, true)?;
    let sensor_id = SensorId::parse("cam-tuya-homebase-01")?;

    // 5a. Normal telemetry + heartbeat + unsolicited motion event.
    let mut driver = TuyaDaemonDriver::new(TuyaEnrollmentConfig {
        sensor_id: sensor_id.clone(),
        device_id: "tuya-gw-01".to_owned(),
        endpoint: sim_server.local_addr(),
        local_key: SecretBytes::new(secret_bytes.to_vec())?,
        proto: TuyaProto::V35,
        known_tuples: vec![(
            ModelFixture::AosuHomebase.product_key().to_owned(),
            "3.5.0".to_owned(),
        )],
        io_timeout: Duration::from_millis(500),
        backoff: BackoffSchedule::new("cam-tuya-homebase-01", 5, 25),
    })?;

    driver.verify_firmware_tuple(
        ModelFixture::AosuHomebase.product_key(),
        "3.5.0",
        TimestampNs(BASE_NOW_NS),
    )?;
    let mut entropy = DeterministicEntropy::new(b"rc-t89-case5-tuya-good");
    driver.connect_and_negotiate(&mut entropy, TimestampNs(BASE_NOW_NS))?;
    assert_eq!(driver.health(), TuyaSessionHealth::Streaming);
    assert_eq!(driver.session_generation(), 1);

    let hb = driver.send_heartbeat(&mut entropy, TimestampNs(BASE_NOW_NS + 1_000))?;
    assert_eq!(hb.session_generation, 1);

    let dp = driver.poll_dp_query(&mut entropy, TimestampNs(BASE_NOW_NS + 2_000))?;
    assert!(
        dp.dps_json.contains("\"armed_away\""),
        "unexpected DPS JSON: {}",
        dp.dps_json
    );

    let motion = driver.read_unsolicited_event(TimestampNs(BASE_NOW_NS + 3_000))?;
    assert!(
        motion.dps_json.contains("\"motion\""),
        "unexpected motion JSON: {}",
        motion.dps_json
    );

    // 5b. Simulated homebase reboot -> reconnect with jittered backoff + explicit CoverageGap.
    sim_server.trigger_reboot(0);
    let gap = driver.reconnect_with_gap_accounting(
        &mut entropy,
        TimestampNs(BASE_NOW_NS + 10_000),
        TimestampNs(BASE_NOW_NS + 25_000),
    )?;
    assert_eq!(driver.health(), TuyaSessionHealth::Streaming);
    assert_eq!(driver.session_generation(), 2);
    assert!(!gap.quarantined);
    assert_eq!(gap.gap_start_ns, TimestampNs(BASE_NOW_NS + 10_000));
    assert_eq!(gap.gap_end_ns, Some(TimestampNs(BASE_NOW_NS + 25_000)));

    // 5c. Wrong `local_key` -> quarantined + explicit CoverageGap + ZERO key leakage!
    let wrong_key_bytes = *b"WRONG_KEY_999999";
    let wrong_ascii = String::from_utf8_lossy(&wrong_key_bytes).into_owned();
    let wrong_hex = wrong_key_bytes
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect::<String>();
    let mut bad_driver = TuyaDaemonDriver::new(TuyaEnrollmentConfig {
        sensor_id: SensorId::parse("cam-tuya-wrong-key")?,
        device_id: "tuya-gw-02".to_owned(),
        endpoint: sim_server.local_addr(),
        local_key: SecretBytes::new(wrong_key_bytes.to_vec())?,
        proto: TuyaProto::V35,
        known_tuples: vec![(
            ModelFixture::AosuHomebase.product_key().to_owned(),
            "3.5.0".to_owned(),
        )],
        io_timeout: Duration::from_millis(250),
        backoff: BackoffSchedule::new("cam-tuya-wrong-key", 5, 25),
    })?;
    let mut bad_entropy = DeterministicEntropy::new(b"rc-t89-case5-tuya-bad");
    let bad_err =
        bad_driver.connect_and_negotiate(&mut bad_entropy, TimestampNs(BASE_NOW_NS + 30_000));
    assert!(matches!(
        bad_err,
        Err(TuyaDaemonError::AuthenticationQuarantined(_))
    ));
    assert_eq!(bad_driver.health(), TuyaSessionHealth::Quarantined);
    assert_eq!(bad_driver.coverage_gaps().len(), 1);
    assert!(bad_driver.coverage_gaps()[0].quarantined);

    // 5d. Scan ALL daemon debug outputs, error messages, audit lines, and gap receipts for 0 secret leaks!
    let mut corpus = String::new();
    corpus.push_str(&format!("{driver:?}\n{bad_driver:?}\n{bad_err:?}\n"));
    for line in driver.audit_lines() {
        corpus.push_str(line);
        corpus.push('\n');
    }
    for line in bad_driver.audit_lines() {
        corpus.push_str(line);
        corpus.push('\n');
    }
    for g in driver
        .coverage_gaps()
        .iter()
        .chain(bad_driver.coverage_gaps())
    {
        corpus.push_str(&format!("{g:?}\n"));
    }
    let leak_hits = usize::from(corpus.contains(&secret_ascii))
        + usize::from(corpus.contains(&secret_hex))
        + usize::from(corpus.contains(&wrong_ascii))
        + usize::from(corpus.contains(&wrong_hex));
    assert_eq!(
        leak_hits, 0,
        "secret local_key material leaked into daemon logs/errors/debug!"
    );

    logger.log(
        "case_5_live_daemon_tuya_supervision",
        "tuya_v35_tcp_loopback",
        "daemon:tuya",
        "AES-128-GCM-6699",
        &dp.payload_digest.to_string(),
        "tuya.negotiate+dp_query+motion+quarantine+reconnect",
        "verified",
        None,
        leak_hits,
        start.elapsed().as_micros(),
    )?;

    let _ = sim_server.stop();
    Ok(())
}

#[test]
fn case_6_live_crl_revocation_cuts_active_follow_within_one_heartbeat() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let (srv_cert, srv_key, srv_spki) = make_cert([0x61; 32], "fss-remote.local", &["localhost"])?;
    let (cli_cert, cli_key, cli_spki) = make_cert([0x62; 32], "operator-eve", &["localhost"])?;
    let registry = ClientTrustRegistry::new();
    let root_caveat = default_root_caveat();
    registry.enroll_client_cert_der(
        "principal:eve",
        &cli_cert,
        cli_key.verifying_key(),
        root_caveat.clone(),
    )?;

    let mut cfg = RemoteAgentConfig::opt_in_loopback(0);
    cfg.fixed_now_ns = Some(BASE_NOW_NS);
    cfg.follow_heartbeat = Duration::from_millis(100);
    let server = RemoteAgentServer::start(
        cfg,
        vec![srv_cert.clone()],
        srv_key,
        registry.clone(),
        CommitJournal::new(),
        Arc::new(DeterministicAgentDispatcher),
    )?;
    let trust = TlsTrustPolicy {
        trusted_ca_certs_der: vec![srv_cert],
        pinned_leaf_spki_sha256: vec![srv_spki],
    };

    let mut entropy = DeterministicEntropy::new(b"rc-t89-case6-follow");
    let mut client = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &cli_cert,
        &cli_key,
        &root_caveat,
        Duration::from_secs(2),
        256 * 1024,
        &mut entropy,
    )?;

    let mut revoked_at_seq = None;
    let mut post_revocation_deltas = 0_u64;
    let reg_for_cb = registry.clone();
    let (delivered, reason, _ended_at) = client.run_follow_stream(50, |seq, _json| {
        if revoked_at_seq.is_some() {
            post_revocation_deltas += 1;
        }
        if seq == 2 {
            // Revoke the client's SPKI live right after delta #2 is received!
            reg_for_cb.revoke_spki(cli_spki);
            revoked_at_seq = Some(seq);
        }
    })?;

    assert_eq!(delivered, 2, "must terminate immediately after delta 2");
    assert_eq!(
        post_revocation_deltas, 0,
        "0 post-revocation deltas may be delivered!"
    );
    assert_eq!(reason, ERR_REMOTE_CERT_REVOKED_001);
    let audits = registry.audit_snapshot();
    assert!(
        audits
            .iter()
            .any(|a| a.operation == "follow" && a.outcome == "revoked_mid_follow"),
        "expected immutable revoked_mid_follow audit record"
    );

    logger.log(
        "case_6_live_crl_revocation_mid_follow",
        "tls13_mtls_loopback",
        client.principal_id(),
        &format!("{:?}", client.negotiated_cipher_suite()),
        &client.attenuation_digest().to_string(),
        "follow",
        "revoked_mid_follow_zero_leak",
        Some(ERR_REMOTE_CERT_REVOKED_001),
        0,
        start.elapsed().as_micros(),
    )?;

    let _ = server.stop();
    Ok(())
}

#[test]
fn case_7_caveat_clock_skew_boundary_fails_closed() -> TestResult {
    let logger = JsonlLogger::open()?;
    let start = Instant::now();

    let (srv_cert, srv_key, srv_spki) = make_cert([0x71; 32], "fss-remote.local", &["localhost"])?;
    let (cli_cert, cli_key, _cli_spki) = make_cert([0x72; 32], "operator-frank", &["localhost"])?;
    let registry = ClientTrustRegistry::new();
    let root_caveat = default_root_caveat();
    registry.enroll_client_cert_der(
        "principal:frank",
        &cli_cert,
        cli_key.verifying_key(),
        root_caveat.clone(),
    )?;

    let mut cfg = RemoteAgentConfig::opt_in_loopback(0);
    cfg.fixed_now_ns = Some(BASE_NOW_NS);
    // Conservative +/- 5 second clock uncertainty interval!
    cfg.clock_skew_half_window_ns = 5_000_000_000;
    let server = RemoteAgentServer::start(
        cfg,
        vec![srv_cert.clone()],
        srv_key,
        registry.clone(),
        CommitJournal::new(),
        Arc::new(DeterministicAgentDispatcher),
    )?;
    let trust = TlsTrustPolicy {
        trusted_ca_certs_der: vec![srv_cert],
        pinned_leaf_spki_sha256: vec![srv_spki],
    };

    // Token expiring at `BASE_NOW_NS + 2s` is strictly inside `[now - 5s, now + 5s]` -> MUST refuse!
    let mut skew_ambiguous = root_caveat.clone();
    skew_ambiguous.expires_at_ns = TimestampNs(BASE_NOW_NS + 2_000_000_000);
    let mut e1 = DeterministicEntropy::new(b"rc-t89-case7-ambiguous");
    let ambiguous_res = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &cli_cert,
        &cli_key,
        &skew_ambiguous,
        Duration::from_secs(2),
        256 * 1024,
        &mut e1,
    );
    assert!(matches!(
        ambiguous_res,
        Err(RemoteAgentError::CaveatExpiredOrSkewAmbiguous { .. })
    ));

    // Token expiring strictly beyond `now + 5s` (e.g. `now + 60s`) MUST succeed.
    let mut clearly_valid = root_caveat;
    clearly_valid.expires_at_ns = TimestampNs(BASE_NOW_NS + 60_000_000_000);
    let mut e2 = DeterministicEntropy::new(b"rc-t89-case7-valid");
    let mut client = RemoteAgentClient::connect_mtls(
        server.local_addr(),
        "localhost",
        &trust,
        TimestampNs(BASE_NOW_NS),
        &cli_cert,
        &cli_key,
        &clearly_valid,
        Duration::from_secs(2),
        256 * 1024,
        &mut e2,
    )?;
    let res = client.call_operation("doctor", "idem-skew-ok", "{}")?;
    assert!(res.payload_json.contains("\"status\":\"ok\""));

    logger.log(
        "case_7_caveat_clock_skew_boundary",
        "tls13_mtls_loopback",
        client.principal_id(),
        &format!("{:?}", client.negotiated_cipher_suite()),
        &client.attenuation_digest().to_string(),
        "auth.attenuate+doctor",
        "ambiguous_refused_valid_accepted",
        Some("ERR-REMOTE-CAVEAT-EXPIRED-001"),
        0,
        start.elapsed().as_micros(),
    )?;

    let _ = server.stop();
    Ok(())
}

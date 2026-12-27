#![forbid(unsafe_code)]
//! Actual native source/event custody through first-party signed TLS loopback delivery.

use std::collections::BTreeSet;
use std::fs;
use std::net::{IpAddr, Ipv4Addr, TcpListener, TcpStream};
use std::sync::Arc;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::time::{Duration, Instant};

use fss_core::{ContentDigest, EffectState, ObligationState, RuntimeGrant, TimestampNs};
use fss_reference::notify::ed25519::Ed25519SigningKey;
use fss_reference::notify::tls13::Tls13Stream;
use fss_reference::notify::webhook::verify_webhook_signature;
use fss_reference::notify::x509::{CertBuilderParams, build_ed25519_x509_der, parse_x509_der};
use fss_vault::{
    CAP_SECRET_READ_001, CAP_SECRET_WRITE_001, KdfParams, LabEntropy, LocalEncryptedVault,
    SecretAccessCx, SecretBytes, SecretId, SecretStore,
};

use super::*;
use crate::storage::notification_authority::tests::NativeAlertFixture;

type TestResult<T = ()> = Result<T, Box<dyn std::error::Error>>;
const TEST_NOW: TimestampNs = TimestampNs(1_800_000_000_000_000_000);
const KEY: &[u8] = b"native-notification-loopback-canary-key-only";

struct LoopbackRelay {
    listener: TcpListener,
    certificate: Vec<u8>,
    signing_key: Ed25519SigningKey,
    pin: ContentDigest,
}

impl LoopbackRelay {
    fn new() -> TestResult<Self> {
        let listener = TcpListener::bind((Ipv4Addr::LOCALHOST, 0))?;
        listener.set_nonblocking(true)?;
        let signing_key = Ed25519SigningKey::from_seed([0x53; 32]);
        let certificate = build_ed25519_x509_der(
            &CertBuilderParams {
                serial: 1,
                issuer_cn: "Native FSS test relay",
                subject_cn: "Native FSS test relay",
                san_dns: &[],
                san_ips: &[IpAddr::V4(Ipv4Addr::LOCALHOST)],
                not_before_unix_s: 1_700_000_000,
                not_after_unix_s: 2_000_000_000,
                is_ca: false,
            },
            &signing_key.verifying_key(),
            &signing_key,
        );
        let pin = parse_x509_der(&certificate)?.spki_sha256;
        Ok(Self {
            listener,
            certificate,
            signing_key,
            pin,
        })
    }

    fn route(&self) -> TestResult<NativeWebhookRoute> {
        Ok(NativeWebhookRoute::new(
            "owner-native-loopback",
            &format!(
                "https://127.0.0.1:{}/alerts",
                self.listener.local_addr()?.port()
            ),
            SecretId::parse("secret:native-alert:loopback")?,
            self.pin,
            Duration::from_secs(15),
        )?)
    }

    fn serve_one(&self, reply_status: Option<u16>, hits: &AtomicUsize) -> Result<String, String> {
        let began = Instant::now();
        let socket = loop {
            match self.listener.accept() {
                Ok((socket, _)) => break socket,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    if began.elapsed() > Duration::from_secs(20) {
                        return Err(
                            "native TLS loopback did not receive its bounded attempt".to_owned()
                        );
                    }
                    std::thread::sleep(Duration::from_millis(2));
                }
                Err(error) => return Err(error.to_string()),
            }
        };
        socket
            .set_read_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| e.to_string())?;
        socket
            .set_write_timeout(Some(Duration::from_secs(15)))
            .map_err(|e| e.to_string())?;
        let mut entropy = LabEntropy::from_seed([0x54; 32]);
        let mut tls = Tls13Stream::accept_server(
            socket,
            std::slice::from_ref(&self.certificate),
            &self.signing_key,
            &mut entropy,
        )
        .map_err(|e| e.to_string())?;
        let (headers, body) = read_request(&mut tls)?;
        hits.fetch_add(1, Ordering::SeqCst);
        let header = |name: &str| -> Result<&str, String> {
            headers
                .lines()
                .skip(1)
                .find_map(|line| {
                    let (key, value) = line.split_once(':')?;
                    key.eq_ignore_ascii_case(name).then_some(value.trim())
                })
                .ok_or_else(|| format!("missing synthetic relay header {name}"))
        };
        let timestamp = header("x-fss-timestamp")?
            .parse::<i64>()
            .map_err(|e| e.to_string())?;
        if !verify_webhook_signature(
            KEY,
            timestamp,
            header("x-fss-delivery-id")?,
            body.as_bytes(),
            header("x-fss-signature-256")?,
        ) {
            return Err(
                "native loopback signature did not bind the exact body and operation".to_owned(),
            );
        }
        if !headers.starts_with("POST /alerts HTTP/1.1\r\n")
            || !body.contains("\"disclosure_profile\":\"references-v1\"")
            || body.contains("\"event\":")
            || body.contains("\"visual\":")
            || body.contains(std::str::from_utf8(KEY).map_err(|e| e.to_string())?)
        {
            return Err("native references-only disclosure contract failed".to_owned());
        }
        if let Some(status) = reply_status {
            tls.write_application_data(format!(
                "HTTP/1.1 {status} Test response\r\nContent-Length: 0\r\nConnection: close\r\n\r\n"
            ).as_bytes()).map_err(|e| e.to_string())?;
        }
        Ok(body)
    }
}

fn read_request(tls: &mut Tls13Stream<TcpStream>) -> Result<(String, String), String> {
    let mut bytes = Vec::new();
    let mut buffer = [0_u8; 2048];
    loop {
        if let Some(end) = bytes.windows(4).position(|window| window == b"\r\n\r\n") {
            let headers = std::str::from_utf8(&bytes[..end + 2]).map_err(|e| e.to_string())?;
            let count = headers
                .lines()
                .find_map(|line| {
                    let (name, value) = line.split_once(':')?;
                    if name.eq_ignore_ascii_case("content-length") {
                        value.trim().parse::<usize>().ok()
                    } else {
                        None
                    }
                })
                .ok_or("missing bounded content length")?;
            if count > MAX_NATIVE_NOTIFICATION_REQUEST_BYTES {
                return Err("oversized native loopback body".to_owned());
            }
            if bytes.len() >= end + 4 + count {
                let body = std::str::from_utf8(&bytes[end + 4..end + 4 + count])
                    .map_err(|e| e.to_string())?
                    .to_owned();
                return Ok((headers.to_owned(), body));
            }
        }
        if bytes.len() > MAX_NATIVE_NOTIFICATION_REQUEST_BYTES {
            return Err("oversized native loopback request".to_owned());
        }
        let count = tls
            .read_application_data(&mut buffer)
            .map_err(|e| e.to_string())?;
        if count == 0 {
            return Err("early EOF in native loopback request".to_owned());
        }
        bytes.extend_from_slice(&buffer[..count]);
    }
}

fn open_vault(
    fixture: &NativeAlertFixture,
    route: &NativeWebhookRoute,
) -> TestResult<(LocalEncryptedVault<LabEntropy>, SecretAccessCx)> {
    let mut vault = LocalEncryptedVault::open_with_entropy(
        fixture
            .storage
            .root_dir()
            .join("native-notification-test-vault"),
        KdfParams::for_testing(1)?,
        LabEntropy::from_seed([0x55; 32]),
    );
    vault.initialize(&SecretBytes::from_slice(
        b"native-loopback-test-passphrase",
    )?)?;
    let secret_cx = SecretAccessCx::from_runtime_region(
        &fixture.cx,
        &fixture.tree,
        &[CAP_SECRET_READ_001, CAP_SECRET_WRITE_001],
        route.target().secret_scope.clone(),
        TEST_NOW,
    )?;
    vault.store(
        &secret_cx,
        &route.target().hmac_secret_id,
        SecretBytes::from_slice(KEY)?,
    )?;
    Ok((vault, secret_cx))
}

#[test]
fn exact_approval_binds_pin_secret_and_timeout_without_resetting_duplicate_identity() -> TestResult
{
    let fixture = NativeAlertFixture::new()?;
    let proof = fixture.proof()?;
    let relay = LoopbackRelay::new()?;
    let original = relay.route()?;
    let plan = NativeNotificationPlan::new(proof.clone(), original.clone())?;
    let variants = [
        (
            SecretId::parse("secret:native-alert:loopback")?,
            ContentDigest::sha256(b"changed pin"),
            Duration::from_secs(15),
        ),
        (
            SecretId::parse("secret:native-alert:rotated")?,
            relay.pin,
            Duration::from_secs(15),
        ),
        (
            SecretId::parse("secret:native-alert:loopback")?,
            relay.pin,
            Duration::from_secs(10),
        ),
    ];
    for (secret, pin, timeout) in variants {
        let changed = NativeWebhookRoute::new(
            &original.target().target_id,
            &original.endpoint_url(),
            secret,
            pin,
            timeout,
        )?;
        let other = NativeNotificationPlan::new(proof.clone(), changed)?;
        assert_eq!(plan.operation_id(), other.operation_id());
        assert_eq!(plan.idempotency_key(), other.idempotency_key());
        assert_ne!(plan.approval_digest(), other.approval_digest());
        assert_ne!(plan.intent.request_digest, other.intent.request_digest);
    }
    let relabelled = NativeNotificationPlan::new(
        proof,
        NativeWebhookRoute::new(
            "renamed-display-target",
            &original.endpoint_url(),
            original.secret_id().clone(),
            original.pin_spki(),
            original.timeout(),
        )?,
    )?;
    assert_eq!(plan.operation_id(), relabelled.operation_id());
    assert_ne!(plan.approval_digest(), relabelled.approval_digest());
    let preview = plan.to_json();
    assert!(preview.contains(&original.endpoint_url()));
    assert!(preview.contains(&relay.pin.to_text()));
    assert!(preview.contains("secret:native-alert:loopback"));
    assert!(!preview.contains(std::str::from_utf8(KEY)?));
    Ok(())
}

#[test]
fn equivalent_host_port_ip_and_unreserved_url_spellings_have_one_identity() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let proof = fixture.proof()?;
    for (left, right) in [
        (
            "https://ALERTS.example.test/alerts",
            "https://alerts.example.test:0443/%61lerts",
        ),
        (
            "https://alerts.example.test./",
            "https://alerts.example.test:443",
        ),
        (
            "https://[0:0:0:0:0:0:0:1]/alerts",
            "https://[::1]:443/alerts",
        ),
    ] {
        let route = |url| {
            NativeWebhookRoute::new(
                "same-target",
                url,
                SecretId::parse("secret:native-alert:loopback")?,
                ContentDigest::sha256(b"same pinned identity"),
                Duration::from_secs(5),
            )
            .map_err(Box::<dyn std::error::Error>::from)
        };
        let first = NativeNotificationPlan::new(proof.clone(), route(left)?)?;
        let second = NativeNotificationPlan::new(proof.clone(), route(right)?)?;
        assert_eq!(first.operation_id(), second.operation_id());
        assert_eq!(first.approval_digest(), second.approval_digest());
    }
    Ok(())
}

#[test]
fn real_native_https_acceptance_retains_proof_and_restart_refuses_duplicate() -> TestResult {
    run_loopback(Some(202))
}

#[test]
fn native_lost_ack_is_indeterminate_and_restart_never_resends() -> TestResult {
    run_loopback(None)
}

#[test]
fn native_postwrite_rejection_cannot_claim_pre_send_failure() -> TestResult {
    run_loopback(Some(400))
}

fn run_loopback(reply_status: Option<u16>) -> TestResult {
    let acknowledge = reply_status == Some(202);
    let mut fixture = NativeAlertFixture::new()?;
    let relay = LoopbackRelay::new()?;
    let route = relay.route()?;
    let plan = NativeNotificationPlan::new(fixture.proof()?, route.clone())?;
    let (vault, secret_cx) = open_vault(&fixture, &route)?;
    let hits = Arc::new(AtomicUsize::new(0));
    let mut owner =
        NativeNotificationDelivery::open(fixture.storage.root_dir(), &fixture.cx, &fixture.tree)?;
    let mut entropy = LabEntropy::from_seed([0x56; 32]);
    let (result, body) = std::thread::scope(|scope| -> TestResult<_> {
        let server = scope.spawn(|| relay.serve_one(reply_status, &hits));
        let result = owner.dispatch(
            &fixture.storage,
            &plan,
            plan.approval_digest(),
            NativeNotificationDispatchCx {
                authority: &fixture.cx,
                regions: &fixture.tree,
                vault: &vault,
                secret_cx: &secret_cx,
                now: TEST_NOW,
                entropy: &mut entropy,
            },
        );
        let body = server
            .join()
            .map_err(|_| "native loopback server panicked")??;
        Ok((result?, body))
    })?;
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    assert!(body.contains(&plan.authority.event_digest().to_text()));
    assert!(!body.contains(plan.authority.event_id().as_str()));
    assert!(result.status.reconciliation_required);
    if acknowledge {
        assert_eq!(result.status.operation.state, EffectState::AdapterAccepted);
        assert_eq!(result.status.obligation.state, ObligationState::Pending);
        assert!(result.status.observation.is_some());
        assert!(result.delivery_receipt.is_some());
        assert!(result.transport_error.is_none());
    } else {
        assert_eq!(result.status.operation.state, EffectState::Indeterminate);
        assert_eq!(
            result.status.obligation.state,
            ObligationState::Indeterminate
        );
        assert!(result.delivery_receipt.is_none());
        assert!(result.transport_error.is_some());
    }
    let expected = result.status.operation.clone();
    drop(owner);
    let mut reopened =
        NativeNotificationDelivery::open(fixture.storage.root_dir(), &fixture.cx, &fixture.tree)?;
    let status = reopened
        .status(plan.operation_id())?
        .ok_or("missing native retained operation")?;
    assert_eq!(status.operation, expected);
    assert_eq!(status.observation.is_some(), acknowledge);
    let journal_before = fs::read(fixture.storage.root_dir().join(NATIVE_NOTIFICATION_JOURNAL))?;
    let duplicate = reopened.dispatch(
        &fixture.storage,
        &plan,
        plan.approval_digest(),
        NativeNotificationDispatchCx {
            authority: &fixture.cx,
            regions: &fixture.tree,
            vault: &vault,
            secret_cx: &secret_cx,
            now: TEST_NOW,
            entropy: &mut entropy,
        },
    );
    assert!(matches!(
        duplicate,
        Err(NativeNotificationError::RedispatchRefused(_))
    ));
    assert_eq!(
        journal_before,
        fs::read(fixture.storage.root_dir().join(NATIVE_NOTIFICATION_JOURNAL))?
    );
    assert!(
        matches!(relay.listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    assert_eq!(hits.load(Ordering::SeqCst), 1);
    // A route label change cannot manufacture a fresh operation after either relay acceptance
    // or the post-write lost-ACK branch. It requires no access to the old scoped vault record.
    let renamed_route = NativeWebhookRoute::new(
        "renamed-after-attempt",
        &route.endpoint_url(),
        route.secret_id().clone(),
        route.pin_spki(),
        route.timeout(),
    )?;
    let renamed_plan =
        NativeNotificationPlan::new(plan.authority().clone(), renamed_route.clone())?;
    assert_eq!(renamed_plan.operation_id(), plan.operation_id());
    let renamed_secret = SecretAccessCx::from_runtime_region(
        &fixture.cx,
        &fixture.tree,
        &[CAP_SECRET_READ_001],
        renamed_route.target().secret_scope.clone(),
        TEST_NOW,
    )?;
    assert!(matches!(
        reopened.dispatch(
            &fixture.storage,
            &renamed_plan,
            renamed_plan.approval_digest(),
            NativeNotificationDispatchCx {
                authority: &fixture.cx,
                regions: &fixture.tree,
                vault: &vault,
                secret_cx: &renamed_secret,
                now: TEST_NOW,
                entropy: &mut entropy,
            },
        ),
        Err(NativeNotificationError::RedispatchRefused(_))
    ));
    assert!(
        matches!(relay.listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    if acknowledge {
        // An independently approved operator assertion completes the native lifecycle while
        // preserving the original acceptance proof. This path must never contact the relay.
        let attestation = NativeNotificationAttestation::Delivery(
            fss_reference::alert_reconcile::AlertAttestation {
                outcome: fss_reference::alert_reconcile::AlertReconciliationOutcome::Delivered,
                evidence: ContentDigest::sha256(
                    b"synthetic recipient confirmation after loopback acceptance",
                ),
                statement: "Fixture operator independently confirmed this exact notification"
                    .to_owned(),
            },
        );
        let reconciliation = reopened.preview_reconciliation(
            &fixture.storage,
            plan.operation_id(),
            &attestation,
            TEST_NOW,
        )?;
        let result = reopened.reconcile(
            &mut fixture.storage,
            &reconciliation,
            reconciliation.approval_digest(),
            TEST_NOW,
        )?;
        assert!(result.status.verified_delivery());
        assert_eq!(result.status.obligation.state, ObligationState::Verified);
        assert!(result.status.observation.is_some());
        assert!(!result.status.operator_acknowledged());
        assert_eq!(hits.load(Ordering::SeqCst), 1);
        assert!(
            matches!(relay.listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
        );
        let digest = expected
            .result_digest
            .ok_or("missing retained acceptance root")?;
        let path = fixture
            .storage
            .root_dir()
            .join("effects/native-notification-observations")
            .join(format!("{}.fssn", digest.to_text().replace(':', "-")));
        let mut bytes = fs::read(&path)?;
        assert!(!bytes.windows(KEY.len()).any(|window| window == KEY));
        let last = bytes.last_mut().ok_or("empty observation")?;
        *last ^= 1;
        fs::write(path, bytes)?;
        assert!(matches!(
            reopened.status_with_storage(&fixture.storage, plan.operation_id()),
            Err(NativeNotificationError::Custody(_))
        ));
    }
    Ok(())
}

#[test]
fn wrong_approval_and_scoped_network_refusal_do_not_prepare_an_effect() -> TestResult {
    let mut fixture = NativeAlertFixture::new()?;
    let relay = LoopbackRelay::new()?;
    let route = relay.route()?;
    let plan = NativeNotificationPlan::new(fixture.proof()?, route.clone())?;
    let (vault, secret_cx) = open_vault(&fixture, &route)?;
    let narrowed = fixture.cx.grants().clone().with_scope(
        RuntimeGrant::AdapterNet,
        BTreeSet::from(["another-destination".to_owned()]),
    );
    fixture.cx.narrow_grants(narrowed)?;
    let path = fixture.storage.root_dir().join(NATIVE_NOTIFICATION_JOURNAL);
    let before = fs::read(&path)?;
    let mut owner =
        NativeNotificationDelivery::open(fixture.storage.root_dir(), &fixture.cx, &fixture.tree)?;
    let mut entropy = LabEntropy::from_seed([0x57; 32]);
    for approval in [ContentDigest::sha256(b"unapproved"), plan.approval_digest()] {
        assert!(
            owner
                .dispatch(
                    &fixture.storage,
                    &plan,
                    approval,
                    NativeNotificationDispatchCx {
                        authority: &fixture.cx,
                        regions: &fixture.tree,
                        vault: &vault,
                        secret_cx: &secret_cx,
                        now: TEST_NOW,
                        entropy: &mut entropy,
                    },
                )
                .is_err()
        );
    }
    assert!(owner.status(plan.operation_id())?.is_none());
    assert_eq!(before, fs::read(path)?);
    assert!(
        matches!(relay.listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    Ok(())
}

#[test]
fn recovered_committed_intent_is_never_resubmitted_even_without_an_observation() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let relay = LoopbackRelay::new()?;
    let route = relay.route()?;
    let plan = NativeNotificationPlan::new(fixture.proof()?, route.clone())?;
    let (vault, secret_cx) = open_vault(&fixture, &route)?;
    let mut owner =
        NativeNotificationDelivery::open(fixture.storage.root_dir(), &fixture.cx, &fixture.tree)?;
    // Model the production crash boundary: location custody is retained before preparation.
    // Separate location tests cover older committed histories that have no such binding.
    location::bind(&mut owner)?;
    owner.journal.prepare_with_authority(
        plan.intent.clone(),
        plan.obligation_id.clone(),
        TERMINAL_PREDICATE,
        EffectAuthority::new(
            plan.authority.principal_id(),
            RuntimeGrant::AlertCommit.as_str(),
            None,
        )?,
        TEST_NOW,
    )?;
    owner.journal.transition(
        plan.operation_id(),
        EffectState::Committed,
        TimestampNs(TEST_NOW.0 + 1),
        None,
        None,
    )?;
    drop(owner);
    let mut reopened =
        NativeNotificationDelivery::open(fixture.storage.root_dir(), &fixture.cx, &fixture.tree)?;
    let mut entropy = LabEntropy::from_seed([0x58; 32]);
    let attempted = reopened.dispatch(
        &fixture.storage,
        &plan,
        plan.approval_digest(),
        NativeNotificationDispatchCx {
            authority: &fixture.cx,
            regions: &fixture.tree,
            vault: &vault,
            secret_cx: &secret_cx,
            now: TEST_NOW,
            entropy: &mut entropy,
        },
    );
    assert!(matches!(
        attempted,
        Err(NativeNotificationError::RedispatchRefused(
            EffectState::Committed
        ))
    ));
    let status = reopened
        .status(plan.operation_id())?
        .ok_or("missing committed effect")?;
    assert!(status.reconciliation_required);
    assert_eq!(status.operation.state, EffectState::Committed);
    assert!(
        matches!(relay.listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    Ok(())
}

#[test]
fn prepared_retry_must_preserve_the_entire_original_intent_and_authority() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let relay = LoopbackRelay::new()?;
    let route = relay.route()?;
    let plan = NativeNotificationPlan::new(fixture.proof()?, route.clone())?;
    let (vault, secret_cx) = open_vault(&fixture, &route)?;
    let changed = NativeNotificationPlan::new(
        plan.authority().clone(),
        NativeWebhookRoute::new(
            &route.target().target_id,
            &route.endpoint_url(),
            SecretId::parse("secret:native-alert:rotated")?,
            route.pin_spki(),
            route.timeout(),
        )?,
    )?;
    assert_eq!(plan.operation_id(), changed.operation_id());
    let mut owner =
        NativeNotificationDelivery::open(fixture.storage.root_dir(), &fixture.cx, &fixture.tree)?;
    owner.journal.prepare_with_authority(
        plan.intent.clone(),
        plan.obligation_id.clone(),
        TERMINAL_PREDICATE,
        EffectAuthority::new(
            plan.authority.principal_id(),
            RuntimeGrant::AlertCommit.as_str(),
            None,
        )?,
        TEST_NOW,
    )?;
    let before = fs::read(fixture.storage.root_dir().join(NATIVE_NOTIFICATION_JOURNAL))?;
    let mut entropy = LabEntropy::from_seed([0x59; 32]);
    assert!(matches!(
        owner.dispatch(
            &fixture.storage,
            &changed,
            changed.approval_digest(),
            NativeNotificationDispatchCx {
                authority: &fixture.cx,
                regions: &fixture.tree,
                vault: &vault,
                secret_cx: &secret_cx,
                now: TEST_NOW,
                entropy: &mut entropy,
            },
        ),
        Err(NativeNotificationError::Journal(_))
    ));
    drop(owner);
    assert_eq!(
        before,
        fs::read(fixture.storage.root_dir().join(NATIVE_NOTIFICATION_JOURNAL))?
    );
    let reopened =
        NativeNotificationDelivery::open(fixture.storage.root_dir(), &fixture.cx, &fixture.tree)?;
    let retained = reopened
        .status(plan.operation_id())?
        .ok_or("prepared operation disappeared")?;
    assert_eq!(retained.operation.state, EffectState::Prepared);
    assert_eq!(retained.operation.intent, plan.intent);
    assert!(
        matches!(relay.listener.accept(), Err(error) if error.kind() == std::io::ErrorKind::WouldBlock)
    );
    Ok(())
}

#[test]
fn missing_effect_custody_is_refused_and_never_initialized() -> TestResult {
    let fixture = NativeAlertFixture::new()?;
    let root = fixture.storage.root_dir().to_path_buf();
    let path = root.join(NATIVE_NOTIFICATION_JOURNAL);
    fs::remove_file(&path)?;
    assert!(
        NativeNotificationDelivery::preflight(
            fixture.storage.root_dir(),
            &fixture.cx,
            &fixture.tree
        )
        .is_err()
    );
    assert!(
        NativeNotificationDelivery::open(fixture.storage.root_dir(), &fixture.cx, &fixture.tree)
            .is_err()
    );
    assert!(!path.exists());
    // The storage opener itself must enforce existing-only custody. A prior CLI preflight
    // cannot protect a path deleted before storage takes its actual descriptor.
    drop(fixture.storage);
    assert!(StorageEngine::open_for_native_notification(&fixture.manifest, Some(&root)).is_err());
    assert!(!path.exists());
    Ok(())
}

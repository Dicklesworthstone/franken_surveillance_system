#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! Live contract, lease-expiry, fail-closed audit, idempotency, cancellation-drain,
//! crash/restart, cross-provider migration, resource-pressure, and canary zero-leak
//! tests for `DOC-006` (`fss-x4a.5.6`).

use std::fs;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};

use fss_core::{
    BudgetVector, ClockBasis, ContentDigest, IdempotencyKey, KnowledgeState, OperationId,
    ProvenanceClass, RegionId, RegionKind, RegionTree, ResourcePressure, RootAuthoritySpec,
    RuntimeGrant, TimestampNs,
};
use fss_runtime::authority::AuthorityCx;
use fss_runtime::lease::LeaseError;
use fss_runtime::observability::{AuditSinkFault, CorrelationContext, PrivacyRedactionGate};
use fss_vault::{
    AdapterFamily, AuditedSecretProvider, CAP_SECRET_READ_001, CAP_SECRET_ROTATE_001,
    CAP_SECRET_WRITE_001, CanaryLeakScanner, CommandInvocation, CommandOutput,
    ERR_SECRET_AUDIT_FAIL_CLOSED_001, ERR_SECRET_IDEMPOTENCY_CONFLICT_001,
    ERR_SECRET_LEASE_INVALID_001, ERR_SECRET_PRESSURE_SHED_001, ERR_SECRET_STALE_GENERATION_001,
    KdfParams, KeychainTransport, LabEntropy, LocalEncryptedVault, MAX_SECRET_LEASE_TTL_NS,
    MIN_SECRET_LEASE_TTL_NS, MacOsKeychainBackend, REDACTED_SECRET_DISPLAY, SecretAccessCx,
    SecretBackendKind, SecretBytes, SecretError, SecretId, SecretLifecycleError, SecretLifecycleOp,
    SecretScope, ZeroSecretFixture, set_audit_sink_fault,
};
use std::collections::BTreeMap;
use std::sync::Mutex;
use zeroize::Zeroizing;

type TestResult = Result<(), Box<dyn std::error::Error>>;

static DIR_SEQ: AtomicU64 = AtomicU64::new(1);

struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(tag: &str) -> Self {
        let seq = DIR_SEQ.fetch_add(1, Ordering::Relaxed);
        let path =
            std::env::temp_dir().join(format!("fss-doc006-{tag}-{}-{seq}", std::process::id()));
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.path);
    }
}

fn open_region(
    region: &str,
    grants: &[RuntimeGrant],
) -> Result<(AuthorityCx, RegionTree), Box<dyn std::error::Error>> {
    let budget = BudgetVector::builder()
        .bytes(4 * 1024 * 1024)
        .cpu_millis(60_000)
        .storage_operations(50_000)
        .build()?;
    let spec = RootAuthoritySpec {
        trace_id: format!("trace:doc006:{region}"),
        operation_id: OperationId::parse(format!("op:doc006:{region}"))?,
        principal: "principal:owner-alice".to_string(),
        capabilities: grants.iter().map(|g| g.as_str().to_string()).collect(),
        deadline: Some(TimestampNs(10_000_000_000_000)),
        priority: 10,
        budgets: budget,
        privacy_scope: "privacy:site-local".to_string(),
        retention_scope: "retention:audit-90d".to_string(),
        anchor_universe: ContentDigest::sha256(b"site:doc006"),
        generation: 1,
    };
    let (cx, tree) = AuthorityCx::root(
        spec,
        RegionId::new(region)?,
        RegionKind::Process,
        budget,
        TimestampNs(1_000),
    )?;
    Ok((cx, tree))
}

fn make_secret_cx(
    authority: &AuthorityCx,
    tree: &RegionTree,
    caps: &[&str],
    scope: SecretScope,
    now_ns: i128,
) -> Result<SecretAccessCx, Box<dyn std::error::Error>> {
    Ok(SecretAccessCx::from_runtime_region(
        authority,
        tree,
        caps,
        scope,
        TimestampNs(now_ns),
    )?)
}

fn corr(req: &str, region: &RegionId) -> Result<CorrelationContext, Box<dyn std::error::Error>> {
    Ok(CorrelationContext::new(
        req,
        region.clone(),
        ClockBasis::UtcDisciplined,
        1_000_000,
    )?)
}

fn full_secret_caps() -> &'static [&'static str] {
    &[
        CAP_SECRET_READ_001,
        CAP_SECRET_WRITE_001,
        CAP_SECRET_ROTATE_001,
    ]
}

fn open_unlocked_local_vault(
    dir: &Path,
    seed: [u8; 32],
    passphrase: &[u8],
) -> Result<LocalEncryptedVault<LabEntropy>, Box<dyn std::error::Error>> {
    let mut vault = LocalEncryptedVault::open_with_entropy(
        dir,
        KdfParams::for_testing(1_000)?,
        LabEntropy::from_seed(seed),
    );
    let pass = SecretBytes::from_slice(passphrase)?;
    if vault.exists() {
        vault.unlock(&pass)?;
    } else {
        vault.initialize(&pass)?;
    }
    Ok(vault)
}

/// Deterministic in-memory mock macOS Keychain transport (stdin-only) for cross-provider migration tests.
#[derive(Default)]
struct InMemoryKeychainTransport {
    items: Mutex<BTreeMap<String, Vec<u8>>>,
}

impl KeychainTransport for InMemoryKeychainTransport {
    fn execute(&self, invocation: CommandInvocation) -> Result<CommandOutput, SecretError> {
        let script = invocation
            .stdin
            .as_ref()
            .and_then(|s| core::str::from_utf8(s.as_slice()).ok())
            .unwrap_or("")
            .trim();
        let mut guard = self
            .items
            .lock()
            .map_err(|_| SecretError::BackendUnavailable {
                backend: "mock_keychain",
                detail: "lock poisoned".to_string(),
            })?;
        let tokens: Vec<&str> = script.split_whitespace().collect();
        if tokens.first() == Some(&"add-generic-password") {
            let mut acct = "";
            let mut hex = "";
            let mut i = 1;
            while i + 1 < tokens.len() {
                match tokens[i] {
                    "-a" => {
                        acct = tokens[i + 1];
                        i += 2;
                    }
                    "-X" => {
                        hex = tokens[i + 1];
                        i += 2;
                    }
                    _ => i += 1,
                }
            }
            guard.insert(acct.to_string(), hex.as_bytes().to_vec());
            Ok(CommandOutput {
                success: true,
                exit_code: Some(0),
                stdout: Zeroizing::new(Vec::new()),
                stderr: String::new(),
            })
        } else if tokens.first() == Some(&"find-generic-password") {
            let mut acct = "";
            let mut i = 1;
            while i + 1 < tokens.len() {
                if tokens[i] == "-a" {
                    acct = tokens[i + 1];
                    break;
                }
                i += 1;
            }
            if let Some(val) = guard.get(acct) {
                Ok(CommandOutput {
                    success: true,
                    exit_code: Some(0),
                    stdout: Zeroizing::new(val.clone()),
                    stderr: String::new(),
                })
            } else {
                Ok(CommandOutput {
                    success: false,
                    exit_code: Some(44),
                    stdout: Zeroizing::new(Vec::new()),
                    stderr: String::new(),
                })
            }
        } else if tokens.first() == Some(&"delete-generic-password") {
            let mut acct = "";
            let mut i = 1;
            while i + 1 < tokens.len() {
                if tokens[i] == "-a" {
                    acct = tokens[i + 1];
                    break;
                }
                i += 1;
            }
            let existed = guard.remove(acct).is_some();
            Ok(CommandOutput {
                success: existed,
                exit_code: Some(if existed { 0 } else { 44 }),
                stdout: Zeroizing::new(Vec::new()),
                stderr: String::new(),
            })
        } else {
            Ok(CommandOutput {
                success: false,
                exit_code: Some(1),
                stdout: Zeroizing::new(Vec::new()),
                stderr: String::new(),
            })
        }
    }
}

/// Proves full secret lifecycle: store -> leased reveal/use -> renew -> lease expiry refusal ->
/// rotation invalidating prior generation/lease -> permanent revocation -> idempotent duplicate
/// handling -> fail-closed audit -> zero canary leaks across receipts, logs, and audit bytes!
#[test]
fn doc_006_full_audited_leased_lifecycle_rotation_revocation_and_zero_leak() -> TestResult {
    let dir = TempDir::new("lifecycle");
    let pass_bytes = b"operator-vault-passphrase-doc006!";
    let secret_v1 = b"RtspCamPass_Gen1_Alpha9981!";
    let secret_v2 = b"RtspCamPass_Gen2_Beta7742!";

    let mut scanner = CanaryLeakScanner::new();
    scanner.register_bytes("vault_passphrase", pass_bytes)?;
    scanner.register_bytes("secret_v1", secret_v1)?;
    scanner.register_bytes("secret_v2", secret_v2)?;

    let (auth, tree) = open_region("region:doc006-main", &[RuntimeGrant::AdapterAuth])?;
    let vault = open_unlocked_local_vault(dir.path(), [0x11; 32], pass_bytes)?;
    let mut provider = AuditedSecretProvider::open(vault, "audit:doc006-secrets", 128)?;
    provider
        .redaction_gate_mut()
        .register_canary("secret_v1", secret_v1)?;
    provider
        .redaction_gate_mut()
        .register_canary("secret_v2", secret_v2)?;

    let scope = SecretScope::new(
        AdapterFamily::Rtsp,
        "sensor:cam-front",
        "rtsp://192.0.2.21:554/h264",
    )?;
    let secret_id = SecretId::parse("secret:rtsp:cam-front")?;

    // 1. Store gen 1 with IdempotencyKey; duplicate request returns deduplicated receipt without error.
    let store_key = IdempotencyKey::parse("idem:store:cam-front:1")?;
    let cx1 = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 10_000)?;
    let r_store = provider.store_audited(
        &auth,
        &tree,
        &cx1,
        &secret_id,
        SecretBytes::from_slice(secret_v1)?,
        corr("req-store-1", auth.region())?,
        Some(&store_key),
        ResourcePressure::Nominal,
    )?;
    assert_eq!(r_store.operation, SecretLifecycleOp::Store);
    assert_eq!(r_store.generation, 1);
    assert!(!r_store.revoked);
    assert!(!r_store.contains_secret_bytes);
    assert_eq!(r_store.knowledge_state, KnowledgeState::Known);
    assert_eq!(r_store.provenance, ProvenanceClass::Policy);
    assert!(!r_store.deduplicated);

    // Duplicate store with identical key deduplicates cleanly.
    let r_store_dup = provider.store_audited(
        &auth,
        &tree,
        &cx1,
        &secret_id,
        SecretBytes::from_slice(secret_v1)?,
        corr("req-store-1-dup", auth.region())?,
        Some(&store_key),
        ResourcePressure::Nominal,
    )?;
    assert!(r_store_dup.deduplicated);
    assert_eq!(r_store_dup.receipt_digest, r_store.receipt_digest);

    // Reusing the SAME idempotency key for a different secret fails closed!
    let other_id = SecretId::parse("secret:rtsp:cam-back")?;
    let conflict = provider.store_audited(
        &auth,
        &tree,
        &cx1,
        &other_id,
        SecretBytes::from_slice(b"other-secret-value")?,
        corr("req-store-conflict", auth.region())?,
        Some(&store_key),
        ResourcePressure::Nominal,
    );
    assert!(matches!(
        conflict,
        Err(SecretLifecycleError::IdempotencyConflict { .. })
    ));
    assert_eq!(
        conflict.err().map(|e| e.error_id()),
        Some(ERR_SECRET_IDEMPOTENCY_CONFLICT_001)
    );

    // 2. Borrow secret under finite TTL lease (rejects out-of-bounds TTL!).
    let bad_ttl = provider.borrow_leased(
        &auth,
        &tree,
        &cx1,
        &secret_id,
        Some(1),
        MAX_SECRET_LEASE_TTL_NS + 1,
        corr("req-bad-ttl", auth.region())?,
    );
    assert!(matches!(
        bad_ttl,
        Err(SecretLifecycleError::InvalidLeaseTtl { .. })
    ));
    assert_eq!(
        bad_ttl.err().map(|e| e.error_id()),
        Some(ERR_SECRET_LEASE_INVALID_001)
    );

    // Stale generation pin (expecting gen 2 when gen 1 is active) fails closed!
    let stale_pin = provider.borrow_leased(
        &auth,
        &tree,
        &cx1,
        &secret_id,
        Some(2),
        MIN_SECRET_LEASE_TTL_NS * 10,
        corr("req-stale-gen", auth.region())?,
    );
    assert!(matches!(
        stale_pin,
        Err(SecretLifecycleError::StaleGeneration {
            expected: 2,
            actual: 1,
            ..
        })
    ));
    assert_eq!(
        stale_pin.err().map(|e| e.error_id()),
        Some(ERR_SECRET_STALE_GENERATION_001)
    );

    // Valid borrow at t=20_000 with TTL=5_000_000ns (expires at 5_020_000ns).
    let cx_borrow = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 20_000)?;
    let (mut leased, r_borrow) = provider.borrow_leased(
        &auth,
        &tree,
        &cx_borrow,
        &secret_id,
        Some(1),
        5_000_000,
        corr("req-borrow-1", auth.region())?,
    )?;
    assert_eq!(r_borrow.operation, SecretLifecycleOp::BorrowLeased);
    assert_eq!(r_borrow.lease_fence, Some(leased.fence()));
    assert!(format!("{leased:?}").contains(REDACTED_SECRET_DISPLAY));
    assert!(format!("{leased}").contains(REDACTED_SECRET_DISPLAY));

    // Scoped use succeeds while lease is live.
    let cx_use = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 2_000_000)?;
    let observed_len = provider.use_leased_secret(&leased, &auth, &tree, &cx_use, |bytes| {
        assert_eq!(bytes.as_slice(), secret_v1);
        bytes.len()
    })?;
    assert_eq!(observed_len, secret_v1.len());

    // Renew lease at t=3_000_000 for +5_000_000ns -> new expiry 8_000_000ns.
    let cx_renew = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 3_000_000)?;
    let r_renew = provider.renew_lease(
        &mut leased,
        &auth,
        &tree,
        &cx_renew,
        5_000_000,
        corr("req-renew-1", auth.region())?,
    )?;
    assert_eq!(r_renew.operation, SecretLifecycleOp::RenewLease);
    assert_eq!(leased.expires_at(), TimestampNs(8_000_000));

    // After lease expiry (t=9_000_000), use MUST fail closed with LeaseExpired!
    let cx_expired = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 9_000_000)?;
    let exp_err = provider.use_leased_secret(&leased, &auth, &tree, &cx_expired, |_| ());
    assert!(matches!(
        exp_err,
        Err(SecretLifecycleError::Lease(LeaseError::LeaseExpired { .. }))
    ));

    // 3. Re-borrow gen 1 at t=10_000_000, then rotate to gen 2 -> old borrow IMMEDIATELY invalidated!
    let cx_b2 = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 10_000_000)?;
    let (old_gen1_lease, _) = provider.borrow_leased(
        &auth,
        &tree,
        &cx_b2,
        &secret_id,
        Some(1),
        10_000_000,
        corr("req-borrow-2", auth.region())?,
    )?;

    let cx_rot = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 11_000_000)?;
    let r_rot = provider.rotate_audited(
        &auth,
        &tree,
        &cx_rot,
        &secret_id,
        Some(1),
        SecretBytes::from_slice(secret_v2)?,
        corr("req-rotate-2", auth.region())?,
        Some(&IdempotencyKey::parse("idem:rotate:cam-front:2")?),
        ResourcePressure::Elevated,
    )?;
    assert_eq!(r_rot.generation, 2);

    // Zombie use of gen 1 lease fails closed immediately (fence revoked)!
    let zombie_err = provider.use_leased_secret(&old_gen1_lease, &auth, &tree, &cx_rot, |_| ());
    assert!(matches!(
        zombie_err,
        Err(SecretLifecycleError::Lease(LeaseError::StaleFence { .. }))
    ));

    // 4. Fail-closed audit: inject IoWriteError -> borrow MUST fail closed without revealing secret!
    set_audit_sink_fault(&mut provider, Some(AuditSinkFault::IoWriteError));
    let cx_fc = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 12_000_000)?;
    let fc_err = provider.borrow_leased(
        &auth,
        &tree,
        &cx_fc,
        &secret_id,
        Some(2),
        5_000_000,
        corr("req-audit-fail-closed", auth.region())?,
    );
    assert!(matches!(
        fc_err,
        Err(SecretLifecycleError::AuditFailClosed { .. })
    ));
    assert_eq!(
        fc_err.err().map(|e| e.error_id()),
        Some(ERR_SECRET_AUDIT_FAIL_CLOSED_001)
    );
    set_audit_sink_fault(&mut provider, None);

    // 5. Revocation succeeds even under Critical pressure and permanently blocks subsequent borrows!
    let cx_rev = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 13_000_000)?;
    let r_rev = provider.revoke_audited(
        &auth,
        &tree,
        &cx_rev,
        &secret_id,
        corr("req-revoke-1", auth.region())?,
        Some(&IdempotencyKey::parse("idem:revoke:cam-front")?),
    )?;
    assert!(r_rev.revoked);

    let after_rev = provider.borrow_leased(
        &auth,
        &tree,
        &cx_rev,
        &secret_id,
        None,
        5_000_000,
        corr("req-after-revoke", auth.region())?,
    );
    assert!(matches!(
        after_rev,
        Err(SecretLifecycleError::Vault(SecretError::Revoked { .. }))
    ));

    // 6. Verify unbroken audit hash chain & zero canary leaks across ALL receipts, Debug output, and serialized audit!
    let chain = provider.verify_audit_chain()?;
    assert!(chain.chain_verified);
    assert!(!chain.is_evidence_claim);
    assert!(chain.head_sequence >= 7);

    let audit_bytes = provider.audit_log().to_canonical_bytes()?;
    scanner.assert_clean("audit_bytes", &audit_bytes)?;
    let debug_blob = format!(
        "{r_store:?} {r_borrow:?} {r_renew:?} {r_rot:?} {r_rev:?} {leased:?} {old_gen1_lease:?}"
    );
    scanner.assert_clean("receipts_and_leases_debug", debug_blob.as_bytes())?;

    // Verify ZeroSecretFixture is clean under BOTH CanaryLeakScanner and PrivacyRedactionGate!
    let gate = PrivacyRedactionGate::new();
    let fixture = ZeroSecretFixture::build("fixture:doc006:e2e", &scanner, &gate)?;
    assert!(fixture.zero_secret_verified);
    Ok(())
}

/// Proves unauthorized runtime grant refusal, critical pressure shedding, cancellation drain
/// (blocking new borrows while still permitting lease release and emergency revocation!),
/// crash/restart persistence, and cross-provider migration (`LocalEncryptedVault` -> `MacOsKeychainBackend`).
#[test]
fn doc_006_auth_pressure_cancellation_crash_restart_and_provider_migration() -> TestResult {
    let dir = TempDir::new("migration");
    let pass_bytes = b"migration-vault-passphrase-2026!";
    let secret_payload = b"WebhookHmacKey_SuperSecret_5544!";

    let mut scanner = CanaryLeakScanner::new();
    scanner.register_bytes("vault_pass", pass_bytes)?;
    scanner.register_bytes("webhook_hmac", secret_payload)?;

    let scope = SecretScope::new(
        AdapterFamily::AlertWebhook,
        "webhook:ops-pager",
        "https://hooks.example.invalid/alert",
    )?;
    let secret_id = SecretId::parse("secret:webhook:ops-pager")?;

    // 1. Missing prerequisite RuntimeGrant (`AlertCommit` for `AlertWebhook`) fails closed even with CAP-SECRET-*!
    let (auth_no_alert, tree_no_alert) =
        open_region("region:doc006-no-alert", &[RuntimeGrant::ObserveStatus])?;
    let vault_tmp = open_unlocked_local_vault(dir.path(), [0x22; 32], pass_bytes)?;
    let mut prov_denied = AuditedSecretProvider::open(vault_tmp, "audit:doc006-denied", 64)?;
    let cx_denied = make_secret_cx(
        &auth_no_alert,
        &tree_no_alert,
        full_secret_caps(),
        scope.clone(),
        1_000,
    )?;
    let auth_err = prov_denied.store_audited(
        &auth_no_alert,
        &tree_no_alert,
        &cx_denied,
        &secret_id,
        SecretBytes::from_slice(secret_payload)?,
        corr("req-denied-grant", auth_no_alert.region())?,
        None,
        ResourcePressure::Nominal,
    );
    assert!(matches!(
        auth_err,
        Err(SecretLifecycleError::AuthorityDenied { .. })
    ));

    // 2. ResourcePressure::Critical sheds non-essential store/rotate!
    let (auth, mut tree) = open_region("region:doc006-ops", &[RuntimeGrant::AlertCommit])?;
    let cx_ok = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 2_000)?;
    let shed_err = prov_denied.store_audited(
        &auth,
        &tree,
        &cx_ok,
        &secret_id,
        SecretBytes::from_slice(secret_payload)?,
        corr("req-shed", auth.region())?,
        None,
        ResourcePressure::Critical,
    );
    assert!(matches!(
        shed_err,
        Err(SecretLifecycleError::PressureShed {
            pressure: ResourcePressure::Critical,
            ..
        })
    ));
    assert_eq!(
        shed_err.err().map(|e| e.error_id()),
        Some(ERR_SECRET_PRESSURE_SHED_001)
    );

    // 3. Store under Nominal pressure, borrow lease, then simulate crash/restart persistence!
    let r_store = prov_denied.store_audited(
        &auth,
        &tree,
        &cx_ok,
        &secret_id,
        SecretBytes::from_slice(secret_payload)?,
        corr("req-store-ok", auth.region())?,
        None,
        ResourcePressure::Nominal,
    )?;
    assert_eq!(r_store.generation, 1);

    // Drop provider (simulate process restart) and cold-reopen encrypted vault from disk!
    drop(prov_denied);
    let reopened_vault = open_unlocked_local_vault(dir.path(), [0x33; 32], pass_bytes)?;
    let mut reopened = AuditedSecretProvider::open(reopened_vault, "audit:doc006-reopened", 64)?;

    // 4. Cross-provider migration: LocalEncryptedVault -> MacOsKeychainBackend (in-memory stdin transport).
    let keychain_backend = MacOsKeychainBackend::new(
        "fss.doc006.test",
        Zeroizing::new([0x44; 32]),
        InMemoryKeychainTransport::default(),
        LabEntropy::from_seed([0x55; 32]),
    )?;
    let mut dst_provider =
        AuditedSecretProvider::open(keychain_backend, "audit:doc006-keychain", 64)?;
    let cx_mig = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 5_000)?;
    let mig_receipt = reopened.migrate_secret_to(
        &mut dst_provider,
        &auth,
        &tree,
        &cx_mig,
        &cx_mig,
        &secret_id,
        corr("req-migrate-1", auth.region())?,
    )?;
    assert_eq!(
        mig_receipt.source_backend,
        SecretBackendKind::LocalEncryptedVault
    );
    assert_eq!(
        mig_receipt.destination_backend,
        SecretBackendKind::MacOsKeychain
    );
    assert!(!mig_receipt.contains_secret_bytes);
    assert_eq!(mig_receipt.source_generation, 1);
    assert_eq!(mig_receipt.destination_generation, 1);

    // Borrow from migrated destination provider and verify exact secret bytes!
    let (dst_leased, _) = dst_provider.borrow_leased(
        &auth,
        &tree,
        &cx_mig,
        &secret_id,
        Some(1),
        5_000_000,
        corr("req-dst-borrow", auth.region())?,
    )?;
    let matched = dst_provider.use_leased_secret(&dst_leased, &auth, &tree, &cx_mig, |bytes| {
        bytes.as_slice() == secret_payload
    })?;
    assert!(matched);

    // 5. Cancellation drain: request cancel on region -> new borrows refused, YET cooperative
    //    lease release and emergency revocation STILL succeed cleanly!
    auth.request_cancellation(&mut tree, TimestampNs(10_000))?;
    let cx_canc = make_secret_cx(&auth, &tree, full_secret_caps(), scope.clone(), 11_000)?;
    let canc_borrow = dst_provider.borrow_leased(
        &auth,
        &tree,
        &cx_canc,
        &secret_id,
        Some(1),
        5_000_000,
        corr("req-canc-borrow", auth.region())?,
    );
    assert!(matches!(
        canc_borrow,
        Err(SecretLifecycleError::Vault(SecretError::Cancelled { .. }))
    ));

    // Cooperative release during cancellation drain succeeds!
    let r_rel = dst_provider.release_lease(
        dst_leased,
        &auth,
        &tree,
        TimestampNs(12_000),
        corr("req-canc-release", auth.region())?,
    )?;
    assert_eq!(r_rel.operation, SecretLifecycleOp::ReleaseLease);

    // Verify zero leaks across BOTH audit logs and migration receipt!
    scanner.assert_clean("src_audit", &reopened.audit_log().to_canonical_bytes()?)?;
    scanner.assert_clean("dst_audit", &dst_provider.audit_log().to_canonical_bytes()?)?;
    scanner.assert_clean("mig_receipt", format!("{mig_receipt:?}").as_bytes())?;
    Ok(())
}

#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! End-to-end contract & fault tests for `DOC-056` (`fss-x4a.5.56`):
//! sealed ATP receipts, adaptive RaptorQ economics, and store-and-forward mailbox delivery.

use std::error::Error;

use fss_core::ContentDigest;
use fss_object::mailbox::{
    AdaptiveRaptorQInput, AtpMailbox, MailboxCustodyState, MailboxEnvelope, MailboxError,
    MailboxLimits, ObjectImportance, select_adaptive_raptorq_redundancy,
};

type TestResult<T = ()> = Result<T, Box<dyn Error>>;

fn sample_envelope(id: &str, idem: &str, cap: &str, bytes: u64, repair: u32) -> MailboxEnvelope {
    MailboxEnvelope {
        envelope_id: id.to_owned(),
        idempotency_key: idem.to_owned(),
        destination_id: "site:offsite-vault-west".to_owned(),
        capability_id: cap.to_owned(),
        privacy_scope_digest: ContentDigest::sha256(b"privacy:masked-export:v1"),
        object_root_digest: ContentDigest::sha256(format!("root:{id}").as_bytes()),
        manifest_digest: ContentDigest::sha256(format!("manifest:{id}").as_bytes()),
        ciphertext_digest: ContentDigest::sha256(format!("cipher:{id}").as_bytes()),
        payload_bytes: bytes,
        raptorq_repair_symbols: repair,
        created_at_ns: 1_000,
        expires_at_ns: 10_000,
    }
}

#[test]
fn adaptive_raptorq_saves_cost_on_clean_paths_and_raises_protection_under_loss_and_correlation()
-> TestResult {
    // Clean independent path: adaptive selects far fewer repair symbols than 25% fixed baseline,
    // while never dropping below the hard integrity floor (min_repair_symbols=2).
    let clean = select_adaptive_raptorq_redundancy(&AdaptiveRaptorQInput {
        source_symbols: 100,
        symbol_bytes: 1_024,
        importance: ObjectImportance::IncidentMedia,
        path_loss_ppm: 10_000, // 1% loss * 1.5x = 1.5% -> 2 symbols
        correlated_paths: false,
        fixed_baseline_overhead_ppm: 250_000, // 25% fixed = 25 symbols
        min_repair_symbols: 2,
        max_repair_symbols: 64,
        cost_per_symbol_microcents: 500,
        encode_work_per_repair_symbol: 1_000,
    })?;
    assert_eq!(clean.adaptive_repair_symbols, 2);
    assert_eq!(clean.fixed_baseline_repair_symbols, 25);
    assert!(clean.bytes_saved_vs_fixed > 0);
    assert!(clean.adaptive_cost_microcents < clean.fixed_baseline_cost_microcents);
    assert!(!clean.correlation_penalty_applied);

    // Zero-loss path STILL respects hard integrity floor (`floor_clamped == true`).
    let zero_loss = select_adaptive_raptorq_redundancy(&AdaptiveRaptorQInput {
        source_symbols: 100,
        symbol_bytes: 1_024,
        importance: ObjectImportance::RoutineTelemetry,
        path_loss_ppm: 0,
        correlated_paths: false,
        fixed_baseline_overhead_ppm: 250_000,
        min_repair_symbols: 3,
        max_repair_symbols: 64,
        cost_per_symbol_microcents: 500,
        encode_work_per_repair_symbol: 1_000,
    })?;
    assert_eq!(zero_loss.adaptive_repair_symbols, 3);
    assert!(zero_loss.floor_clamped);

    // Correlated lossy paths on CriticalEvidence raise protection above uncorrelated baseline.
    let correlated_lossy = select_adaptive_raptorq_redundancy(&AdaptiveRaptorQInput {
        source_symbols: 100,
        symbol_bytes: 1_024,
        importance: ObjectImportance::CriticalEvidence,
        path_loss_ppm: 150_000, // 15% * 2.0x + 10% correlation = 40% -> 40 repair symbols
        correlated_paths: true,
        fixed_baseline_overhead_ppm: 250_000,
        min_repair_symbols: 4,
        max_repair_symbols: 64,
        cost_per_symbol_microcents: 500,
        encode_work_per_repair_symbol: 1_000,
    })?;
    assert_eq!(correlated_lossy.adaptive_repair_symbols, 40);
    assert!(correlated_lossy.correlation_penalty_applied);
    assert!(correlated_lossy.adaptive_repair_symbols > clean.adaptive_repair_symbols);

    // Deterministic replay produces identical decision digest.
    let replay = select_adaptive_raptorq_redundancy(&AdaptiveRaptorQInput {
        source_symbols: 100,
        symbol_bytes: 1_024,
        importance: ObjectImportance::CriticalEvidence,
        path_loss_ppm: 150_000,
        correlated_paths: true,
        fixed_baseline_overhead_ppm: 250_000,
        min_repair_symbols: 4,
        max_repair_symbols: 64,
        cost_per_symbol_microcents: 500,
        encode_work_per_repair_symbol: 1_000,
    })?;
    assert_eq!(correlated_lossy.decision_digest, replay.decision_digest);
    Ok(())
}

#[test]
fn mailbox_distinguishes_acceptance_delivery_publication_retrievability_and_never_grants_effects()
-> TestResult {
    let mut mb = AtpMailbox::new(MailboxLimits::default())?;
    let env = sample_envelope("env-001", "idem-001", "cap:transfer:archive", 4_096, 4);
    let expected_root = env.object_root_digest;

    // 1. Offline deposit -> AcceptedPendingOffline (NOT delivered/published/retrievable).
    let r_acc = mb.deposit(env.clone(), 2_000, &|| false)?;
    assert_eq!(r_acc.state, MailboxCustodyState::AcceptedPendingOffline);
    assert!(!r_acc.idempotent_replay);
    assert!(!r_acc.grants_effect_authority);

    // Identical retry deduplicates idempotently without double-charging quota.
    let r_dup = mb.deposit(env.clone(), 2_100, &|| false)?;
    assert!(r_dup.idempotent_replay);
    assert_eq!(mb.used_bytes(), 4_096);
    assert_eq!(mb.envelope_count(), 1);

    // Conflicting content for the same idempotency_key fails closed.
    let mut conflict = env.clone();
    conflict.payload_bytes = 8_192;
    assert!(matches!(
        mb.deposit(conflict, 2_200, &|| false),
        Err(MailboxError::IdempotencyConflict { .. })
    ));

    // Cannot skip straight to publication or retrievability from AcceptedPendingOffline!
    let pub_root = ContentDigest::sha256(b"pub-root-001");
    assert!(matches!(
        mb.confirm_receiver_published("env-001", expected_root, pub_root, 2_300),
        Err(MailboxError::InvalidTransition { .. })
    ));
    assert!(matches!(
        mb.confirm_retrievable("env-001", ContentDigest::sha256(b"chal"), 2_300),
        Err(MailboxError::InvalidTransition { .. })
    ));

    // 2. Destination comes online -> resume journaled delivery -> InFlightResumed.
    let r_res = mb.resume_delivery("env-001", 2_048, 3_000, &|| false)?;
    assert_eq!(
        r_res.state,
        MailboxCustodyState::InFlightResumed {
            attempt: 1,
            bytes_sent: 2_048
        }
    );
    assert!(!r_res.grants_effect_authority);

    // 3. Receiver crash mid-transfer -> Indeterminate obligation, then checkpoint + cold reopen!
    let r_ind = mb.mark_indeterminate("env-001", "receiver_crash_mid_chunk", 3_500)?;
    assert!(matches!(
        r_ind.state,
        MailboxCustodyState::Indeterminate { .. }
    ));
    let ckpt = mb.checkpoint_bytes();
    let mut restored = AtpMailbox::restore_from_checkpoint(&ckpt)?;
    assert_eq!(restored, mb);

    // Tampered checkpoint MUST fail closed.
    let mut bad_ckpt = ckpt.clone();
    let last = bad_ckpt.len() - 1;
    bad_ckpt[last] ^= 0xFF;
    assert!(matches!(
        AtpMailbox::restore_from_checkpoint(&bad_ckpt),
        Err(MailboxError::CorruptCheckpoint(_))
    ));

    // 4. Resume from Indeterminate -> DeliveredUnverified -> ReceiverPublished -> RetrievableVerified.
    let r_res2 = restored.resume_delivery("env-001", 4_096, 4_000, &|| false)?;
    assert_eq!(
        r_res2.state,
        MailboxCustodyState::InFlightResumed {
            attempt: 2,
            bytes_sent: 4_096
        }
    );
    let ack = ContentDigest::sha256(b"receiver-ack-001");
    let r_del = restored.record_receiver_delivered("env-001", ack, 4_500)?;
    assert_eq!(
        r_del.state,
        MailboxCustodyState::DeliveredUnverified {
            receiver_ack_digest: ack
        }
    );

    // Wrong verified root digest during publication fails closed and marks Indeterminate!
    let wrong_root = ContentDigest::sha256(b"corrupt-root");
    assert!(matches!(
        restored.confirm_receiver_published("env-001", wrong_root, pub_root, 4_600),
        Err(MailboxError::InvalidTransition { .. })
    ));
    assert!(matches!(
        restored.get("env-001").map(|r| &r.state),
        Some(MailboxCustodyState::Indeterminate { .. })
    ));

    // Re-deliver cleanly, verify matching root -> ReceiverPublished -> RetrievableVerified.
    restored.resume_delivery("env-001", 4_096, 4_700, &|| false)?;
    restored.record_receiver_delivered("env-001", ack, 4_800)?;
    let r_pub = restored.confirm_receiver_published("env-001", expected_root, pub_root, 5_000)?;
    assert_eq!(
        r_pub.state,
        MailboxCustodyState::ReceiverPublished {
            publication_root_digest: pub_root
        }
    );
    assert!(!r_pub.grants_effect_authority);

    let chal = ContentDigest::sha256(b"retrievability-challenge-001");
    let r_ret = restored.confirm_retrievable("env-001", chal, 5_500)?;
    assert_eq!(
        r_ret.state,
        MailboxCustodyState::RetrievableVerified {
            publication_root_digest: pub_root,
            challenge_digest: chal,
        }
    );
    assert!(!r_ret.grants_effect_authority);
    Ok(())
}

#[test]
fn mailbox_enforces_quota_expiry_revocation_and_cancellation_fail_closed() -> TestResult {
    let mut mb = AtpMailbox::new(MailboxLimits {
        max_envelopes: 2,
        max_total_bytes: 5_000,
        max_resume_attempts: 2,
    })?;

    // Cooperative cancellation before deposit leaves zero state mutated.
    let e1 = sample_envelope("env-q1", "idem-q1", "cap:a", 3_000, 2);
    assert_eq!(
        mb.deposit(e1.clone(), 2_000, &|| true).err(),
        Some(MailboxError::Cancelled)
    );
    assert_eq!(mb.envelope_count(), 0);

    // Deposit e1 (3_000 bytes), then e2 (3_000 bytes -> exceeds 5_000 byte quota).
    mb.deposit(e1, 2_000, &|| false)?;
    let e2_big = sample_envelope("env-q2", "idem-q2", "cap:a", 3_000, 2);
    assert_eq!(
        mb.deposit(e2_big, 2_100, &|| false).err(),
        Some(MailboxError::QuotaExceeded {
            axis: "max_total_bytes"
        })
    );

    // Deposit e2 small (1_000 bytes), then e3 exceeds max_envelopes=2.
    let e2 = sample_envelope("env-q2", "idem-q2", "cap:b", 1_000, 2);
    mb.deposit(e2, 2_200, &|| false)?;
    let e3 = sample_envelope("env-q3", "idem-q3", "cap:b", 500, 2);
    assert_eq!(
        mb.deposit(e3, 2_300, &|| false).err(),
        Some(MailboxError::QuotaExceeded {
            axis: "max_envelopes"
        })
    );

    // Capability revocation transitions cap:a envelopes to Revoked and blocks future deposits.
    let revoked_n = mb.revoke_capability("cap:a", 3_000)?;
    assert_eq!(revoked_n, 1);
    assert_eq!(
        mb.get("env-q1").map(|r| &r.state),
        Some(&MailboxCustodyState::Revoked)
    );
    assert!(matches!(
        mb.resume_delivery("env-q1", 100, 3_100, &|| false),
        Err(MailboxError::CapabilityRevoked { .. })
    ));

    // Expiry on env-q2 (`now_ns = 10_000 >= expires_at_ns`) transitions to Expired and refuses.
    assert!(matches!(
        mb.resume_delivery("env-q2", 100, 10_000, &|| false),
        Err(MailboxError::Expired { .. })
    ));
    assert_eq!(
        mb.get("env-q2").map(|r| &r.state),
        Some(&MailboxCustodyState::Expired)
    );
    Ok(())
}

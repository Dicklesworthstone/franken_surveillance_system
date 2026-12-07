#![forbid(unsafe_code)]
//! Protocol regressions exercise real scoped authority and an injected fault store.

mod multipart_support;

use fss_core::{
    BudgetVector, ContentDigest, OperationId, RegionId, RegionKind, RegionTree, TimestampNs,
};
use fss_object::multipart::{
    MultipartError, MultipartPhase, MultipartSession, ProviderUploadState, Reconciliation,
    TransportOperation, UploadId, UploadIo,
};
use fss_object::planner::{ChunkPlan, ChunkPolicy, MIN_PART_SIZE, plan_chunks};
use fss_runtime::authority::AuthorityCx;
use multipart_support::{MemoryTransport, RESOURCE, Test, budget, property, spec};

struct Owner {
    _root: AuthorityCx,
    _property: AuthorityCx,
    child: AuthorityCx,
    tree: RegionTree,
}
impl Owner {
    fn new(deadline: Option<TimestampNs>) -> Result<Self, Box<dyn std::error::Error>> {
        Self::with_allowance(deadline, budget())
    }
    fn with_allowance(
        deadline: Option<TimestampNs>,
        allowance: BudgetVector,
    ) -> Result<Self, Box<dyn std::error::Error>> {
        let (root, mut property, mut tree) = property()?;
        let mut child_spec = spec("operation:multipart", allowance)?;
        child_spec.deadline = deadline;
        let child = property.scope_down(
            &mut tree,
            RegionId::new("region:store")?,
            RegionKind::ObjectStore,
            allowance,
            child_spec,
            TimestampNs(0),
        )?;
        Ok(Self {
            _root: root,
            _property: property,
            child,
            tree,
        })
    }
    fn io(&mut self, now: i128) -> UploadIo<'_> {
        UploadIo {
            authority: &mut self.child,
            tree: &self.tree,
            now: TimestampNs(now),
        }
    }
}
fn plan() -> Result<ChunkPlan, Box<dyn std::error::Error>> {
    Ok(plan_chunks(
        3,
        ChunkPolicy {
            part_size: MIN_PART_SIZE,
        },
    )?)
}
fn root() -> ContentDigest {
    ContentDigest::sha256(b"root")
}
fn prepare<'a>(
    transport: &'a mut MemoryTransport,
    plan: &ChunkPlan,
) -> Result<MultipartSession<'a, MemoryTransport>, Box<dyn std::error::Error>> {
    Ok(MultipartSession::prepare(
        transport,
        plan,
        root(),
        OperationId::parse("operation:multipart")?,
        RESOURCE,
        TimestampNs(0),
    )?)
}
fn emit(property: &str, cases: usize) {
    println!(
        "{{\"family\":\"FSS-130\",\"property\":\"{property}\",\"cases\":{cases},\"verdict\":\"pass\"}}"
    );
}

#[test]
fn opaque_etag_is_independent_of_verified_part_digest() -> Test {
    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    assert!(
        store.borrow().calls.is_empty(),
        "preparation has no external effect"
    );
    session.start(owner.io(1))?;
    let part = session.upload_part(owner.io(2), &plan, 0, b"abc")?;
    assert_ne!(part.etag.0, part.content_digest.to_text());
    assert_eq!(part.content_digest, ContentDigest::sha256(b"abc"));
    let receipt = session.complete(owner.io(3), &plan, root())?;
    assert_eq!(receipt.parts, vec![part]);
    assert_eq!(receipt.intent_digest, session.intent().digest());
    assert_eq!(receipt, session.complete(owner.io(4), &plan, root())?);
    assert_eq!(
        store.borrow().calls.len(),
        3,
        "terminal replay performs no duplicate I/O"
    );
    assert!(matches!(
        session.upload_part(owner.io(4), &plan, 0, b"abc"),
        Err(MultipartError::WrongState { .. })
    ));
    emit("opaque-etag-root-last", 5);
    Ok(())
}

#[test]
fn same_length_replay_conflict_is_checked_without_duplicate_traffic() -> Test {
    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    session.start(owner.io(1))?;
    let first = session.upload_part(owner.io(2), &plan, 0, b"abc")?;
    assert_eq!(session.upload_part(owner.io(3), &plan, 0, b"abc")?, first);
    assert!(matches!(
        session.upload_part(owner.io(3), &plan, 0, b"abd"),
        Err(MultipartError::PartConflict { index: 0 })
    ));
    assert!(matches!(
        session.upload_part(owner.io(3), &plan, 0, b"ab"),
        Err(MultipartError::PartConflict { index: 0 })
    ));
    assert!(matches!(
        session.upload_part(owner.io(3), &plan, u64::MAX, b"abc"),
        Err(MultipartError::UnknownPart { .. })
    ));
    assert_eq!(session.confirmed_parts(), 1);
    assert_eq!(store.borrow().calls.len(), 2);
    emit("idempotent-replay-conflict", 5);
    Ok(())
}

#[test]
fn exact_plan_root_and_cost_rows_are_bound_before_any_publication() -> Test {
    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut forged = plan.clone();
    forged.wire_bytes += 1;
    assert!(matches!(
        MultipartSession::prepare(
            &mut transport,
            &forged,
            root(),
            OperationId::parse("operation:multipart")?,
            RESOURCE,
            TimestampNs(0)
        ),
        Err(MultipartError::InvalidIntent)
    ));
    let mut session = prepare(&mut transport, &plan)?;
    session.start(owner.io(1))?;
    assert!(matches!(
        session.complete(owner.io(2), &plan, root()),
        Err(MultipartError::Incomplete {
            confirmed: 0,
            required: 1
        })
    ));
    session.upload_part(owner.io(2), &plan, 0, b"abc")?;
    assert!(matches!(
        session.complete(owner.io(3), &plan, ContentDigest::sha256(b"other-root")),
        Err(MultipartError::StaleRoot { .. })
    ));
    assert!(matches!(
        session.complete(owner.io(3), &forged, root()),
        Err(MultipartError::StalePlan { .. })
    ));
    assert_eq!(store.borrow().calls.len(), 2);
    session.complete(owner.io(3), &plan, root())?;
    emit("exact-plan-root-and-costs", 4);
    Ok(())
}

#[test]
fn lost_ack_at_every_dispatch_retains_owner_until_reconciliation() -> Test {
    for fault in [
        TransportOperation::Initiate,
        TransportOperation::UploadPart,
        TransportOperation::Complete,
        TransportOperation::Abort,
    ] {
        let mut owner = Owner::new(None)?;
        let mut transport = MemoryTransport::default();
        let store = transport.store.clone();
        let plan = plan()?;
        let mut session = prepare(&mut transport, &plan)?;
        if fault != TransportOperation::Initiate {
            session.start(owner.io(1))?;
        }
        if matches!(
            fault,
            TransportOperation::Complete | TransportOperation::Abort
        ) {
            session.upload_part(owner.io(2), &plan, 0, b"abc")?;
        }
        store.borrow_mut().fault_once = Some(fault);
        let outcome = match fault {
            TransportOperation::Initiate => session.start(owner.io(3)).map(|_| ()),
            TransportOperation::UploadPart => session
                .upload_part(owner.io(3), &plan, 0, b"abc")
                .map(|_| ()),
            TransportOperation::Complete => {
                session.complete(owner.io(3), &plan, root()).map(|_| ())
            }
            TransportOperation::Abort => session.abort(owner.io(3)).map(|_| ()),
            TransportOperation::Reconcile => unreachable!(),
        };
        assert!(matches!(outcome, Err(MultipartError::Transport { .. })));
        assert_eq!(session.phase(), MultipartPhase::Uncertain(fault));
        let calls = store.borrow().calls.len();
        assert!(matches!(
            session.abort(owner.io(4)),
            Err(MultipartError::RequiresReconciliation { .. })
        ));
        assert_eq!(
            store.borrow().calls.len(),
            calls,
            "no blind abort after uncertain dispatch"
        );
        store.borrow_mut().unknown = true;
        assert_eq!(
            session.reconcile(owner.io(4))?,
            MultipartPhase::Uncertain(fault)
        );
        store.borrow_mut().unknown = false;
        let expected = match fault {
            TransportOperation::Complete => MultipartPhase::Completed,
            TransportOperation::Abort => MultipartPhase::Aborted,
            _ => MultipartPhase::Uploading,
        };
        assert_eq!(session.reconcile(owner.io(5))?, expected);
        assert_eq!(
            store
                .borrow()
                .calls
                .iter()
                .filter(|op| **op == fault)
                .count(),
            1
        );
        if fault == TransportOperation::UploadPart {
            assert_eq!(session.confirmed_parts(), 1);
            assert!(matches!(
                session.upload_part(owner.io(6), &plan, 0, b"xyz"),
                Err(MultipartError::PartConflict { .. })
            ));
        }
    }
    emit("lost-ack-reconciliation", 4);
    Ok(())
}

#[test]
fn negative_initiation_observation_permits_only_same_intent_retry() -> Test {
    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    store.borrow_mut().fault_once = Some(TransportOperation::Initiate);
    store.borrow_mut().fail_before_effect = true;
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    let intent = session.intent().digest();
    assert!(session.start(owner.io(1)).is_err());
    store.borrow_mut().fault_once = Some(TransportOperation::Reconcile);
    assert!(session.reconcile(owner.io(2)).is_err());
    assert_eq!(
        session.phase(),
        MultipartPhase::Uncertain(TransportOperation::Initiate)
    );
    assert_eq!(session.reconcile(owner.io(3))?, MultipartPhase::Prepared);
    session.start(owner.io(4))?;
    assert_eq!(session.intent().digest(), intent);
    assert_eq!(
        store.borrow().intent.as_ref().map(|value| value.digest()),
        Some(intent)
    );
    emit("initiation-identity-survives-retry", 3);
    Ok(())
}

#[test]
fn corrupt_part_ack_requires_a_valid_independent_readback() -> Test {
    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    session.start(owner.io(1))?;
    store.borrow_mut().wrong_checksum_once = true;
    assert!(matches!(
        session.upload_part(owner.io(2), &plan, 0, b"abc"),
        Err(MultipartError::InvalidPartReceipt { index: 0 })
    ));
    assert_eq!(session.confirmed_parts(), 0);
    assert_eq!(
        session.phase(),
        MultipartPhase::Uncertain(TransportOperation::UploadPart)
    );
    session.reconcile(owner.io(3))?;
    assert_eq!(session.confirmed_parts(), 1);
    session.complete(owner.io(4), &plan, root())?;
    emit("independent-part-checksum", 2);
    Ok(())
}

#[test]
fn forged_or_partial_completion_observations_never_upgrade_uncertainty() -> Test {
    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    session.start(owner.io(1))?;
    let part = session.upload_part(owner.io(2), &plan, 0, b"abc")?;
    store.borrow_mut().fault_once = Some(TransportOperation::Complete);
    assert!(session.complete(owner.io(3), &plan, root()).is_err());
    for (intent, manifest_root, upload, parts) in [
        (
            ContentDigest::sha256(b"wrong-intent"),
            root(),
            "provider-upload-0",
            vec![part.clone()],
        ),
        (
            session.intent().digest(),
            ContentDigest::sha256(b"wrong-root"),
            "provider-upload-0",
            vec![part.clone()],
        ),
        (
            session.intent().digest(),
            root(),
            "unrelated-upload",
            vec![part.clone()],
        ),
        (
            session.intent().digest(),
            root(),
            "provider-upload-0",
            Vec::new(),
        ),
        (
            session.intent().digest(),
            root(),
            "provider-upload-0",
            vec![part.clone(), part.clone()],
        ),
    ] {
        store.borrow_mut().observation = Some(Reconciliation {
            intent_digest: intent,
            state: ProviderUploadState::Completed {
                upload: UploadId(upload.into()),
                manifest_root,
                parts,
            },
        });
        assert_eq!(
            session.reconcile(owner.io(4)),
            Err(MultipartError::ReconciliationMismatch)
        );
        assert_eq!(
            session.phase(),
            MultipartPhase::Uncertain(TransportOperation::Complete)
        );
    }
    store.borrow_mut().observation = None;
    assert_eq!(session.reconcile(owner.io(5))?, MultipartPhase::Completed);
    emit("forged-partial-observation-refused", 5);
    Ok(())
}

#[test]
fn mismatched_tree_owner_deadline_and_clock_refuse_before_io() -> Test {
    let mut owner = Owner::new(Some(TimestampNs(10)))?;
    let mut other = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    session.start(owner.io(5))?;
    assert!(matches!(
        session.upload_part(
            UploadIo {
                authority: &mut owner.child,
                tree: &other.tree,
                now: TimestampNs(6)
            },
            &plan,
            0,
            b"abc"
        ),
        Err(MultipartError::Authority(_))
    ));
    assert_eq!(
        session.upload_part(other.io(6), &plan, 0, b"abc"),
        Err(MultipartError::OwnerMismatch)
    );
    assert_eq!(
        session.upload_part(owner.io(4), &plan, 0, b"abc"),
        Err(MultipartError::ClockRegression)
    );
    assert_eq!(
        session.upload_part(owner.io(10), &plan, 0, b"abc"),
        Err(MultipartError::Deadline)
    );
    assert_eq!(store.borrow().calls.len(), 1);
    session.abort(owner.io(10))?;
    emit("authority-time-binding", 5);
    Ok(())
}

#[test]
fn out_of_order_parts_complete_only_with_the_entire_canonical_inventory() -> Test {
    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan_chunks(
        2 * MIN_PART_SIZE + 3,
        ChunkPolicy {
            part_size: MIN_PART_SIZE,
        },
    )?;
    let mut session = prepare(&mut transport, &plan)?;
    session.start(owner.io(1))?;
    session.upload_part(owner.io(2), &plan, 2, b"end")?;
    session.upload_part(owner.io(3), &plan, 0, &vec![1; MIN_PART_SIZE as usize])?;
    assert_eq!(
        session.complete(owner.io(4), &plan, root()),
        Err(MultipartError::Incomplete {
            confirmed: 2,
            required: 3
        })
    );
    assert!(!store.borrow().calls.contains(&TransportOperation::Complete));
    session.upload_part(owner.io(5), &plan, 1, &vec![2; MIN_PART_SIZE as usize])?;
    let receipt = session.complete(owner.io(6), &plan, root())?;
    assert_eq!(
        receipt
            .parts
            .iter()
            .map(|part| part.index)
            .collect::<Vec<_>>(),
        vec![0, 1, 2]
    );
    assert_eq!(
        receipt.parts[2].content_digest,
        ContentDigest::sha256(b"end")
    );
    assert_eq!(owner.child.budget().consumed().bytes, plan.object_bytes);
    emit("out-of-order-complete-inventory", 5);
    Ok(())
}

#[test]
fn preparation_cannot_dispatch_or_abort_before_its_owner_exists() -> Test {
    for abort in [false, true] {
        let (_root, mut property, mut tree) = property()?;
        let mut child = property.scope_down(
            &mut tree,
            RegionId::new("region:store")?,
            RegionKind::ObjectStore,
            budget(),
            spec("operation:multipart", budget())?,
            TimestampNs(10),
        )?;
        let mut transport = MemoryTransport::default();
        let store = transport.store.clone();
        let plan = plan()?;
        let mut session = prepare(&mut transport, &plan)?;
        let consumed = *child.budget().consumed();
        let io = UploadIo {
            authority: &mut child,
            tree: &tree,
            now: TimestampNs(9),
        };
        let result = if abort {
            session.abort(io).map(|_| ())
        } else {
            session.start(io).map(|_| ())
        };
        assert_eq!(result, Err(MultipartError::ClockRegression));
        assert_eq!(session.phase(), MultipartPhase::Prepared);
        assert_eq!(*child.budget().consumed(), consumed);
        assert!(store.borrow().calls.is_empty());
        let io = UploadIo {
            authority: &mut child,
            tree: &tree,
            now: TimestampNs(10),
        };
        if abort {
            assert_eq!(session.abort(io)?.upload, None);
            assert!(store.borrow().calls.is_empty());
        } else {
            session.start(io)?;
            assert_eq!(store.borrow().calls, vec![TransportOperation::Initiate]);
        }
    }
    emit("owner-creation-clock-before-io-or-local-abort", 2);
    Ok(())
}

#[test]
fn cleanup_and_terminal_replay_cannot_predate_owner_drain_or_closure() -> Test {
    for reconcile in [false, true] {
        let mut owner = Owner::new(None)?;
        let mut transport = MemoryTransport::default();
        let store = transport.store.clone();
        let plan = plan()?;
        let mut session = prepare(&mut transport, &plan)?;
        session.start(owner.io(1))?;
        if reconcile {
            store.borrow_mut().fault_once = Some(TransportOperation::UploadPart);
            assert!(session.upload_part(owner.io(2), &plan, 0, b"abc").is_err());
        }
        owner
            .child
            .request_cancellation(&mut owner.tree, TimestampNs(10))?;
        let calls = store.borrow().calls.clone();
        let consumed = *owner.child.budget().consumed();
        let result = if reconcile {
            session.reconcile(owner.io(9)).map(|_| ())
        } else {
            session.abort(owner.io(9)).map(|_| ())
        };
        assert_eq!(result, Err(MultipartError::ClockRegression));
        assert_eq!(store.borrow().calls, calls);
        assert_eq!(*owner.child.budget().consumed(), consumed);
        if reconcile {
            assert_eq!(session.reconcile(owner.io(10))?, MultipartPhase::Uploading);
        }
        let receipt = session.abort(owner.io(10))?;
        owner.child.begin_drain(&mut owner.tree, TimestampNs(10))?;
        owner.child.finalize(&mut owner.tree, TimestampNs(20))?;
        let calls = store.borrow().calls.clone();
        assert_eq!(
            session.abort(owner.io(19)),
            Err(MultipartError::ClockRegression)
        );
        assert_eq!(session.abort(owner.io(20))?, receipt);
        assert_eq!(store.borrow().calls, calls);
    }

    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    session.start(owner.io(1))?;
    session.upload_part(owner.io(2), &plan, 0, b"abc")?;
    let receipt = session.complete(owner.io(3), &plan, root())?;
    owner
        .child
        .request_cancellation(&mut owner.tree, TimestampNs(10))?;
    owner.child.begin_drain(&mut owner.tree, TimestampNs(10))?;
    owner.child.finalize(&mut owner.tree, TimestampNs(20))?;
    assert_eq!(
        session.complete(owner.io(19), &plan, root()),
        Err(MultipartError::ClockRegression)
    );
    assert_eq!(session.complete(owner.io(20), &plan, root())?, receipt);
    assert_eq!(store.borrow().calls.len(), 3);
    emit("cleanup-and-terminal-owner-clock", 3);
    Ok(())
}

#[test]
fn prepared_abort_binds_exact_operation_and_owner_without_provider_io() -> Test {
    let mut owner = Owner::new(None)?;
    let mut other_owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut mismatched = MultipartSession::prepare(
        &mut transport,
        &plan,
        root(),
        OperationId::parse("operation:different-upload")?,
        RESOURCE,
        TimestampNs(0),
    )?;
    assert_eq!(
        mismatched.abort(owner.io(1)),
        Err(MultipartError::OwnerMismatch)
    );
    assert_eq!(mismatched.phase(), MultipartPhase::Prepared);
    drop(mismatched);

    let mut session = prepare(&mut transport, &plan)?;
    let consumed = *owner.child.budget().consumed();
    let receipt = session.abort(owner.io(5))?;
    assert_eq!(receipt.upload, None);
    assert_eq!(receipt.intent_digest, session.intent().digest());
    assert_eq!(receipt.confirmed_parts, 0);
    assert_eq!(
        session.abort(other_owner.io(6)),
        Err(MultipartError::OwnerMismatch)
    );
    assert_eq!(
        session.abort(owner.io(4)),
        Err(MultipartError::ClockRegression)
    );
    assert_eq!(session.abort(owner.io(6))?, receipt);
    assert_eq!(*owner.child.budget().consumed(), consumed);
    assert!(store.borrow().calls.is_empty());
    emit("prepared-abort-exact-owner-no-effect", 4);
    Ok(())
}

#[test]
fn refused_transport_checkpoint_remains_the_recovery_clock_boundary() -> Test {
    let mut owner = Owner::new(Some(TimestampNs(10)))?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    store.borrow_mut().checkpoint_once = Some(TimestampNs(20));
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    assert!(matches!(
        session.start(owner.io(1)),
        Err(MultipartError::Transport {
            operation: TransportOperation::Initiate,
            ..
        })
    ));
    assert_eq!(
        session.phase(),
        MultipartPhase::Uncertain(TransportOperation::Initiate)
    );
    assert_eq!(session.observed_at(), TimestampNs(20));
    assert!(store.borrow().calls.is_empty());
    let consumed = *owner.child.budget().consumed();
    assert_eq!(
        session.reconcile(owner.io(5)),
        Err(MultipartError::ClockRegression)
    );
    assert!(store.borrow().calls.is_empty());
    assert_eq!(*owner.child.budget().consumed(), consumed);
    assert_eq!(session.reconcile(owner.io(20))?, MultipartPhase::Prepared);
    assert_eq!(store.borrow().calls, vec![TransportOperation::Reconcile]);
    assert_eq!(session.start(owner.io(21)), Err(MultipartError::Deadline));
    assert_eq!(store.borrow().calls, vec![TransportOperation::Reconcile]);
    emit("refused-checkpoint-retains-observed-time", 5);
    Ok(())
}

#[test]
fn negative_part_readback_never_allows_substituting_the_dispatched_payload() -> Test {
    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let store = transport.store.clone();
    let plan = plan()?;
    let mut session = prepare(&mut transport, &plan)?;
    session.start(owner.io(1))?;
    store.borrow_mut().fault_once = Some(TransportOperation::UploadPart);
    store.borrow_mut().fail_before_effect = true;
    assert!(session.upload_part(owner.io(2), &plan, 0, b"abc").is_err());
    assert_eq!(session.reconcile(owner.io(3))?, MultipartPhase::Uploading);
    assert_eq!(session.confirmed_parts(), 0);
    let calls = store.borrow().calls.clone();
    let consumed = *owner.child.budget().consumed();
    assert_eq!(
        session.upload_part(owner.io(4), &plan, 0, b"abd"),
        Err(MultipartError::PartConflict { index: 0 })
    );
    assert_eq!(store.borrow().calls, calls);
    assert_eq!(*owner.child.budget().consumed(), consumed);
    let receipt = session.upload_part(owner.io(4), &plan, 0, b"abc")?;
    assert_eq!(receipt.content_digest, ContentDigest::sha256(b"abc"));
    assert_eq!(owner.child.budget().consumed().bytes, 6);
    session.complete(owner.io(5), &plan, root())?;
    emit("negative-readback-preserves-dispatched-content", 4);
    Ok(())
}

#[test]
fn part_reconciliation_preserves_the_final_cleanup_operation_before_dispatch() -> Test {
    for remaining in [1, 2] {
        let mut allowance = budget();
        allowance.storage_operations = 2 + remaining;
        let mut owner = Owner::with_allowance(None, allowance)?;
        let mut transport = MemoryTransport::default();
        let store = transport.store.clone();
        let plan = plan()?;
        let mut session = prepare(&mut transport, &plan)?;
        session.start(owner.io(1))?;
        store.borrow_mut().fault_once = Some(TransportOperation::UploadPart);
        assert!(session.upload_part(owner.io(2), &plan, 0, b"abc").is_err());
        assert_eq!(
            session.phase(),
            MultipartPhase::Uncertain(TransportOperation::UploadPart)
        );
        assert_eq!(
            owner.child.budget().remaining().storage_operations,
            remaining
        );
        let consumed = *owner.child.budget().consumed();
        let calls = store.borrow().calls.clone();
        if remaining == 1 {
            // A low allowance cannot mask a forged owner, even on a call that
            // will be rejected before spending its cleanup reserve.
            let mut stranger_allowance = allowance;
            stranger_allowance.storage_operations = 1;
            let mut stranger = Owner::with_allowance(None, stranger_allowance)?;
            assert!(matches!(
                session.reconcile(stranger.io(3)),
                Err(MultipartError::OwnerMismatch)
            ));
            assert!(matches!(
                session.reconcile(owner.io(3)),
                Err(MultipartError::CleanupReserve)
            ));
            assert_eq!(*owner.child.budget().consumed(), consumed);
            assert_eq!(owner.child.budget().remaining().storage_operations, 1);
            assert_eq!(store.borrow().calls, calls);
            assert_eq!(session.observed_at(), TimestampNs(2));
            assert_eq!(session.confirmed_parts(), 0);
            assert_eq!(
                session.phase(),
                MultipartPhase::Uncertain(TransportOperation::UploadPart)
            );
        } else {
            assert_eq!(session.reconcile(owner.io(3))?, MultipartPhase::Uploading);
            assert_eq!(session.confirmed_parts(), 1);
            assert_eq!(owner.child.budget().remaining().storage_operations, 1);
            assert!(matches!(
                session.complete(owner.io(4), &plan, root()),
                Err(MultipartError::CleanupReserve)
            ));
            session.abort(owner.io(5))?;
            assert_eq!(session.phase(), MultipartPhase::Aborted);
            assert_eq!(owner.child.budget().remaining().storage_operations, 0);
            assert_eq!(
                store.borrow().calls,
                vec![
                    TransportOperation::Initiate,
                    TransportOperation::UploadPart,
                    TransportOperation::Reconcile,
                    TransportOperation::Abort,
                ]
            );
        }
    }
    emit("part-recovery-preserves-cleanup-operation", 2);
    Ok(())
}

#[test]
fn terminal_reconciliation_can_still_spend_the_last_operation() -> Test {
    for fault in [TransportOperation::Complete, TransportOperation::Abort] {
        let mut allowance = budget();
        allowance.storage_operations = 4;
        let mut owner = Owner::with_allowance(None, allowance)?;
        let mut transport = MemoryTransport::default();
        let store = transport.store.clone();
        let plan = plan()?;
        let mut session = prepare(&mut transport, &plan)?;
        session.start(owner.io(1))?;
        session.upload_part(owner.io(2), &plan, 0, b"abc")?;
        store.borrow_mut().fault_once = Some(fault);
        let failed = if fault == TransportOperation::Complete {
            session.complete(owner.io(3), &plan, root()).map(|_| ())
        } else {
            session.abort(owner.io(3)).map(|_| ())
        };
        assert!(failed.is_err());
        assert_eq!(session.phase(), MultipartPhase::Uncertain(fault));
        assert_eq!(owner.child.budget().remaining().storage_operations, 1);
        let expected = if fault == TransportOperation::Complete {
            MultipartPhase::Completed
        } else {
            MultipartPhase::Aborted
        };
        assert_eq!(session.reconcile(owner.io(4))?, expected);
        assert_eq!(owner.child.budget().remaining().storage_operations, 0);
        assert_eq!(store.borrow().calls.len(), 4);
    }
    emit("terminal-recovery-may-use-final-operation", 2);
    Ok(())
}

#[test]
fn laboratory_and_non_sha256_digests_are_refused_at_prepare_part_and_reconcile() -> Test {
    use fss_core::DigestAlgorithm;
    use fss_object::multipart::{ETag, MultipartTransport, PartReceipt, TransportCx, UploadIntent};
    use fss_object::planner::PlannedChunk;

    let mut owner = Owner::new(None)?;
    let mut transport = MemoryTransport::default();
    let plan = plan()?;
    let op = OperationId::parse("operation:multipart")?;

    // Planted bypass: laboratory SHA-256, all-zero SHA-256, and Blake3 roots must all fail prepare.
    let root_bytes = root().bytes();
    for bad_root in [
        ContentDigest::new_laboratory(DigestAlgorithm::Sha256, root_bytes),
        ContentDigest::new(DigestAlgorithm::Sha256, [0u8; 32]),
        ContentDigest::new(DigestAlgorithm::Blake3, root_bytes),
    ] {
        assert_eq!(
            MultipartSession::prepare(
                &mut transport,
                &plan,
                bad_root,
                op.clone(),
                RESOURCE,
                TimestampNs(0),
            )
            .err(),
            Some(MultipartError::InvalidIntent)
        );
    }

    // Planted bypass: provider returning a laboratory-quarantined digest with identical 32 bytes
    // must be refused at upload_part and remain Uncertain until honest reconciliation.
    struct LabPartTransport;
    impl MultipartTransport for LabPartTransport {
        fn initiate(
            &mut self,
            _: &mut TransportCx<'_>,
            _: &UploadIntent,
        ) -> Result<UploadId, String> {
            Ok(UploadId("lab-test-upload".into()))
        }
        fn upload_part(
            &mut self,
            _: &mut TransportCx<'_>,
            _: &UploadId,
            chunk: &PlannedChunk,
            bytes: &[u8],
            _: ContentDigest,
        ) -> Result<PartReceipt, String> {
            Ok(PartReceipt {
                index: chunk.index,
                content_digest: ContentDigest::new_laboratory(
                    DigestAlgorithm::Sha256,
                    ContentDigest::sha256(bytes).bytes(),
                ),
                etag: ETag("opaque-etag-lab".into()),
            })
        }
        fn complete(
            &mut self,
            _: &mut TransportCx<'_>,
            _: &UploadId,
            _: &UploadIntent,
            _: &[PartReceipt],
        ) -> Result<(), String> {
            Err("unexpected complete".into())
        }
        fn abort(
            &mut self,
            _: &mut TransportCx<'_>,
            _: &UploadId,
            _: &UploadIntent,
        ) -> Result<(), String> {
            Err("unexpected abort".into())
        }
        fn reconcile(
            &mut self,
            _: &mut TransportCx<'_>,
            intent: &UploadIntent,
        ) -> Result<Reconciliation, String> {
            Ok(Reconciliation {
                intent_digest: intent.digest(),
                state: ProviderUploadState::Completed {
                    upload: UploadId("lab-test-upload".into()),
                    manifest_root: ContentDigest::new_laboratory(
                        DigestAlgorithm::Sha256,
                        root().bytes(),
                    ),
                    parts: vec![PartReceipt {
                        index: 0,
                        content_digest: ContentDigest::sha256(b"abc"),
                        etag: ETag("opaque-etag-lab".into()),
                    }],
                },
            })
        }
    }

    let mut lab_transport = LabPartTransport;
    let mut session = MultipartSession::prepare(
        &mut lab_transport,
        &plan,
        root(),
        op,
        RESOURCE,
        TimestampNs(0),
    )?;
    session.start(owner.io(1))?;
    assert_eq!(
        session.upload_part(owner.io(2), &plan, 0, b"abc"),
        Err(MultipartError::InvalidPartReceipt { index: 0 })
    );
    assert_eq!(session.confirmed_parts(), 0);
    assert_eq!(
        session.phase(),
        MultipartPhase::Uncertain(TransportOperation::UploadPart)
    );
    assert_eq!(
        session.reconcile(owner.io(3)),
        Err(MultipartError::ReconciliationMismatch)
    );
    assert_eq!(
        session.phase(),
        MultipartPhase::Uncertain(TransportOperation::UploadPart)
    );
    emit("laboratory-digest-quarantine-enforced", 5);
    Ok(())
}

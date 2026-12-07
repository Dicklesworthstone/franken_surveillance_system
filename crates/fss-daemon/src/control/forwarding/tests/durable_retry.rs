#![forbid(unsafe_code)]
//! Only a durable terminal rejection makes an exact forwarded IPC request retryable.
//! These tests exercise response and cache behavior; storage tests own durable attempt proof.

use fss_projection_store::CombinerError;

use super::*;

#[derive(Clone, Copy)]
enum Failure {
    RetainedRejection,
    RawPreAppend,
    Uncertain,
    WrappedConflict,
}

struct ReplyWriter {
    durable: bool,
    failure: Failure,
    commit_after_first: bool,
    calls: AtomicU64,
    requests: Mutex<Vec<(ContentDigest, ContentDigest)>>,
}

impl ReplyWriter {
    fn new(durable: bool, failure: Failure, commit_after_first: bool) -> Self {
        Self {
            durable,
            failure,
            commit_after_first,
            calls: AtomicU64::new(0),
            requests: Mutex::new(Vec::new()),
        }
    }
}

impl ForwardBatchWriter for ReplyWriter {
    fn forward_delta_batch(
        &self,
        _batch_bytes: &[u8],
    ) -> Result<(u64, ContentDigest, ContentDigest), DaemonError> {
        panic!("the IPC owner must preserve the exact request binding");
    }

    fn forward_delta_batch_idempotent(
        &self,
        key: ContentDigest,
        request: ContentDigest,
        _bytes: &[u8],
    ) -> Result<ForwardBatchReceipt, DaemonError> {
        self.requests.lock().expect("requests").push((key, request));
        let call = self.calls.fetch_add(1, Ordering::AcqRel);
        if self.commit_after_first && call > 0 {
            return Ok(receipt(11));
        }
        let cause = || DaemonError::Io {
            operation: "forwarding refusal fixture",
            detail: "FORWARD_SECRET_CANARY".to_owned(),
        };
        Err(match self.failure {
            Failure::RetainedRejection => DaemonError::ForwardBatchNotAppended {
                source: Box::new(cause()),
            },
            Failure::RawPreAppend => DaemonError::Combiner(CombinerError::RejectedBeforeAppend {
                source: Box::new(CombinerError::SinkFailure(
                    "FORWARD_SECRET_CANARY".to_owned(),
                )),
            }),
            Failure::Uncertain => cause(),
            Failure::WrappedConflict => DaemonError::ForwardBatchNotAppended {
                source: Box::new(DaemonError::Ipc(IpcError::Refused {
                    request_id: 0,
                    error_id: parse_error_id(ERR_IDEMPOTENCY_CONFLICT)
                        .expect("registered conflict identity"),
                    reason: "FORWARD_SECRET_CANARY".to_owned(),
                    retryable: false,
                })),
            },
        })
    }

    fn supports_durable_idempotency(&self) -> bool {
        self.durable
    }
}

#[test]
fn durable_rejection_clears_inflight_slot_and_exact_retry_can_commit() -> TestResult {
    let writer = Arc::new(ReplyWriter::new(true, Failure::RetainedRejection, true));
    let handler = handler(writer.clone());
    let mut ctx = context()?;
    let key = ContentDigest::sha256(b"durably-rejected-request");
    let approval = Some(ContentDigest::sha256(b"fixed-retry-approval"));
    let rejected = handler.submit_delta_batch(&ctx, key, b"exact-candidate", approval);
    if let IpcResponse::Refused {
        request_id, reason, ..
    } = &rejected
    {
        assert_eq!(*request_id, ctx.request_id);
        assert!(reason.contains("durably recorded as not appended"));
        assert!(reason.contains("same key and exact request"));
    } else {
        return Err("durable rejection did not produce a refusal".into());
    }
    assert_refused(rejected, crate::error::ERR_DAEMON_IO_001, true);
    assert!(
        !handler
            .shared
            .forwarded_batches
            .entries
            .lock()
            .expect("cache")
            .contains_key(&key)
    );
    assert_eq!(summary_count(&handler), 0);

    ctx.connection_id = 80;
    ctx.request_id = 90;
    assert_committed(
        handler.submit_delta_batch(&ctx, key, b"exact-candidate", approval),
        90,
        11,
    );
    ctx.request_id = 91;
    assert_committed(
        handler.submit_delta_batch(&ctx, key, b"exact-candidate", approval),
        91,
        11,
    );
    assert_eq!(writer.calls.load(Ordering::Acquire), 2);
    let requests = writer.requests.lock().expect("requests");
    assert_eq!(requests.len(), 2);
    assert_eq!(requests[0], requests[1]);
    assert_eq!(summary_count(&handler), 1);
    Ok(())
}

#[test]
fn a_legacy_writer_cannot_enable_retry_by_returning_the_durable_marker() -> TestResult {
    let writer = Arc::new(ReplyWriter::new(false, Failure::RetainedRejection, true));
    let handler = handler(writer.clone());
    let ctx = context()?;
    let key = ContentDigest::sha256(b"legacy-durable-marker");
    for _ in 0..2 {
        assert_refused(
            handler.submit_delta_batch(&ctx, key, b"exact-candidate", None),
            ERR_OP_RECONCILIATION_REQUIRED_001,
            false,
        );
    }
    assert_refused(
        handler.submit_delta_batch(&ctx, key, b"changed-candidate", None),
        ERR_IDEMPOTENCY_CONFLICT,
        false,
    );
    assert_eq!(writer.calls.load(Ordering::Acquire), 1);
    assert_eq!(summary_count(&handler), 0);
    Ok(())
}

#[test]
fn raw_preappend_and_uncertain_errors_never_claim_a_durable_retry_outcome() -> TestResult {
    for failure in [Failure::RawPreAppend, Failure::Uncertain] {
        let writer = Arc::new(ReplyWriter::new(true, failure, false));
        let handler = handler(writer.clone());
        let ctx = context()?;
        let key = ContentDigest::sha256(b"unresolved-durable-request");
        for _ in 0..2 {
            assert_refused(
                handler.submit_delta_batch(&ctx, key, b"exact-candidate", None),
                ERR_OP_RECONCILIATION_REQUIRED_001,
                false,
            );
        }
        // The durable backend can be asked to observe its retained outcome again.
        // Neither response grants permission to repeat an uncertain physical write.
        assert_eq!(writer.calls.load(Ordering::Acquire), 2);
        assert_eq!(summary_count(&handler), 0);
    }
    Ok(())
}

#[test]
fn even_a_wrapped_idempotency_conflict_is_not_retryable() -> TestResult {
    let writer = Arc::new(ReplyWriter::new(true, Failure::WrappedConflict, false));
    let handler = handler(writer.clone());
    let ctx = context()?;
    assert_refused(
        handler.submit_delta_batch(
            &ctx,
            ContentDigest::sha256(b"conflicting-retained-request"),
            b"exact-candidate",
            None,
        ),
        ERR_IDEMPOTENCY_CONFLICT,
        false,
    );
    assert_eq!(summary_count(&handler), 0);
    Ok(())
}

#[test]
fn retained_rejection_preserves_original_error_identity_display_and_source() -> TestResult {
    let cause = DaemonError::Ipc(IpcError::Refused {
        request_id: 0,
        error_id: parse_error_id("ERR-BUDGET-EXHAUSTED-001")?,
        reason: "bounded exact attempt refused".to_owned(),
        retryable: false,
    });
    let original_display = cause.to_string();
    let error = DaemonError::ForwardBatchNotAppended {
        source: Box::new(cause),
    };
    assert_eq!(error.error_id(), "ERR-BUDGET-EXHAUSTED-001");
    assert_eq!(error.to_string(), original_display);
    let source = std::error::Error::source(&error).ok_or("original cause missing")?;
    assert_eq!(source.to_string(), original_display);
    Ok(())
}

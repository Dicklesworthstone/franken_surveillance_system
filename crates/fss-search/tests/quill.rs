#![forbid(unsafe_code)]
//! Real ledger and spool regressions for FSS-169.
use fss_core::{
    BatchId, CaptureInterval, ContentDigest, EvidenceDelta, ObjectId, Plane, TimestampNs,
};
use fss_ledger::{AppendPhase, DurableReferenceLedger as Ledger, IncompleteTailPolicy};
use fss_object::{FaultInjectingSpoolIo, SpoolFaultPlan, SpoolIoCall, SpoolLimits, StagingSpool};
use fss_search::{Access, Error, Generation, Projection, Query, Stop, Visibility};
use std::{fs, path::PathBuf, sync::Arc};

type Test = Result<(), Box<dyn std::error::Error>>;
const QUERY: Query<'static> = Query {
    family: "source_evidence",
    limit: 8,
    max_postings: 1024,
};
const LIMITS: SpoolLimits = SpoolLimits::new(1024, 32 << 20, 2 << 20, 2048);

struct Lab(PathBuf);
impl Lab {
    fn create(name: &str) -> std::io::Result<Self> {
        let dir = std::env::temp_dir().join(format!("fss-169-{name}-{}", std::process::id()));
        fs::create_dir(&dir)?;
        Ok(Self(dir))
    }
    fn ledger(&self) -> Result<Ledger, Box<dyn std::error::Error>> {
        Ok(Ledger::open(
            self.0.join("ledger"),
            "site:lab",
            IncompleteTailPolicy::Reject,
        )?)
    }
    fn spool(&self) -> Result<StagingSpool, Box<dyn std::error::Error>> {
        Ok(StagingSpool::open_with_verified_recovery(
            self.0.join("index"),
            LIMITS,
            Arc::new(fss_object::HostSpoolIo),
        )?)
    }
}
impl Drop for Lab {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn digest(value: &str) -> ContentDigest {
    ContentDigest::sha256(value.as_bytes())
}

fn append(ledger: &mut Ledger, ids: &[u32], time: i128) -> Test {
    let seq = ledger.current().anchor.commit_sequence + 1;
    let mut records = Vec::new();
    for i in ids {
        let id = ObjectId::parse(format!("obj:sample-{i:03}"))?;
        let prior = ledger.current().objects.get(&id).map(|r| r.generation);
        records.push(EvidenceDelta {
            delta_id: format!("revision-{seq}-{i}"),
            family: if i % 5 == 0 { "coverage" } else { QUERY.family }.to_owned(),
            object_id: id,
            prior_generation: prior,
            new_generation: prior.unwrap_or(0) + 1,
            validity: CaptureInterval::new(TimestampNs(time), TimestampNs(time + 1))?,
            plane: Plane::Authority,
            payload_digest: digest(&format!("payload-{i}-{time}")),
            witness_digest: None,
            operation_id: None,
        });
    }
    let batch =
        ledger.prepare_batch(BatchId::parse(format!("batch:search-{seq}"))?, records, [])?;
    ledger.append(batch)?;
    Ok(())
}

fn grant(ledger: &Ledger, count: u32) -> Result<Projection, Box<dyn std::error::Error>> {
    let ids = (1..=count)
        .map(|i| ObjectId::parse(format!("obj:sample-{i:03}")))
        .collect::<Result<_, _>>()?;
    Ok(Projection::new(
        &ledger.current().anchor,
        digest("grant-1"),
        ids,
    )?)
}

#[test]
fn visibility_is_atomic_and_revocation_precedes_lookup() -> Test {
    let lab = Lab::create("atomic")?;
    let mut ledger = lab.ledger()?;
    append(&mut ledger, &[3, 2, 1], 40)?;
    let p = grant(&ledger, 2)?;
    let access = Access {
        projection: &p,
        check: &|| Ok(()),
    };
    let initial = Generation::empty(&ledger, access)?;
    let revoked = Access {
        check: &|| Err(Stop::Revoked),
        ..access
    };
    assert!(matches!(
        initial.advance(&ledger, revoked),
        Err(Error::Unauthorized)
    ));
    let one = initial.advance(&ledger, access)?;
    let cancelled = Access {
        check: &|| Err(Stop::Cancelled),
        ..access
    };
    assert!(matches!(
        initial.advance(&ledger, cancelled),
        Err(Error::Cancelled)
    ));
    assert_eq!(one.search(&ledger, cancelled, QUERY), Err(Error::Cancelled));
    let narrow = grant(&ledger, 1)?;
    let altered = Access {
        projection: &narrow,
        ..access
    };
    let malformed = Query {
        family: "",
        ..QUERY
    };
    assert_eq!(
        one.search(&ledger, altered, malformed),
        Err(Error::Unauthorized)
    );
    assert_eq!(
        one.search(&ledger, access, malformed),
        Err(Error::Malformed)
    );
    let result = one.search(&ledger, access, QUERY)?;
    assert_eq!(result.visibility, Visibility::Provisional);
    assert_eq!(
        result.hits.iter().map(|h| h.ordinal).collect::<Vec<_>>(),
        [0, 1]
    );
    assert_eq!(result.postings, 2);
    assert!(initial.search(&ledger, access, QUERY)?.hits.is_empty());
    assert_eq!(
        one.search(
            &ledger,
            access,
            Query {
                max_postings: 1,
                ..QUERY
            }
        ),
        Err(Error::Budget)
    );
    assert_eq!(
        one.advance(&ledger, access)?
            .search(&ledger, access, QUERY)?,
        result
    );
    let old_head = ledger.head_history_root();
    append(&mut ledger, &[1], 42)?;
    let two = one.advance(&ledger, access)?;
    let revised = two.search(&ledger, access, QUERY)?;
    assert_eq!(
        revised.hits.iter().map(|h| h.ordinal).collect::<Vec<_>>(),
        [2, 1]
    );
    assert_eq!(one.search(&ledger, access, QUERY)?.hits, result.hits);
    let mut spool = lab.spool()?;
    assert!(matches!(
        one.seal(&ledger, access, old_head, &mut spool),
        Err(Error::Stale)
    ));
    ledger.fail_journal_after_phase(AppendPhase::CommitWrite);
    assert!(append(&mut ledger, &[2], 44).is_err());
    assert!(matches!(
        two.advance(&ledger, access),
        Err(Error::Reconcile)
    ));
    assert_eq!(two.search(&ledger, access, QUERY), Err(Error::Reconcile));
    println!(
        "QUILL transition=refused faults=cancelled,revoked,malformed,budget,stale,pending pin={} watermark={} query={} postings={} budget={}",
        revised.watermark.generation().cache_id,
        revised.watermark.watermark_digest(),
        revised.query,
        revised.postings,
        QUERY.max_postings
    );
    Ok(())
}

// Independent scalar oracle over canonical objects, with no posting code.
fn compare(
    index: &Generation,
    ledger: &Ledger,
    access: Access<'_>,
    family: &str,
    limit: usize,
) -> Test {
    let result = index.search(
        ledger,
        access,
        Query {
            family,
            limit,
            ..QUERY
        },
    )?;
    let mut rows: Vec<_> = ledger
        .current()
        .objects
        .iter()
        .filter(|(id, r)| id.as_str() <= "obj:sample-017" && r.family == family)
        .collect();
    rows.sort_by(|(id, a), (other, b)| {
        b.validity
            .earliest
            .cmp(&a.validity.earliest)
            .then(id.cmp(other))
    });
    assert!(result.at_head);
    assert_eq!(result.truncated, rows.len() > limit);
    assert_eq!(result.hits.len(), limit.min(rows.len()));
    assert_eq!(
        result.status == fss_search::EvidenceStatus::Uncertified,
        rows.is_empty()
    );
    for (actual, (id, revision)) in result.hits.iter().zip(rows) {
        assert_eq!(&actual.object, id);
        assert_eq!(actual.validity, revision.validity);
        assert_eq!(actual.revision, revision.generation);
        assert_eq!(actual.payload, revision.payload_digest);
    }
    Ok(())
}

#[test]
fn delta_concat_restart_and_scalar_agree() -> Test {
    let lab = Lab::create("restart")?;
    let mut ledger = lab.ledger()?;
    let mut spool = lab.spool()?;
    let p = grant(&ledger, 17)?;
    let access = Access {
        projection: &p,
        check: &|| Ok(()),
    };
    let mut index = Generation::empty(&ledger, access)?;
    let mut seed = 169u32;
    let mut comparisons = 0;
    for seq in 1..=48 {
        seed = seed.wrapping_mul(1664525).wrapping_add(1013904223);
        let id = 1 + seed % 21;
        append(&mut ledger, &[id, 1 + (id + 6) % 21], (seed % 4).into())?;
        index = index.advance(&ledger, access)?;
        for term in ["source_evidence", "coverage", "unknown"] {
            for limit in [1, 8, 32] {
                compare(&index, &ledger, access, term, limit)?;
                comparisons += 1;
            }
        }
        if seq % 12 == 0 {
            let before = index.search(&ledger, access, QUERY)?;
            let (sealed, root) =
                index.seal(&ledger, access, ledger.head_history_root(), &mut spool)?;
            assert_eq!(before.visibility, Visibility::Provisional);
            let after = sealed.search(&ledger, access, QUERY)?;
            assert_eq!(
                after,
                fss_search::Answer {
                    visibility: Visibility::Sealed(root),
                    ..before
                }
            );
            drop(ledger);
            drop(spool);
            ledger = lab.ledger()?;
            spool = lab.spool()?;
            index = Generation::reopen(&ledger, access, root, &spool)?;
            assert_eq!(index.search(&ledger, access, QUERY)?, after);
            println!(
                "QUILL transition=provisional-sealed-reopened sequence={seq} fixture={} pin={} root={root} watermark={} blocks={} postings={} hits={} budget={} comparisons={comparisons}",
                ledger.head_history_root(),
                after.watermark.generation().cache_id,
                after.watermark.watermark_digest(),
                after.blocks,
                after.postings,
                after.hits.len(),
                QUERY.max_postings
            );
        }
    }

    // Rebuild in a different spool with a different seal schedule. Backpressure
    // must preserve the page, even while committed history is ahead of the reader.
    let mut other = StagingSpool::open(lab.0.join("rebuilt"), LIMITS)?;
    let mut rebuilt = Generation::empty(&ledger, access)?;
    for _ in 0..32 {
        rebuilt = rebuilt.advance(&ledger, access)?;
    }
    assert!(matches!(
        rebuilt.advance(&ledger, access),
        Err(Error::SealRequired)
    ));
    let (mut rebuilt, prefix) =
        rebuilt.seal(&ledger, access, ledger.head_history_root(), &mut other)?;
    assert!(!rebuilt.search(&ledger, access, QUERY)?.at_head);
    for _ in 32..48 {
        rebuilt = rebuilt.advance(&ledger, access)?;
    }
    let (rebuilt, root) = rebuilt.seal(&ledger, access, ledger.head_history_root(), &mut other)?;
    assert_eq!(
        rebuilt.search(&ledger, access, QUERY)?,
        index.search(&ledger, access, QUERY)?
    );
    assert_eq!(other.digests().count(), 50);
    let old = Generation::reopen(&ledger, access, prefix, &other)?;
    assert_eq!(old.search(&ledger, access, QUERY)?.blocks, 32);
    println!(
        "QUILL transition=pressure-rebuild sequence=48 sealed_prefix={prefix} root={root} blocks=48 comparisons={comparisons}"
    );
    Ok(())
}

#[test]
fn interrupted_publication_preserves_the_independent_pin() -> Test {
    use std::sync::atomic::{AtomicUsize, Ordering};
    let lab = Lab::create("fault")?;
    let mut ledger = lab.ledger()?;
    let p = grant(&ledger, 3)?;
    let access = Access {
        projection: &p,
        check: &|| Ok(()),
    };
    let mut spool = lab.spool()?;
    append(&mut ledger, &[1], 1)?;
    let one = Generation::empty(&ledger, access)?.advance(&ledger, access)?;
    let (prior, pin) = one.seal(&ledger, access, ledger.head_history_root(), &mut spool)?;
    append(&mut ledger, &[2], 2)?;
    let head = ledger.head_history_root();
    let pending = prior.advance(&ledger, access)?;
    spool.inject_crash_after(fss_object::StagePhase::AfterStagingWrite);
    assert!(matches!(
        pending.seal(&ledger, access, head, &mut spool),
        Err(Error::Indeterminate)
    ));
    drop(spool);
    for plan in [
        SpoolFaultPlan::new().short_write(1, 0),
        SpoolFaultPlan::new().fail_after_applying(
            SpoolIoCall::Rename,
            2,
            std::io::ErrorKind::Other,
        ),
    ] {
        let mut fault = StagingSpool::open_with_io(
            lab.0.join("index"),
            LIMITS,
            Arc::new(FaultInjectingSpoolIo::new(plan)),
        )?;
        assert!(matches!(
            pending.seal(&ledger, access, head, &mut fault),
            Err(Error::Indeterminate)
        ));
        drop(fault);
        let recovered = Generation::reopen(&ledger, access, pin, &lab.spool()?)?;
        assert_eq!(recovered.search(&ledger, access, QUERY)?.hits.len(), 1);
    }
    let mut spool = lab.spool()?;
    // Sweep every checkpoint, including cancellation after writing the root.
    let mut stopped = 0;
    for stop in 1..=24 {
        let counter = AtomicUsize::new(0);
        let check = || {
            if counter.fetch_add(1, Ordering::Relaxed) + 1 == stop {
                Err(Stop::Cancelled)
            } else {
                Ok(())
            }
        };
        match pending.seal(
            &ledger,
            Access {
                check: &check,
                ..access
            },
            head,
            &mut spool,
        ) {
            Err(Error::Cancelled) => stopped += 1,
            Ok(_) => break,
            Err(e) => return Err(e.into()),
        }
        assert_eq!(
            Generation::reopen(&ledger, access, pin, &spool)?
                .search(&ledger, access, QUERY)?
                .hits
                .len(),
            1
        );
    }
    assert_eq!(stopped, 8);
    let (sealed, root) = pending.seal(&ledger, access, head, &mut spool)?;
    assert_eq!(sealed.search(&ledger, access, QUERY)?.hits.len(), 2);
    assert_eq!(spool.digests().count(), 4);
    let failing = || std::panic::resume_unwind(Box::new(()));
    assert_eq!(
        sealed.search(
            &ledger,
            Access {
                check: &failing,
                ..access
            },
            QUERY
        ),
        Err(Error::Quarantined)
    );
    let mut tiny =
        StagingSpool::open(lab.0.join("tiny"), SpoolLimits::new(1, 2 << 20, 2 << 20, 2))?;
    assert!(matches!(
        one.seal(&ledger, access, head, &mut tiny),
        Err(Error::Budget)
    ));
    println!(
        "QUILL transition=interrupted-retry faults=staging-crash,short-write,post-rename,panic,quota cancellations={stopped} previous={pin} root={root} fixture={head}"
    );
    Ok(())
}

#[test]
fn corrupt_reordered_forked_or_unavailable_is_never_empty_success() -> Test {
    let lab = Lab::create("corrupt")?;
    let mut ledger = lab.ledger()?;
    append(&mut ledger, &[20], 1)?; // outside the projection
    append(&mut ledger, &[1], 2)?;
    let p = grant(&ledger, 1)?;
    let access = Access {
        projection: &p,
        check: &|| Ok(()),
    };
    let first = Generation::empty(&ledger, access)?.advance(&ledger, access)?;
    let empty = first.search(&ledger, access, QUERY)?;
    assert_eq!(empty.status, fss_search::EvidenceStatus::Uncertified);
    assert_eq!(empty.postings, 0);
    let mut spool = lab.spool()?;
    let (index, root) = first.advance(&ledger, access)?.seal(
        &ledger,
        access,
        ledger.head_history_root(),
        &mut spool,
    )?;
    let result = index.search(&ledger, access, QUERY)?;
    assert_eq!(result.hits[0].ordinal, 0);
    let other = Lab::create("fork")?;
    let mut fork = other.ledger()?;
    append(&mut fork, &[1], 2)?;
    append(&mut fork, &[20], 1)?;
    assert_eq!(ledger.current().anchor, fork.current().anchor);
    assert_ne!(ledger.head_history_root(), fork.head_history_root());
    assert_eq!(index.search(&fork, access, QUERY), Err(Error::Stale));
    assert!(matches!(
        Generation::reopen(&fork, access, root, &spool),
        Err(Error::Stale)
    ));
    let mut changed = ledger.current().anchor.clone();
    changed.privacy_epoch += 1;
    let drift = Projection::new(
        &changed,
        digest("grant-1"),
        [ObjectId::parse("obj:sample-001")?].into(),
    )?;
    assert!(matches!(
        Generation::reopen(
            &ledger,
            Access {
                projection: &drift,
                ..access
            },
            root,
            &spool
        ),
        Err(Error::Unauthorized)
    ));
    let wrong = spool.stage_bytes(b"")?.digest;
    assert!(matches!(
        Generation::reopen(&ledger, access, wrong, &spool),
        Err(Error::Unavailable)
    ));
    spool.verify(wrong)?;
    assert!(matches!(
        Generation::reopen(&ledger, access, wrong, &spool),
        Err(Error::Quarantined)
    ));
    let mut manifest = spool.read(root)?;
    let mut decoder = fss_core::CanonicalDecoder::new(&manifest);
    decoder.text()?;
    decoder.bytes()?;
    let start = decoder.offset();
    let child = decoder.digest()?;
    let split = decoder.offset() - start;
    let mut swapped = manifest.clone();
    swapped[start..].rotate_left(split);
    manifest.push(0);
    for bad in [&manifest, &swapped] {
        let id = spool.stage_bytes(bad)?.digest;
        spool.verify(id)?;
        assert!(matches!(
            Generation::reopen(&ledger, access, id, &spool),
            Err(Error::Quarantined)
        ));
    }
    let mut incompatible = fss_core::CanonicalEncoder::new();
    incompatible.text("fss.search.root.v2");
    let v2 = spool.stage_bytes(&incompatible.finish())?.digest;
    spool.verify(v2)?;
    assert!(matches!(
        Generation::reopen(&ledger, access, v2, &spool),
        Err(Error::Incompatible)
    ));
    fs::write(spool.object_path(child), b"torn")?;
    assert!(matches!(
        Generation::reopen(&ledger, access, root, &spool),
        Err(Error::Unavailable)
    ));
    assert!(matches!(
        index.seal(&ledger, access, ledger.head_history_root(), &mut spool),
        Err(Error::Quarantined)
    ));
    assert_eq!(ledger.current().objects.len(), 2);
    println!(
        "QUILL transition=reject faults=fork,privacy,trailing,swapped,version,torn root={root} fixture={} fork={}",
        ledger.head_history_root(),
        fork.head_history_root()
    );
    Ok(())
}

#[test]
fn certified_only_for_the_exact_authorized_metadata_predicate() -> Test {
    use fss_core::{Completeness, CoverageContinuity, CoverageStopReason, CoverageWitness};
    use fss_search::{CoverageDecision as Decision, CoverageGap as Gap, CoverageInput as Input};
    let lab = Lab::create("coverage")?;
    let mut ledger = lab.ledger()?;
    // An actual match for "coverage" exists outside the authorized domain.
    append(&mut ledger, &[1, 2, 5], 1)?;
    let p = grant(&ledger, 3)?;
    let access = Access {
        projection: &p,
        check: &|| Ok(()),
    };
    let mut spool = lab.spool()?;
    let pending = Generation::empty(&ledger, access)?.advance(&ledger, access)?;
    let (index, root) = pending.seal(&ledger, access, ledger.head_history_root(), &mut spool)?;
    let query = Query {
        family: "coverage",
        ..QUERY
    };
    let answer = index.search(&ledger, access, query)?;
    let domain: std::collections::BTreeSet<_> =
        (1..=3).map(|i| format!("obj:sample-{i:03}")).collect();
    let witness = CoverageWitness {
        anchor: ledger.current().anchor.clone(),
        authorized_domain: domain.clone(),
        observed_domain: domain,
        excluded_domain: Default::default(),
        continuity: CoverageContinuity::Continuous,
        completeness: Completeness::Complete,
        negative_predicate: answer.coverage_predicate(),
        stop_reason: CoverageStopReason::Complete,
        authorized_generation: 1,
        observed_generation: 1,
    };
    let approved = witness.witness_digest();
    let input = Input::Attested {
        witness: &witness,
        approved,
        spool: &spool,
        max_keys: 3,
    };
    let (checked, decision) = index.review(&ledger, access, query, input)?;
    assert_eq!(checked, answer);
    let Decision::Certified(cert) = decision else {
        return Err("expected an exact metadata certificate".into());
    };
    assert_eq!(cert.keys_checked(), 3);
    assert_eq!(cert.witness(), approved);
    assert_eq!(
        cert.digest(),
        ContentDigest::parse(
            "sha256:b8c843b164272d4072dd2f4fa5119fcc43d8b5e1ffa9642b0dcf0eab2436a26b"
        )?
    );
    assert_eq!(
        index.review(&ledger, access, QUERY, input)?.1,
        Decision::Matches
    );
    assert_eq!(
        index.review(&ledger, access, query, Input::Missing)?.1,
        Decision::Uncertified(Gap::Missing)
    );
    assert_eq!(
        index.review(&ledger, access, query, Input::Restricted)?.1,
        Decision::Uncertified(Gap::Restricted)
    );
    assert_eq!(
        pending.review(&ledger, access, query, input)?.1,
        Decision::Uncertified(Gap::Provisional)
    );
    for other in [
        Query {
            family: "Coverage",
            ..query
        },
        Query { limit: 1, ..query },
        Query {
            max_postings: 1,
            ..query
        },
    ] {
        assert_eq!(
            index.review(&ledger, access, other, input)?.1,
            Decision::Uncertified(Gap::Mismatch)
        );
    }
    let mut rejected = 0;
    for case in 0..12 {
        let mut bad = witness.clone();
        match case {
            0 => bad.continuity = CoverageContinuity::Gapped,
            1 => bad.completeness = Completeness::Partial,
            2 => bad.stop_reason = CoverageStopReason::BudgetExhausted,
            3 => {
                bad.excluded_domain.insert("obj:sample-001".into());
            }
            4 => {
                bad.observed_domain.pop_last();
            }
            5 => {
                bad.authorized_domain.pop_last();
                bad.observed_domain.pop_last();
            }
            6 => bad.observed_generation += 1,
            7 => {
                bad.observed_generation += 1;
                bad.authorized_generation += 1;
            }
            8 => bad.anchor.privacy_epoch += 1,
            9 => bad.negative_predicate = "physical-absence".into(),
            10 => bad.completeness = Completeness::NotObservable,
            _ => bad.continuity = CoverageContinuity::Unknown,
        }
        let changed = Input::Attested {
            witness: &bad,
            approved: bad.witness_digest(),
            spool: &spool,
            max_keys: 3,
        };
        let (_, result) = index.review(&ledger, access, query, changed)?;
        let reason = match case {
            5..=9 => Gap::Mismatch,
            _ => Gap::Incomplete {
                continuity: bad.continuity,
                completeness: bad.completeness,
                stop: bad.stop_reason,
                excluded: case == 3,
                domain_mismatch: case == 4,
            },
        };
        assert_eq!(result, Decision::Uncertified(reason));
        rejected += 1;
    }
    let forged = Input::Attested {
        witness: &witness,
        approved: digest("mismatch"),
        spool: &spool,
        max_keys: 3,
    };
    assert_eq!(
        index.review(&ledger, access, query, forged),
        Err(Error::Unauthorized)
    );
    let over = Input::Attested {
        witness: &witness,
        approved,
        spool: &spool,
        max_keys: 2,
    };
    assert_eq!(
        index.review(&ledger, access, query, over),
        Err(Error::Budget)
    );
    let revoked = Access {
        check: &|| Err(Stop::Revoked),
        ..access
    };
    assert_eq!(
        index.review(&ledger, revoked, query, input),
        Err(Error::Unauthorized)
    );
    let narrow = grant(&ledger, 2)?;
    assert_eq!(
        index.review(
            &ledger,
            Access {
                projection: &narrow,
                ..access
            },
            query,
            input
        ),
        Err(Error::Unauthorized)
    );
    let alternate = Projection::new(
        &ledger.current().anchor,
        digest("grant-2"),
        witness
            .authorized_domain
            .iter()
            .map(|s| ObjectId::parse(s.as_str()))
            .collect::<Result<_, _>>()?,
    )?;
    let alt = Access {
        projection: &alternate,
        ..access
    };
    let (other, _) = Generation::empty(&ledger, alt)?
        .advance(&ledger, alt)?
        .seal(
            &ledger,
            alt,
            ledger.head_history_root(),
            &mut StagingSpool::open(lab.0.join("alternate"), LIMITS)?,
        )?;
    assert_eq!(
        other.review(&ledger, alt, query, input)?.1,
        Decision::Uncertified(Gap::Mismatch)
    );
    let cancelled = Access {
        check: &|| Err(Stop::Cancelled),
        ..access
    };
    assert_eq!(
        index.review(&ledger, cancelled, query, input),
        Err(Error::Cancelled)
    );
    // Sweep through closure reads, per-key checks and the final publication guard.
    use std::sync::atomic::{AtomicUsize, Ordering};
    let mut checkpoints = 0;
    for stop in 1..=20 {
        let calls = AtomicUsize::new(0);
        let check = || {
            if calls.fetch_add(1, Ordering::Relaxed) + 1 == stop {
                Err(Stop::Revoked)
            } else {
                Ok(())
            }
        };
        match index.review(
            &ledger,
            Access {
                check: &check,
                ..access
            },
            query,
            input,
        ) {
            Err(Error::Unauthorized) => checkpoints += 1,
            Ok((_, Decision::Certified(current))) if current == cert => break,
            _ => return Err("revocation failed to stop the review".into()),
        }
    }
    assert_eq!(checkpoints, 9);
    drop(spool);
    drop(ledger);
    let mut ledger = lab.ledger()?;
    let spool = lab.spool()?;
    let recovered = Generation::reopen(&ledger, access, root, &spool)?;
    let input = Input::Attested {
        witness: &witness,
        approved,
        spool: &spool,
        max_keys: 3,
    };
    assert_eq!(
        recovered.review(&ledger, access, query, input)?.1,
        Decision::Certified(cert)
    );
    fs::write(spool.object_path(root), b"torn")?;
    assert_eq!(
        recovered.review(&ledger, access, query, input),
        Err(Error::Unavailable)
    );
    append(&mut ledger, &[3], 2)?;
    assert_eq!(
        recovered.review(&ledger, access, query, input)?.1,
        Decision::Uncertified(Gap::Lagging)
    );
    println!(
        "QUILL transition=coverage-reopened fixture={} pin={} root={root} witness={approved} query={} certificate={} keys={} rejected={rejected} revocations={checkpoints} physical_absence=false",
        checked.watermark.cursor().history_root(),
        checked.watermark.generation().cache_id,
        checked.query,
        cert.digest(),
        cert.keys_checked()
    );
    Ok(())
}

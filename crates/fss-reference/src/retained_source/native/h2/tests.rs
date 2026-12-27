#![forbid(unsafe_code)]

use super::*;

type Test = Result<(), Box<dyn std::error::Error>>;

fn marker(digest: ContentDigest) -> EventEvidence {
    EventEvidence {
        digest,
        class: EvidenceClass::Derived,
        failure_domain: LIVE_EXPLANATION_FAILURE_DOMAIN.to_owned(),
        supports: false,
        relation: EvidenceEdgeRelation::DerivedFrom,
        capsule_digest: None,
        identity_digest: None,
    }
}

#[test]
fn native_explanation_requires_one_exact_non_supporting_marker() -> Test {
    let digest = ContentDigest::sha256(b"native-proof");
    let good = marker(digest);
    assert_eq!(explanation_marker(std::slice::from_ref(&good))?, digest);
    assert!(
        explanation_marker(&[]).is_err(),
        "native absence must not become file fallback"
    );
    assert!(explanation_marker(&[good.clone(), good.clone()]).is_err());
    for case in 0..5 {
        let mut bad = good.clone();
        match case {
            0 => bad.supports = true,
            1 => bad.relation = EvidenceEdgeRelation::Supports,
            2 => bad.capsule_digest = Some(ContentDigest::sha256(b"invented-capsule")),
            3 => bad.identity_digest = Some(ContentDigest::sha256(b"invented-identity")),
            _ => bad.failure_domain = "legacy-file-explanation".to_owned(),
        }
        assert!(explanation_marker(&[bad]).is_err(), "marker case {case}");
    }
    Ok(())
}

#[test]
fn native_explanation_proof_reads_share_one_decreasing_byte_allowance() -> Test {
    let header = b"header".to_vec();
    let header_digest = ContentDigest::sha256(&header);
    let a = vec![3_u8; 17];
    let b = vec![9_u8; 29];
    let objects = BTreeMap::from([
        (ContentDigest::sha256(&a), a),
        (ContentDigest::sha256(&b), b),
    ]);
    let dependencies: Vec<_> = objects.keys().rev().copied().collect();
    let mut allowance = MAX_LIVE_EXPLANATION_BYTES - header.len();
    let mut reads = Vec::new();
    let result = read_dependencies(
        header_digest,
        header.clone(),
        &dependencies,
        &mut |digest, maximum| {
            assert_eq!(maximum, allowance);
            let bytes = objects
                .get(&digest)
                .ok_or(RecordedDecodeError::Unavailable)?
                .clone();
            allowance -= bytes.len();
            reads.push(digest);
            Ok(bytes)
        },
    )?;
    assert_eq!(reads, objects.keys().copied().collect::<Vec<_>>());
    assert_eq!(result.len(), 3);
    assert_eq!(result[0], (header_digest, header));
    Ok(())
}

#[test]
fn native_explanation_dependency_identity_and_object_bounds_precede_io() {
    let header = b"header".to_vec();
    let header_digest = ContentDigest::sha256(&header);
    let one = ContentDigest::sha256(b"one");
    for dependencies in [vec![one, one], vec![header_digest]] {
        let mut calls = 0;
        assert!(
            read_dependencies(header_digest, header.clone(), &dependencies, &mut |_, _| {
                calls += 1;
                Err(RecordedDecodeError::Unavailable)
            })
            .is_err()
        );
        assert_eq!(calls, 0);
    }
    let too_many: Vec<_> = (0..MAX_LIVE_EXPLANATION_OBJECTS)
        .map(|index| ContentDigest::sha256(format!("dependency-{index}").as_bytes()))
        .collect();
    let mut calls = 0;
    assert!(matches!(
        read_dependencies(header_digest, header, &too_many, &mut |_, _| {
            calls += 1;
            Err(RecordedDecodeError::Unavailable)
        }),
        Err(RecordedDecodeError::Limit)
    ));
    assert_eq!(calls, 0);
}

#[test]
fn native_explanation_aggregate_byte_boundary_is_exact() -> Test {
    let header = vec![7_u8; MAX_LIVE_EXPLANATION_BYTES - 4];
    let digest = ContentDigest::sha256(&header);
    let dependency = vec![11_u8; 4];
    let dependency_digest = ContentDigest::sha256(&dependency);
    let good = read_dependencies(
        digest,
        header.clone(),
        &[dependency_digest],
        &mut |_, maximum| {
            assert_eq!(maximum, 4);
            Ok(dependency.clone())
        },
    )?;
    assert_eq!(
        good.iter().map(|(_, bytes)| bytes.len()).sum::<usize>(),
        MAX_LIVE_EXPLANATION_BYTES
    );
    assert!(matches!(
        read_dependencies(digest, header, &[dependency_digest], &mut |_, maximum| {
            assert_eq!(maximum, 4);
            Ok(vec![11_u8; 5])
        }),
        Err(RecordedDecodeError::Limit)
    ));
    Ok(())
}

#[test]
fn native_explanation_missing_changed_and_cancelled_proof_never_succeeds() {
    let header = b"header".to_vec();
    let digest = ContentDigest::sha256(&header);
    let dependency = ContentDigest::sha256(b"required");
    assert!(matches!(
        read_dependencies(digest, header.clone(), &[dependency], &mut |_, _| {
            Err(RecordedDecodeError::Unavailable)
        }),
        Err(RecordedDecodeError::Unavailable)
    ));
    assert!(
        read_dependencies(digest, header.clone(), &[dependency], &mut |_, _| {
            Ok(b"changed".to_vec())
        })
        .is_err()
    );
    assert!(matches!(
        read_dependencies(digest, header, &[dependency], &mut |_, _| {
            Err(RecordedDecodeError::Cancelled)
        }),
        Err(RecordedDecodeError::Cancelled)
    ));
}

#[test]
fn native_explanation_projection_binds_full_bytes_privacy_and_both_revisions() -> Test {
    let anchor = LedgerAnchor::genesis("site:native-h2");
    let current = ContentDigest::sha256(b"reviewed-current");
    let producer = ContentDigest::sha256(b"original-producer");
    let proof = ContentDigest::sha256(b"header");
    let bytes = b"same-length-observation-a".to_vec();
    let objects = vec![(ContentDigest::sha256(&bytes), bytes)];
    let privacy = vec![NativeExplanationPrivacyBinding {
        sensor_id: SensorId::parse("sensor:a")?,
        policy_digest: Some(ContentDigest::sha256(b"mask")),
        policy_generation: Some(1),
        binding_digest: ContentDigest::sha256(b"binding"),
    }];
    let pointers = vec![proof];
    let base = seal_projection(
        &anchor, current, producer, proof, &objects, &privacy, &pointers,
    )?;
    for case in 0..8 {
        let mut a = anchor.clone();
        let mut c = current;
        let mut p = producer;
        let mut h = proof;
        let mut o = objects.clone();
        let mut m = privacy.clone();
        let mut refs = pointers.clone();
        match case {
            0 => a.privacy_epoch += 1,
            1 => c = ContentDigest::sha256(b"another-current"),
            2 => p = ContentDigest::sha256(b"another-producer"),
            3 => h = ContentDigest::sha256(b"another-header"),
            4 => o[0].1 = b"same-length-observation-b".to_vec(),
            5 => m[0].policy_generation = Some(2),
            6 => m[0].sensor_id = SensorId::parse("sensor:b")?,
            _ => refs.push(ContentDigest::sha256(b"another-proof")),
        }
        assert_ne!(
            seal_projection(&a, c, p, h, &o, &m, &refs)?,
            base,
            "projection case {case}"
        );
    }
    Ok(())
}

#![forbid(unsafe_code)]
//! GRAPH-INV-006. A completed search can still leave an objective unsupported.
#[path = "common/temporal_snapshot.rs"]
pub mod journal;

use fss_core::{ContentDigest, GraphAlgorithmWitness, TimestampNs, reference_contract_basis};
use fss_graph_algorithms::{
    CoverageObservation, SensorCoverageProjection,
    coverage::{CoverageBuildLimits, CoverageProjectionBuilder},
    projection::{GraphUniverse, ProjectionAuthorityScope},
    projection_runner::{
        AuthorizedRunError, run_set_cover_on_snapshot as cover,
        run_submodular_on_snapshot as select,
    },
    set_cover::{CoverBudget, CoverMethod, CoverStatus, RetainedCoverage},
    snapshot_view::{
        CommittedGraphRead, GraphSnapshotCatalog, SnapshotPublicationReceipt, SnapshotViewError,
    },
};

type Test<T = ()> = Result<T, Box<dyn std::error::Error>>;
const SITE: &str = "site:graph-time";
const LIMIT: CoverBudget = CoverBudget {
    max_work_units: 1_000,
    max_output_entries: 64,
};
const CAMERAS: [&str; 3] = ["a", "b", "c"];
const ZONES: [&str; 6] = ["z0", "z1", "z2", "z3", "z4", "z5"];

fn observation(sensor: &str, zone: &str, witnesses: u64) -> CoverageObservation {
    CoverageObservation {
        sensor_id: sensor.into(),
        zone_scope: zone.into(),
        witnesses,
    }
}

fn domain(seed: u32) -> Test<RetainedCoverage> {
    // A covers four. B and C can cover all six together. Greedy spends
    // a slot on A and cannot close the final gap with its second slot.
    let (n, masks) = if seed < 32 {
        (2, vec![seed & 3, (seed >> 2) & 3])
    } else {
        (6, vec![0b001111, 0b010011, 0b101100])
    };
    let mut facts = Vec::new();
    let mut costs = std::collections::BTreeMap::new();
    for (&sensor, mask) in CAMERAS.iter().zip(masks) {
        for (j, zone) in ZONES[..n].iter().enumerate() {
            facts.push(observation(sensor, zone, u64::from(mask & (1 << j) != 0)));
        }
        costs.insert(sensor.to_owned(), 1);
    }
    let mut incremental = CoverageProjectionBuilder::new(SITE, CoverageBuildLimits::default())?;
    for fact in facts.iter().rev() {
        incremental.push(fact)?;
    }
    let projection = SensorCoverageProjection::build(SITE, &facts)?;
    assert_eq!(incremental.finish()?, projection);
    let zones: Vec<_> = ZONES[..n].iter().map(|z| z.to_string()).collect();
    let objective =
        RetainedCoverage::new(projection, &zones, &[], &[], if n == 6 { 2 } else { 1 })?;
    if (16..32).contains(&seed) || seed == 33 {
        let utilities = zones.into_iter().map(|z| (z, 1)).collect();
        Ok(objective.with_costs(&utilities, &costs, if n == 6 { 2 } else { 1 })?)
    } else {
        Ok(objective)
    }
}

fn bits(ids: &[String], domain: &[&str]) -> Test<u32> {
    let mut mask = 0;
    for id in ids {
        let i = domain
            .iter()
            .position(|s| *s == id)
            .ok_or("unexpected identity")?;
        assert_eq!(mask & (1 << i), 0);
        mask |= 1 << i;
    }
    Ok(mask)
}

#[test]
fn selected_support_and_gaps_are_complementary_after_replay() -> Test {
    let lab = journal::Journal::new("support")?;
    let basis = reference_contract_basis();
    let auth = ProjectionAuthorityScope::active_for(GraphUniverse::HVis, 7, 1);
    let mut catalog = GraphSnapshotCatalog::new();
    let mut previous = None;
    for seed in 0..34 {
        let mut ledger = lab.open()?;
        let input = domain(seed)?;
        let batch = journal::commit_revision(
            &mut ledger,
            input.record_digest(&basis)?,
            &format!("cover-{seed}"),
            "object:coverage",
            "coverage_projection",
        )?;
        drop(ledger);
        let reopened = lab.open()?;
        reopened.verify_durable_head()?;
        let head = reopened.authoritative_ledger()?;
        let read = CommittedGraphRead {
            head: &head,
            basis: &basis,
            at: TimestampNs(15),
        };
        let published = catalog.publish_coverage(
            read,
            &batch,
            &batch.deltas[0].object_id,
            input,
            &auth,
            &|| false,
        )?;
        let mut wire = published.to_canonical_bytes()?;
        assert_eq!(
            SnapshotPublicationReceipt::from_canonical_bytes(&wire)?,
            published
        );
        wire[20] ^= 1;
        assert!(SnapshotPublicationReceipt::from_canonical_bytes(&wire).is_err());
        assert!(!published.coverage_declared_complete);
        let view = catalog.acquire_view(GraphUniverse::HVis, &auth, false)?;
        if let Some(old) = previous.as_ref() {
            assert!(matches!(
                cover(
                    old,
                    &catalog,
                    &auth,
                    read,
                    CoverMethod::Greedy,
                    LIMIT,
                    &|| false
                ),
                Err(AuthorizedRunError::StaleSnapshot(_))
            ));
        }
        let run_unit = |method| cover(&view, &catalog, &auth, read, method, LIMIT, &|| false);
        let run_weighted = || select(&view, &catalog, &auth, read, LIMIT, &|| false);
        let (w, selected, missing, unsupported, provided, status) = if (16..32).contains(&seed)
            || seed == 33
        {
            // Running the unit-cost method must not bypass the price ceiling.
            assert!(run_unit(CoverMethod::Greedy).is_err());
            let receipt = run_weighted()?;
            assert!(
                !receipt.grants_effect_authority && !receipt.absence_boundary.certifies_absence()
            );
            let result = &receipt.result;
            assert_eq!(result.cost_units(), result.selected().len() as u64);
            assert_eq!(result.utility(), result.certificate().len() as u64);
            (
                receipt.witness()?,
                result.selected().to_vec(),
                result.uncovered().to_vec(),
                result.uncoverable().to_vec(),
                result.certificate().to_vec(),
                result.stop().as_str(),
            )
        } else {
            assert!(run_weighted().is_err());
            let receipt = run_unit(CoverMethod::Greedy)?;
            assert!(
                !receipt.grants_effect_authority && !receipt.absence_boundary.certifies_absence()
            );
            let result = &receipt.result;
            let exact = run_unit(CoverMethod::ExactSmall)?;
            assert_eq!(result.uncoverable(), exact.result.uncoverable());
            if result.status() == CoverStatus::Covered {
                assert_eq!(exact.result.status(), CoverStatus::Covered);
            }
            if seed == 32 {
                assert_eq!(exact.result.selected(), &["b", "c"]);
                assert_eq!(exact.result.status(), CoverStatus::Covered);
                assert_eq!(result.status(), CoverStatus::HeuristicIncomplete);
            }
            (
                receipt.witness()?,
                result.selected().to_vec(),
                result.uncovered().to_vec(),
                result.uncoverable().to_vec(),
                result.certificate().to_vec(),
                result.status().as_str(),
            )
        };
        if seed >= 32 {
            assert_eq!(selected, &["a", "b"]);
            assert_eq!(missing, &["z5"]);
        }
        let mut certified = 0;
        for row in provided {
            assert!(selected.contains(&row.set_id));
            let camera = bits(&[row.set_id], &CAMERAS)?.trailing_zeros();
            let bit = bits(&[row.element], &ZONES)?;
            let original = if seed < 32 {
                (seed >> (2 * camera)) & 3
            } else {
                [15, 19, 44][camera as usize]
            };
            assert_ne!(original & bit, 0, "provider never observed this zone");
            assert_eq!(certified & bit, 0);
            certified |= bit;
        }
        let gap = bits(&missing, &ZONES)?;
        assert_eq!(gap & certified, 0);
        assert_eq!(gap | certified, if seed >= 32 { 63 } else { 3 });
        let json = w.to_canonical_json("generation:clock-1", "generation:coverage-1")?;
        assert_eq!(GraphAlgorithmWitness::from_json(&json)?, w);
        println!(
            concat!(
                "SUPPORT {{\"seed\":{},\"basis\":\"{}\",\"batch\":\"{}\",\"history\":\"{}\",",
                "\"projection\":\"{}\",\"publication\":{},\"authorityGeneration\":{},",
                "\"workLimit\":{},\"outputLimit\":{},\"outcome\":\"{}\",\"selected\":{},",
                "\"supported\":{},\"uncovered\":{},\"unsupported\":{},\"proof\":\"{}\",\"algorithm\":{}}}"
            ),
            seed,
            basis.basis_digest(),
            batch.computed_digest(),
            view.history_root(),
            published.projection_digest,
            published.view_generation,
            published.authority_generation,
            LIMIT.max_work_units,
            LIMIT.max_output_entries,
            status,
            bits(&selected, &CAMERAS)?,
            certified,
            gap,
            bits(&unsupported, &ZONES)?,
            w.digest(),
            json
        );
        previous = Some(view);
    }
    Ok(())
}

#[test]
fn same_topology_different_facts_missing_zones_and_revocation() -> Test {
    let lab = journal::Journal::new("cover-faults")?;
    let mut ledger = lab.open()?;
    let basis = reference_contract_basis();
    let input = |site: &str, count| {
        RetainedCoverage::new(
            SensorCoverageProjection::build(
                site,
                &[observation("a", "z0", count), observation("b", "z1", 0)],
            )?,
            &["z0".into(), "z1".into(), "z2".into()],
            &[],
            &[],
            2,
        )
    };
    let original = input(SITE, 1)?;
    let batch = journal::commit_revision(
        &mut ledger,
        original.record_digest(&basis)?,
        "fault",
        "object:coverage",
        "coverage_projection",
    )?;
    let head = ledger.authoritative_ledger()?;
    let read = CommittedGraphRead {
        head: &head,
        basis: &basis,
        at: TimestampNs(10),
    };
    let auth = ProjectionAuthorityScope::active_for(GraphUniverse::HVis, 7, 1);
    let mut catalog = GraphSnapshotCatalog::new();
    let id = &batch.deltas[0].object_id;
    catalog.publish_coverage(read, &batch, id, original.clone(), &auth, &|| false)?;
    let view = catalog.acquire_view(GraphUniverse::HVis, &auth, false)?;
    for substitute in [input(SITE, 2)?, input(SITE, 0)?, input("other-site", 1)?] {
        assert!(matches!(
            catalog.publish_coverage(read, &batch, id, substitute, &auth, &|| false),
            Err(SnapshotViewError::AuthorityMismatch(_))
        ));
    }
    for name in ["a", "sensor/a", "camera/a", "zone/z1", "cell/z2", "z2"] {
        let mut hidden = auth.clone();
        hidden.redacted_node_ids.insert(name.into());
        assert!(matches!(
            catalog.publish_coverage(read, &batch, id, original.clone(), &hidden, &|| false),
            Err(SnapshotViewError::AuthorityMismatch(_))
        ));
        assert!(
            cover(
                &view,
                &catalog,
                &hidden,
                read,
                CoverMethod::Greedy,
                LIMIT,
                &|| false
            )
            .is_err()
        );
    }
    assert!(matches!(
        catalog.publish_coverage(read, &batch, id, original, &auth, &|| true),
        Err(SnapshotViewError::Cancelled)
    ));
    let mut drift = basis.clone();
    drift.operation_registry_digest = ContentDigest::sha256(b"drift");
    for bad in [
        CommittedGraphRead {
            at: TimestampNs(21),
            ..read
        },
        CommittedGraphRead {
            basis: &drift,
            ..read
        },
    ] {
        assert!(
            cover(
                &view,
                &catalog,
                &auth,
                bad,
                CoverMethod::Greedy,
                LIMIT,
                &|| false
            )
            .is_err()
        );
    }
    let result = cover(
        &view,
        &catalog,
        &auth,
        read,
        CoverMethod::Greedy,
        LIMIT,
        &|| false,
    )?;
    assert_eq!(result.result.status(), CoverStatus::Uncoverable);
    assert_eq!(result.result.uncoverable(), &["z1", "z2"]);
    for budget in [
        CoverBudget {
            max_work_units: result.result.counters().work_units() - 1,
            ..LIMIT
        },
        CoverBudget {
            max_output_entries: 0,
            ..LIMIT
        },
    ] {
        assert!(matches!(
            cover(
                &view,
                &catalog,
                &auth,
                read,
                CoverMethod::Greedy,
                budget,
                &|| false
            ),
            Err(AuthorizedRunError::Cover(_))
        ));
    }
    let polls = std::cell::Cell::new(0);
    assert!(matches!(
        cover(
            &view,
            &catalog,
            &auth,
            read,
            CoverMethod::Greedy,
            LIMIT,
            &|| {
                polls.set(polls.get() + 1);
                polls.get() > 5
            }
        ),
        Err(AuthorizedRunError::Cancelled)
    ));
    catalog.revoke_universe(GraphUniverse::HVis, "expired")?;
    assert!(
        cover(
            &view,
            &catalog,
            &auth,
            read,
            CoverMethod::Greedy,
            LIMIT,
            &|| false
        )
        .is_err()
    );
    Ok(())
}

#[test]
fn corrupt_projection_inexact_aggregation_and_vacuous_objectives_are_rejected() -> Test {
    let empty = SensorCoverageProjection::build(SITE, &[])?;
    assert!(RetainedCoverage::new(empty, &[], &[], &[], 0).is_err());
    assert!(
        SensorCoverageProjection::build(
            SITE,
            &[observation("a", "z0", u64::MAX), observation("a", "z0", 1)]
        )
        .is_err()
    );
    let mut p = SensorCoverageProjection::build(SITE, &[observation("a", "z0", 1)])?;
    p.witnesses.clear();
    assert!(RetainedCoverage::new(p, &["z0".into()], &[], &[], 1).is_err());
    Ok(())
}

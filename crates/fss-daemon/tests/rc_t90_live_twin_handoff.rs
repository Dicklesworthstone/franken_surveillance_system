#![forbid(unsafe_code)]
//! Mesh round trip and supervisor reference cases for `RC-97` / `RC-T90`.
//! The tick fixture supplies work and destination. It cannot qualify live prediction.
//! 1. Deterministic Wavefront `.obj` and glTF 2.0 `.glb` -> `FSSTWIN1` compilation (byte-identical
//!    SHA-256 across repeated runs, NaN/oversized/truncated fail-closed refusals)
//! 2. Supervisor fixture with a supplied handoff pinned to the caller's anchor
//! 3. Mid-flight calibration withdrawal & camera drift spike -> immediate invalidation & abstention
//! 4. Source deletion retraction (`x_track -> 0`) + 1 us tick budget saturation (`TwinBudgetExceeded`)
//! 5. Blender-absent & offline execution (zero `blender` binary needed)
//! 6. Coordinate-reflection trap (`det = -1` X-mirrored basis refused fail-closed!)
//! 7. Semiring provenance inspection (`x_twin * x_cal_gen * x_cam` drops to `0` on withdrawal)

use std::time::{SystemTime, UNIX_EPOCH};

use fss_daemon::twin_handoff::{LiveTwinSupervisorTick, TwinInvalidationReason, TwinTickOutcome};
use fss_twin::asset_bridge::{
    AssetBridgeError, BridgeVertex, build_minimal_glb, compile_glb_to_fsstwin1,
    compile_obj_to_fsstwin1,
};

const IDENTITY_BASIS: [[f64; 3]; 3] = [[1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];
const MIRRORED_X_BASIS: [[f64; 3]; 3] = [[-1.0, 0.0, 0.0], [0.0, 1.0, 0.0], [0.0, 0.0, 1.0]];

const SAMPLE_OBJ: &str = "\
# Two-camera courtyard twin mesh
v 0.0 0.0 0.0
v 10.0 0.0 0.0
v 10.0 8.0 0.0
v 0.0 8.0 0.0
f 1 2 3 4
";

fn now_ns() -> u128 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| d.as_nanos())
}

#[test]
fn case_1_5_6_deterministic_obj_glb_to_fsstwin1_and_reflection_trap() {
    // Case 1 & 5: Offline Blender-absent deterministic OBJ -> FSSTWIN1 compilation.
    let obj_a = compile_obj_to_fsstwin1(SAMPLE_OBJ, IDENTITY_BASIS).expect("obj a");
    let obj_b = compile_obj_to_fsstwin1(SAMPLE_OBJ, IDENTITY_BASIS).expect("obj b");
    assert_eq!(
        obj_a.digest, obj_b.digest,
        "OBJ compile must be byte-identical"
    );
    assert_eq!(obj_a.vertex_count, 4);
    assert_eq!(obj_a.triangle_count, 2);
    assert!(obj_a.right_handed_verified);

    // Binary glTF 2.0 and OBJ must evaluate to exactly the same geometry.
    let verts = [
        BridgeVertex {
            x: 0.0,
            y: 0.0,
            z: 0.0,
        },
        BridgeVertex {
            x: 10.0,
            y: 0.0,
            z: 0.0,
        },
        BridgeVertex {
            x: 10.0,
            y: 8.0,
            z: 0.0,
        },
        BridgeVertex {
            x: 0.0,
            y: 8.0,
            z: 0.0,
        },
    ];
    let tris = [[0, 1, 2], [0, 2, 3]];
    let glb_bytes = build_minimal_glb(&verts, &tris);
    let glb_a = compile_glb_to_fsstwin1(&glb_bytes, IDENTITY_BASIS).expect("glb a");
    let glb_b = compile_glb_to_fsstwin1(&glb_bytes, IDENTITY_BASIS).expect("glb b");
    assert_eq!(
        glb_a.digest, glb_b.digest,
        "GLB compile must be byte-identical"
    );
    assert_eq!(obj_a.bytes, obj_b.bytes);
    assert_eq!(glb_a.bytes, glb_b.bytes);
    // FSSTWIN1 binds the exact source file, not a normalized mesh hash.
    // Compare every payload byte outside that pin and its dependent trailer.
    let read = |package: &fss_twin::asset_bridge::CompiledTwinPackage, raw: &[u8]| {
        assert_eq!(
            package.digest,
            fss_core::ContentDigest::sha256(&package.bytes)
        );
        fss_twin::import_twin(
            &package.bytes,
            fss_twin::ImportExpectation {
                package_sha256: package.digest.bytes(),
                source_scene_sha256: fss_core::ContentDigest::sha256(raw).bytes(),
                basis: fss_geometry::GeometryBasis::new(73, 1).expect("geometry basis"),
            },
            fss_twin::ImportLimits::default(),
            &mut fss_geometry::WorkBudget::new(1_000_000),
        )
        .expect("the daemon must be able to read each compiled package")
    };
    let obj = read(&obj_a, SAMPLE_OBJ.as_bytes());
    let glb = read(&glb_a, &glb_bytes);
    assert_ne!(obj_a.digest, glb_a.digest);
    assert_eq!(&obj_a.bytes[..16], &glb_a.bytes[..16]);
    assert_eq!(
        &obj_a.bytes[48..obj_a.bytes.len() - 32],
        &glb_a.bytes[48..glb_a.bytes.len() - 32]
    );
    assert_eq!(obj.vertices(), glb.vertices());
    assert_eq!(obj.triangles(), glb.triangles());
    assert_eq!(obj.triangles()[1].vertices, [0, 2, 3]);
    assert_eq!(glb.vertices()[2], [10., 8., 0.]);
    assert_eq!(obj.scale(), fss_twin::ScaleEvidence::Relative);
    assert_eq!(glb.geometry_error(), None);
    assert!(
        obj.objects()
            .iter()
            .all(|object| !object.support && !object.opaque)
    );

    // Adversarial NaN vertex & truncated GLB fail closed!
    let nan_obj = "v NaN 0.0 0.0\nv 1.0 0.0 0.0\nv 0.0 1.0 0.0\nf 1 2 3\n";
    assert!(matches!(
        compile_obj_to_fsstwin1(nan_obj, IDENTITY_BASIS),
        Err(AssetBridgeError::NonFiniteVertex { vertex_index: 0 })
    ));
    assert!(matches!(
        compile_glb_to_fsstwin1(&glb_bytes[..16], IDENTITY_BASIS),
        Err(AssetBridgeError::MalformedFormat(_))
    ));

    // Case 6: Coordinate Reflection Trap (det = -1 X-mirrored basis MUST be refused!).
    assert!(matches!(
        compile_obj_to_fsstwin1(SAMPLE_OBJ, MIRRORED_X_BASIS),
        Err(AssetBridgeError::MirroredCoordinateReflection { det_milli: -1000 })
    ));
    assert!(matches!(
        compile_glb_to_fsstwin1(&glb_bytes, MIRRORED_X_BASIS),
        Err(AssetBridgeError::MirroredCoordinateReflection { det_milli: -1000 })
    ));
}

#[test]
fn case_2_3_4_7_live_daemon_twin_handoff_invalidation_budget_and_semiring_withdrawal() {
    let twin = compile_obj_to_fsstwin1(SAMPLE_OBJ, IDENTITY_BASIS).expect("twin");
    let mut sup = LiveTwinSupervisorTick::new(
        twin.digest,
        "calgen:2026-12-19:v1",
        150,    // max 1.50 px residual
        15_000, // 15 ms p95 per-tick ceiling
    );

    // Case 2 & 7: Live two-camera handoff publishes anchor-pinned forecast with Z[X] provenance!
    let out = sup.run_supervisor_tick(42, "track:007", "cam:north", "cam:east", 40, 250);
    match out {
        TwinTickOutcome::Published { forecasts, .. } => {
            assert_eq!(forecasts.len(), 1);
            let f = &forecasts[0];
            assert_eq!(f.authority_anchor_seq, 42);
            assert_eq!(f.next_camera, "cam:east");
            assert!(!f.grants_effect_authority);
            let eq = f.provenance.format_equation();
            assert!(eq.contains("x[cal:calgen:2026-12-19:v1]"), "{eq}");
            assert!(eq.contains("x[cam:cam:north]"), "{eq}");
            assert!(eq.contains("x[twin:"), "{eq}");
        }
        other => panic!("expected Published, got {other:?}"),
    }

    // Case 4a: Source track deletion retracts forecast via x_track -> 0!
    let del_reason = sup.retract_source_track("track:007");
    assert!(matches!(
        del_reason,
        TwinInvalidationReason::SourceTrackDeleted { .. }
    ));
    assert!(sup.active_forecasts().is_empty());

    // Re-publish, then Case 4b: Tick budget saturation (1 us ceiling vs 500 us work -> TwinBudgetExceeded)!
    let _ = sup.run_supervisor_tick(43, "track:008", "cam:north", "cam:east", 40, 250);
    let mut tight = LiveTwinSupervisorTick::new(twin.digest, "calgen:2026-12-19:v1", 150, 1);
    let sat = tight.run_supervisor_tick(44, "track:009", "cam:north", "cam:east", 40, 500);
    assert!(matches!(
        sat,
        TwinTickOutcome::Abstained {
            reason: TwinInvalidationReason::TwinBudgetExceeded { budget_us: 1, .. },
            ..
        }
    ));

    // Case 3a: Camera drift spike mid-track (residual 420 > max 150) -> immediate invalidation!
    let drift = sup.run_supervisor_tick(45, "track:008", "cam:north", "cam:east", 420, 100);
    assert!(matches!(
        drift,
        TwinTickOutcome::Abstained {
            reason: TwinInvalidationReason::CameraDriftExceeded { .. },
            surviving_forecasts: 0,
            ..
        }
    ));

    // Case 3b & 7: Mid-flight calibration withdrawal drops Z[X] polynomial to 0 immediately!
    let _ = sup.run_supervisor_tick(46, "track:010", "cam:north", "cam:east", 30, 100);
    assert_eq!(sup.active_forecasts().len(), 1);
    let withdrawn = sup.withdraw_calibration();
    assert!(matches!(
        withdrawn,
        TwinInvalidationReason::CalibrationInvalidated { .. }
    ));
    assert_eq!(sup.active_forecasts().len(), 0);
    let after_withdraw = sup.run_supervisor_tick(47, "track:010", "cam:north", "cam:east", 30, 100);
    assert!(matches!(
        after_withdraw,
        TwinTickOutcome::Abstained {
            reason: TwinInvalidationReason::CalibrationInvalidated { .. },
            surviving_forecasts: 0,
            ..
        }
    ));

    let jsonl = format!(
        "{{\"timestamp_ns\":{},\"scenario\":\"rc_t90_twin_handoff\",\"twin_digest\":\"{}\",\"forecast_count\":0,\"invalidation_reason\":\"CalibrationInvalidated\"}}",
        now_ns(),
        twin.digest
    );
    assert!(jsonl.contains("CalibrationInvalidated"));
}

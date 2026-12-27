#![forbid(unsafe_code)]
//! RC-97. Compare the authoring bridge to the independent encoder and native reader.
use fss_core::ContentDigest;
use fss_geometry::{GeometryBasis, GeometryError, Ray, WorkBudget};
use fss_twin::asset_bridge::{
    AssetBridgeError, BridgeVertex, CompiledTwinPackage, MeshFormat, MeshPolicy, build_minimal_glb,
    compile_glb_to_fsstwin1, compile_mesh, compile_obj_to_fsstwin1,
};
use fss_twin::{
    ImportExpectation, ImportLimits, PropertyTwin, ScaleEvidence, SupportNetwork, SurfaceKind,
    TwinError, import_twin,
};
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};

type Test = Result<(), Box<dyn std::error::Error>>;
const IDENTITY: [[f64; 3]; 3] = [[1., 0., 0.], [0., 1., 0.], [0., 0., 1.]];
const TO_Z: [[f64; 3]; 3] = [[1., 0., 0.], [0., 0., -1.], [0., 1., 0.]];
const OBJ: &str = "# asymmetric\nv -0 0 0\nv 5 0 0\nv 5 3 0\nv 0 3 0\nf -4 -3 -2 -1\n";

fn walk() -> MeshPolicy<'static> {
    MeshPolicy {
        object: "ground",
        feature: "walk",
        epoch: "epoch-7",
        surface: SurfaceKind::PedestrianPath,
        support: true,
        opaque: true,
        declared_metres: true,
    }
}

fn read(pkg: &CompiledTwinPackage, source: &[u8]) -> Result<PropertyTwin, TwinError> {
    import_twin(
        &pkg.bytes,
        ImportExpectation {
            package_sha256: pkg.digest.bytes(),
            source_scene_sha256: ContentDigest::sha256(source).bytes(),
            basis: GeometryBasis::new(3, 7)?,
        },
        ImportLimits::default(),
        &mut WorkBudget::new(1_000_000),
    )
}

#[test]
fn exact_source_and_declared_geometry_reach_queries() -> Test {
    let mut work = WorkBudget::new(1_000_000);
    let pkg = compile_mesh(OBJ.as_bytes(), MeshFormat::Obj, IDENTITY, walk(), &mut work)?;
    // Independently encoded with scripts/twin_interchange.py. The installed
    // CLI regression reconstructs all these bytes from the public fields.
    assert_eq!(pkg.bytes.len(), 375);
    assert_eq!(
        pkg.digest.to_string(),
        "sha256:00b84f97466c39566d1558fe17ddb11aee9a55dd367494db616e426cd8fbff26"
    );
    assert_eq!(
        pkg,
        compile_mesh(OBJ.as_bytes(), MeshFormat::Obj, IDENTITY, walk(), &mut work)?
    );
    let site = read(&pkg, OBJ.as_bytes())?;
    assert_eq!(site.observation_epoch(), "epoch-7");
    assert_eq!(site.geometry_error(), None);
    assert_eq!(
        site.scale(),
        ScaleEvidence::Estimated {
            metres_per_unit: 1.,
            error: None
        }
    );
    assert!(matches!(
        read(&pkg, b"different source"),
        Err(TwinError::Basis)
    ));
    let ray = Ray::new([1., 2., 4.], [0., 0., -1.])?;
    let hits = site
        .mesh()
        .support_hits(site.basis(), ray, 0., 8., 4, &mut work)?;
    assert_eq!(hits.len(), 1);
    assert_eq!(hits[0].triangle, 1);
    assert!((hits[0].distance - 4.0).abs() < 1e-12);
    let (object, feature) = site
        .triangle_identity(1)
        .ok_or("missing triangle mapping")?;
    assert_eq!(object.id, "ground");
    assert_eq!(feature.id, "walk");
    assert!(site.mesh().segment_occluded(
        site.basis(),
        [1., 2., 4.],
        [1., 2., -4.],
        0.01,
        &mut work
    )?);
    let network = SupportNetwork::compile(&site, 2, &mut work)?;
    assert_eq!((network.support_count(), network.portal_count()), (2, 1));
    let bare = compile_obj_to_fsstwin1(OBJ, IDENTITY)?;
    let unclassified = read(&bare, OBJ.as_bytes())?;
    assert_ne!(bare.digest, pkg.digest);
    assert_eq!(unclassified.vertices(), site.vertices());
    assert_eq!(unclassified.scale(), ScaleEvidence::Relative);
    assert!(
        unclassified
            .mesh()
            .support_hits(unclassified.basis(), ray, 0., 8., 4, &mut work)?
            .is_empty()
    );
    Ok(())
}

fn glb() -> Vec<u8> {
    let vertices = [[0., 0., 0.], [5., 0., 0.], [5., 0., -3.], [0., 0., -3.]]
        .map(|[x, y, z]| BridgeVertex { x, y, z });
    build_minimal_glb(&vertices, &[[0, 1, 2], [0, 2, 3]])
}

#[test]
fn glb_y_up_preserves_winding_and_source_identity() -> Test {
    let raw = glb();
    let pkg = compile_glb_to_fsstwin1(&raw, TO_Z)?;
    assert_eq!(pkg, compile_glb_to_fsstwin1(&raw, TO_Z)?);
    let a = read(&pkg, &raw)?;
    let b = read(&compile_obj_to_fsstwin1(OBJ, IDENTITY)?, OBJ.as_bytes())?;
    assert_eq!(a.vertices(), b.vertices());
    assert_eq!(a.triangles(), b.triangles());
    assert_ne!(a.source_scene_digest(), b.source_scene_digest());
    assert_ne!(a.digest(), b.digest());
    let shifted = compile_obj_to_fsstwin1(&OBJ.replace("5 3", "5.000001 3"), IDENTITY)?;
    assert_ne!(b.digest(), shifted.digest.bytes());
    assert_ne!(
        read(&shifted, OBJ.replace("5 3", "5.000001 3").as_bytes())?.vertices(),
        b.vertices()
    );
    for n in 0..raw.len() {
        assert!(
            compile_glb_to_fsstwin1(&raw[..n], TO_Z).is_err(),
            "prefix {n}"
        );
    }
    Ok(())
}

#[test]
fn wrong_shapes_and_incomplete_work_never_produce_a_package() -> Test {
    for face in ["1 2 2", "1 2 6", "1 2 3 2", "1 3 2 4", "1 2 3 0", "1// 2 3"] {
        assert!(compile_obj_to_fsstwin1(&OBJ.replace("-4 -3 -2 -1", face), IDENTITY).is_err());
    }
    let collinear = "v 0 0 0\nv 2 0 0\nv 4 0 0\nf 1 2 3\n";
    assert!(matches!(
        compile_obj_to_fsstwin1(collinear, IDENTITY),
        Err(AssetBridgeError::InvalidTriangle {
            triangle_index: 0,
            cause: GeometryError::Degenerate
        })
    ));
    let mut reflected = IDENTITY;
    reflected[0][0] = -1.;
    assert!(matches!(
        compile_glb_to_fsstwin1(&glb(), reflected),
        Err(AssetBridgeError::MirroredCoordinateReflection { .. })
    ));
    let raw = glb();
    for (bytes, format) in [
        (OBJ.as_bytes(), MeshFormat::Obj),
        (raw.as_slice(), MeshFormat::Glb),
    ] {
        let build = |work: &mut WorkBudget<'_>| compile_mesh(bytes, format, IDENTITY, walk(), work);
        let mut work = WorkBudget::new(1_000_000);
        let expected = build(&mut work)?;
        assert_eq!(build(&mut WorkBudget::new(work.used()))?, expected);
        assert_eq!(
            build(&mut WorkBudget::new(work.used() - 1)),
            Err(AssetBridgeError::Work(GeometryError::BudgetExhausted))
        );
        let stop = AtomicBool::new(true);
        assert_eq!(
            build(&mut WorkBudget::cancellable(work.used(), &stop)),
            Err(AssetBridgeError::Work(GeometryError::Cancelled))
        );
        let polls = AtomicUsize::new(0);
        let interrupt = || polls.fetch_add(1, Ordering::Relaxed) >= 5;
        assert_eq!(
            build(&mut WorkBudget::with_cancellation_probe(
                work.used(),
                &interrupt
            )),
            Err(AssetBridgeError::Work(GeometryError::Cancelled))
        );
    }
    Ok(())
}

#[test]
fn support_rejects_duplicate_faces_and_ambiguous_edges() {
    use fss_twin::NavigationError;
    let compile = |suffix: &str| {
        compile_mesh(
            format!("{OBJ}{suffix}").as_bytes(),
            MeshFormat::Obj,
            IDENTITY,
            walk(),
            &mut WorkBudget::new(1_000_000),
        )
    };
    assert_eq!(
        compile("f 3 2 1\n"),
        Err(AssetBridgeError::InvalidSupport {
            triangle_index: 2,
            cause: NavigationError::DuplicateFace,
        })
    );
    assert_eq!(
        compile("v 0 0 1\nf 1 3 5\n"),
        Err(AssetBridgeError::InvalidSupport {
            triangle_index: 2,
            cause: NavigationError::NonManifold,
        })
    );
}

// An independent GLB, ordered indices first. There is an accessor offset,
// a view offset, 4 bytes of vertex stride padding and 16-bit indices.
const MANIFEST: &str = r#"{
  "asset": {"version":"2.0"},
  "meshes": [{"primitives":[{"indices":0,"attributes":{"POSITION":1}}]}],
  "buffers": [{"byteLength":56}],
  "bufferViews": [{"buffer":0,"byteLength":8},
                  {"buffer":0,"byteOffset":8,"byteLength":48,"byteStride":16}],
  "accessors": [{"bufferView":0,"byteOffset":2,"componentType":5123,"count":3,"type":"SCALAR"},
                {"bufferView":1,"componentType":5126,"count":3,"type":"VEC3","min":[0,0,0],"max":[5,3,0]}]
}"#;

fn independent_glb(manifest: &str) -> Vec<u8> {
    let mut json = manifest.as_bytes().to_vec();
    json.resize(json.len().next_multiple_of(4), b' ');
    let mut blob = b"glTF\x02\0\0\0".to_vec();
    blob.extend_from_slice(&((28 + json.len() + 56) as u32).to_le_bytes());
    blob.extend_from_slice(&(json.len() as u32).to_le_bytes());
    blob.extend_from_slice(b"JSON");
    blob.extend_from_slice(&json);
    blob.extend_from_slice(&56_u32.to_le_bytes());
    blob.extend_from_slice(b"BIN\0");
    for i in [400_u16, 0, 1, 2] {
        blob.extend_from_slice(&i.to_le_bytes());
    }
    for word in [0.0_f32, 0., 0., 9., 5., 0., 0., 9., 5., 3., 0., 9.] {
        blob.extend_from_slice(&word.to_le_bytes());
    }
    blob
}

#[test]
fn declared_accessors_control_decoding_and_unsupported_geometry_refuses() -> Test {
    let blob = independent_glb(MANIFEST);
    let good = compile_glb_to_fsstwin1(&blob, IDENTITY)?;
    let site = read(&good, &blob)?;
    assert_eq!(site.vertices(), &[[0., 0., 0.], [5., 0., 0.], [5., 3., 0.]]);
    assert_eq!(site.triangles()[0].vertices, [0, 1, 2]);
    for (from, to) in [
        (r#""byteOffset":2"#, r#""byteOffset":1"#),
        (r#""byteStride":16"#, r#""byteStride":10"#),
        (r#""byteLength":48"#, r#""byteLength":43"#),
        (r#""byteLength":56"#, r#""byteLength":55"#),
        (r#""byteLength":8"#, r#""byteLength":4294967295"#),
        (r#""count":3"#, r#""count":3,"count":3"#),
        (r#""count":3"#, r#""count":"3""#),
        (r#""count":3"#, r#""count":4294967295"#),
        (r#""max":[5,3,0]"#, r#""max":[5,4,0]"#),
        (r#""indices":0"#, r#""mode":5,"indices":0"#),
        (
            r#""buffers":"#,
            r#""extensionsRequired":["unsupported"],"buffers":"#,
        ),
        (
            r#""byteLength":56"#,
            r#""byteLength":56,"uri":"external.bin""#,
        ),
        (r#""byteLength":48"#, r#""byteLength":48,"extensions":{}"#),
        (r#""POSITION":1"#, r#""POSITION":0"#),
        (
            r#""meshes":"#,
            r#""nodes":[{"mesh":0,"scale":[-1,1,1]}],"scenes":[{"nodes":[0]}],"meshes":"#,
        ),
    ] {
        let changed = MANIFEST.replacen(from, to, 1);
        assert_ne!(changed, MANIFEST);
        assert!(
            compile_glb_to_fsstwin1(&independent_glb(&changed), IDENTITY).is_err(),
            "{to}"
        );
    }
    let mut restart = blob.clone();
    let last_index = restart.len() - 50;
    restart[last_index..last_index + 2].copy_from_slice(&u16::MAX.to_le_bytes());
    assert!(compile_glb_to_fsstwin1(&restart, IDENTITY).is_err());
    let mut nan = blob;
    let first_position = nan.len() - 48;
    nan[first_position..first_position + 4].copy_from_slice(&f32::NAN.to_le_bytes());
    assert!(matches!(
        compile_glb_to_fsstwin1(&nan, IDENTITY),
        Err(AssetBridgeError::NonFiniteVertex { vertex_index: 0 })
    ));
    let metadata_only = r#"{"asset":{"version":"2.0"},"extras":{"vertexCount":3,"indexCount":3}}"#;
    assert!(compile_glb_to_fsstwin1(&independent_glb(metadata_only), IDENTITY).is_err());
    Ok(())
}

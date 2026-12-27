#![forbid(unsafe_code)]
//! Single-mesh writer for the layout consumed by crate::wire::import_twin.
use super::{AssetBridgeError, CompiledTwinPackage, Mesh, MeshPolicy, SurfaceKind, bad};
use fss_core::ContentDigest;
use fss_geometry::WorkBudget;

fn text(bytes: &mut Vec<u8>, value: &str, max: usize) -> Result<(), AssetBridgeError> {
    if value.is_empty()
        || value.len() > max
        || value.trim() != value
        || value.chars().any(char::is_control)
    {
        return Err(bad("invalid mesh identity or epoch"));
    }
    bytes.extend_from_slice(&(value.len() as u16).to_le_bytes());
    bytes.extend_from_slice(value.as_bytes());
    Ok(())
}

pub(super) fn encode(
    source_format: &'static str,
    source: ContentDigest,
    transform: [[f64; 3]; 3],
    policy: MeshPolicy<'_>,
    mesh: &Mesh,
    work: &mut WorkBudget<'_>,
) -> Result<CompiledTwinPackage, AssetBridgeError> {
    let mut matrix = [0_u8; 72];
    for (dest, value) in matrix
        .as_chunks_mut::<8>()
        .0
        .iter_mut()
        .zip(transform.into_iter().flatten())
    {
        let canonical = if value == 0.0 { 0.0 } else { value };
        dest.copy_from_slice(&canonical.to_le_bytes());
    }
    let scope = format!("single-mesh/v1/RH_Z_UP/{}", ContentDigest::sha256(&matrix));
    if policy.epoch.len() > 128 || policy.feature.len() > 256 || policy.object.len() > 256 {
        return Err(bad("oversized mesh identity or epoch"));
    }
    // All terms have passed the independent mesh and UTF-8 length caps.
    let len = 136
        + scope.len()
        + policy.epoch.len()
        + policy.feature.len()
        + policy.object.len()
        + 24 * mesh.vertices.len()
        + 16 * mesh.triangles.len();
    work.charge(3 * len as u64)?;
    let mut bytes = Vec::new();
    bytes
        .try_reserve_exact(len)
        .map_err(|_| bad("package capacity"))?;
    bytes.extend_from_slice(&super::FSSTWIN1_MAGIC);
    bytes.extend_from_slice(&((len - 48) as u64).to_le_bytes());
    bytes.extend_from_slice(&source.bytes());
    text(&mut bytes, &scope, 2048)?;
    text(&mut bytes, policy.epoch, 128)?;
    let estimated = u8::from(policy.declared_metres);
    bytes.push(estimated);
    bytes.extend_from_slice(&f64::from(estimated).to_le_bytes());
    bytes.extend_from_slice(&(-1.0_f64).to_le_bytes()); // unknown scale error
    bytes.extend_from_slice(&(-1.0_f64).to_le_bytes()); // unknown geometry error
    for count in [1, 1, mesh.vertices.len(), mesh.triangles.len()] {
        bytes.extend_from_slice(&(count as u32).to_le_bytes());
    }
    text(&mut bytes, policy.feature, 256)?;
    bytes.push(match policy.surface {
        SurfaceKind::Unknown => 0,
        SurfaceKind::PedestrianPath => 1,
        SurfaceKind::Grass => 2,
        SurfaceKind::Stairs => 3,
        SurfaceKind::Deck => 4,
        SurfaceKind::Structure => 5,
    });
    text(&mut bytes, policy.object, 256)?;
    bytes.extend_from_slice(&0_u32.to_le_bytes());
    bytes.extend_from_slice(&[u8::from(policy.support), u8::from(policy.opaque)]);
    for vertex in &mesh.vertices {
        work.charge(0)?;
        for coordinate in vertex {
            bytes.extend_from_slice(&coordinate.to_le_bytes());
        }
    }
    for triangle in &mesh.triangles {
        work.charge(0)?;
        for index in triangle {
            bytes.extend_from_slice(&index.to_le_bytes());
        }
        bytes.extend_from_slice(&0_u32.to_le_bytes());
    }
    if bytes.len() + 32 != len {
        return Err(bad("inconsistent package length"));
    }
    work.charge(0)?;
    let trailer = ContentDigest::sha256(&bytes);
    bytes.extend_from_slice(&trailer.bytes());
    work.charge(0)?;
    let digest = ContentDigest::sha256(&bytes);
    work.charge(0)?;
    Ok(CompiledTwinPackage {
        source_format,
        vertex_count: mesh.vertices.len(),
        triangle_count: mesh.triangles.len(),
        right_handed_verified: true,
        bytes,
        digest,
    })
}

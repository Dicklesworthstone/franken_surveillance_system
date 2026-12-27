#![forbid(unsafe_code)]
//! Offline, single-mesh OBJ and binary glTF 2.0 authoring for FSSTWIN1.
//! Every package pins its original source. Geometry alone supplies no
//! camera calibration, ground support, opacity or metric evidence.

use crate::SurfaceKind;
use fss_core::ContentDigest;
use fss_geometry::{GeometryError, WorkBudget};

mod glb;
mod package;

/// Maximum input bytes, including any JSON metadata or comments.
pub const MAX_ASSET_BYTES: usize = 64 * 1024 * 1024;
/// Finite default work allowance for the two convenience entry points.
pub const DEFAULT_ASSET_WORK: u64 = 512 * 1024 * 1024;

/// Canonical magic header for compiled binary twin interchange packages.
pub const FSSTWIN1_MAGIC: [u8; 8] = *b"FSSTWIN1";
/// Maximum vertices accepted by the offline bridge.
pub const MAX_BRIDGE_VERTICES: usize = 65_536;
/// Maximum triangles accepted by the offline bridge.
pub const MAX_BRIDGE_TRIANGLES: usize = 131_072;
/// Binary glTF 2.0 magic (`"glTF"` little-endian `0x46546C67`).
const GLB_MAGIC: u32 = 0x4654_6C67;
const GLB_CHUNK_JSON: u32 = 0x4E4F_534A;
const GLB_CHUNK_BIN: u32 = 0x004E_4942;

/// Typed fail-closed refusal from [`compile_obj_to_fsstwin1`] or [`compile_glb_to_fsstwin1`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum AssetBridgeError {
    /// Input contained NaN or infinite coordinates.
    NonFiniteVertex {
        /// 0-based vertex index.
        vertex_index: usize,
    },
    /// Mesh exceeded vertex or triangle safety ceilings.
    OversizedMesh {
        /// Observed count.
        count: usize,
        /// Hard limit.
        limit: usize,
    },
    /// Truncated or malformed OBJ/GLB binary header or buffer.
    MalformedFormat(String),
    /// Coordinate transform or calibration basis has negative determinant (`det < 0`: mirrored X/Y/Z axis!).
    MirroredCoordinateReflection {
        /// Scaled determinant (`det * 1000`, negative).
        det_milli: i64,
    },
    /// Mesh contained zero triangles.
    EmptyMesh,
    /// Imported triangle would fail the native geometry reader.
    InvalidTriangle {
        /// Zero-based triangle in evaluated order.
        triangle_index: usize,
        /// Shared geometry kernel failure.
        cause: GeometryError,
    },
    /// Support would create a duplicate face or an ambiguous shared edge.
    InvalidSupport {
        /// Zero-based offending triangle in evaluated order.
        triangle_index: usize,
        /// Native support-network failure.
        cause: crate::NavigationError,
    },
    /// A budget or cancellation check refused further work.
    Work(GeometryError),
}

impl From<GeometryError> for AssetBridgeError {
    fn from(error: GeometryError) -> Self {
        Self::Work(error)
    }
}

impl std::fmt::Display for AssetBridgeError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::NonFiniteVertex { vertex_index } => write!(f, "nonfinite vertex {vertex_index}"),
            Self::OversizedMesh { count, limit } => write!(f, "mesh size {count} exceeds {limit}"),
            Self::MalformedFormat(reason) => f.write_str(reason),
            Self::MirroredCoordinateReflection { .. } => {
                f.write_str("reflected or singular coordinates")
            }
            Self::EmptyMesh => f.write_str("no triangles"),
            Self::InvalidTriangle {
                triangle_index,
                cause,
            } => write!(f, "triangle {triangle_index} rejected ({cause})"),
            Self::InvalidSupport {
                triangle_index,
                cause,
            } => {
                write!(f, "support triangle {triangle_index} rejected ({cause})")
            }
            Self::Work(error) => error.fmt(f),
        }
    }
}
impl std::error::Error for AssetBridgeError {}

/// The selected representation is explicit. No fallback decoder is tried.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum MeshFormat {
    /// Wavefront text, UTF-8.
    Obj,
    /// Self-contained binary glTF 2.0.
    Glb,
}

/// Owner declarations for a single evaluated mesh. They confer no live rights.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MeshPolicy<'a> {
    /// Stable local object ID.
    pub object: &'a str,
    /// Semantic feature ID used by every triangle.
    pub feature: &'a str,
    /// Observation epoch or explicit unknown.
    pub epoch: &'a str,
    /// Declared surface class.
    pub surface: SurfaceKind,
    /// Whether the mesh can supply nominal contact points.
    pub support: bool,
    /// Whether this mesh blocks a nominal line of sight.
    pub opaque: bool,
    /// If true record estimated metres per unit of one, with unknown error.
    pub declared_metres: bool,
}

impl Default for MeshPolicy<'_> {
    fn default() -> Self {
        Self {
            object: "mesh",
            feature: "unclassified",
            epoch: "unknown",
            surface: SurfaceKind::Unknown,
            support: false,
            opaque: false,
            declared_metres: false,
        }
    }
}

#[derive(Default)]
struct Mesh {
    vertices: Vec<[f64; 3]>,
    triangles: Vec<[u32; 3]>,
}

/// One validated 3D vertex in local right-handed Z-up meters.
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct BridgeVertex {
    /// X coordinate in meters.
    pub x: f32,
    /// Y coordinate in meters.
    pub y: f32,
    /// Z coordinate in meters.
    pub z: f32,
}

/// One compiled, canonical, checksummed `FSSTWIN1` property twin package.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct CompiledTwinPackage {
    /// Source format label (`"obj"` or `"glb"`).
    pub source_format: &'static str,
    /// Vertex count.
    pub vertex_count: usize,
    /// Triangle count.
    pub triangle_count: usize,
    /// Right-handedness verified (`det > 0`).
    pub right_handed_verified: bool,
    /// Canonical `FSSTWIN1` binary payload.
    pub bytes: Vec<u8>,
    /// Canonical SHA-256 digest of `bytes`.
    pub digest: ContentDigest,
}

/// Validates that a 3x3 linear basis matrix (row-major) is strictly right-handed (`det > 0`),
/// rejecting mirrored/reflected axes (`det <= 0`, e.g. X-mirrored `[-1,0,0; 0,1,0; 0,0,1]`).
pub fn verify_right_handed_basis(basis_3x3: [[f64; 3]; 3]) -> Result<(), AssetBridgeError> {
    let m = basis_3x3;
    let det = m[0][0] * (m[1][1] * m[2][2] - m[1][2] * m[2][1])
        - m[0][1] * (m[1][0] * m[2][2] - m[1][2] * m[2][0])
        + m[0][2] * (m[1][0] * m[2][1] - m[1][1] * m[2][0]);
    if !det.is_finite() {
        return Err(AssetBridgeError::MalformedFormat(
            "non-finite basis determinant".to_owned(),
        ));
    }
    if det <= 1e-12 {
        return Err(AssetBridgeError::MirroredCoordinateReflection {
            det_milli: (det * 1000.0) as i64,
        });
    }
    Ok(())
}

/// Compile an explicitly selected static mesh. The transform maps source
/// coordinates to right-handed Z-up coordinates. For standard glTF use
/// `[[1.,0.,0.], [0.,0.,-1.], [0.,1.,0.]]`.
pub fn compile_mesh(
    bytes: &[u8],
    format: MeshFormat,
    transform: [[f64; 3]; 3],
    policy: MeshPolicy<'_>,
    budget: &mut WorkBudget<'_>,
) -> Result<CompiledTwinPackage, AssetBridgeError> {
    budget.charge(0)?;
    verify_right_handed_basis(transform)?;
    limit(bytes.len(), MAX_ASSET_BYTES)?;
    // Pay for the source hash, decoding and lexical walk before either parser.
    budget.charge(3 * bytes.len() as u64)?;
    let (kind, mesh) = match format {
        MeshFormat::Obj => {
            let text = std::str::from_utf8(bytes).map_err(|_| bad("OBJ is not UTF-8"))?;
            ("obj", read_obj(text, transform, budget)?)
        }
        MeshFormat::Glb => ("glb", glb::read(bytes, transform, budget)?),
    };
    if mesh.triangles.is_empty() {
        return Err(AssetBridgeError::EmptyMesh);
    }
    if policy.support {
        limit(mesh.triangles.len(), crate::MAX_NAVIGATION_TRIANGLES)?;
        let mut topology = crate::navigation::SupportTopology::default();
        for (triangle_index, triangle) in mesh.triangles.iter().enumerate() {
            budget.charge(128)?;
            topology
                .insert(triangle_index, triangle.map(|i| mesh.vertices[i as usize]))
                .map_err(|cause| AssetBridgeError::InvalidSupport {
                    triangle_index,
                    cause,
                })?;
        }
    }
    budget.charge(0)?;
    let source = ContentDigest::sha256(bytes);
    package::encode(kind, source, transform, policy, &mesh, budget)
}

/// Compile OBJ geometry only. No physical roles are inferred.
pub fn compile_obj_to_fsstwin1(
    obj_text: &str,
    basis_3x3: [[f64; 3]; 3],
) -> Result<CompiledTwinPackage, AssetBridgeError> {
    compile_mesh(
        obj_text.as_bytes(),
        MeshFormat::Obj,
        basis_3x3,
        MeshPolicy::default(),
        &mut WorkBudget::new(DEFAULT_ASSET_WORK),
    )
}

/// Compile a bounded static GLB with interleaved or packed positions and
/// optional unsigned indices. The caller supplies the source-to-Z-up rotation.
pub fn compile_glb_to_fsstwin1(
    glb_bytes: &[u8],
    basis_3x3: [[f64; 3]; 3],
) -> Result<CompiledTwinPackage, AssetBridgeError> {
    compile_mesh(
        glb_bytes,
        MeshFormat::Glb,
        basis_3x3,
        MeshPolicy::default(),
        &mut WorkBudget::new(DEFAULT_ASSET_WORK),
    )
}

fn bad(reason: &str) -> AssetBridgeError {
    AssetBridgeError::MalformedFormat(reason.to_owned())
}

fn limit(count: usize, limit: usize) -> Result<(), AssetBridgeError> {
    if count > limit {
        return Err(AssetBridgeError::OversizedMesh { count, limit });
    }
    Ok(())
}

impl Mesh {
    fn vertex(
        &mut self,
        coordinates: [f64; 3],
        basis: [[f64; 3]; 3],
    ) -> Result<(), AssetBridgeError> {
        limit(self.vertices.len() + 1, MAX_BRIDGE_VERTICES)?;
        let transformed = basis.map(|axis| {
            let value =
                axis[0] * coordinates[0] + axis[1] * coordinates[1] + axis[2] * coordinates[2];
            if value == 0.0 { 0.0 } else { value }
        });
        if transformed.iter().any(|x| !x.is_finite()) {
            return Err(AssetBridgeError::NonFiniteVertex {
                vertex_index: self.vertices.len(),
            });
        }
        if transformed.iter().any(|x| x.abs() > 1e12) {
            return Err(AssetBridgeError::MalformedFormat(format!(
                "vertex {} exceeds the coordinate bound",
                self.vertices.len()
            )));
        }
        self.vertices
            .try_reserve(1)
            .map_err(|_| bad("vertex capacity"))?;
        self.vertices.push(transformed);
        Ok(())
    }

    fn triangle(&mut self, vertices: [u32; 3]) -> Result<(), AssetBridgeError> {
        limit(self.triangles.len() + 1, MAX_BRIDGE_TRIANGLES)?;
        fss_geometry::IndexedTriangle {
            vertices,
            feature: 1,
            support: false,
            opaque: false,
        }
        .validate_geometry(&self.vertices)
        .map_err(|cause| AssetBridgeError::InvalidTriangle {
            triangle_index: self.triangles.len(),
            cause,
        })?;
        self.triangles
            .try_reserve(1)
            .map_err(|_| bad("triangle capacity"))?;
        self.triangles.push(vertices);
        Ok(())
    }
}

fn read_obj(
    source: &str,
    transform: [[f64; 3]; 3],
    budget: &mut WorkBudget<'_>,
) -> Result<Mesh, AssetBridgeError> {
    let mut mesh = Mesh::default();
    for (line_number, line) in source.lines().enumerate() {
        budget.charge(1)?;
        limit(line.len(), 64 * 1024)?;
        let mut parts = line
            .split_once('#')
            .map_or(line, |(prefix, _)| prefix)
            .split_whitespace();
        let Some(tag) = parts.next() else { continue };
        let malformed = || {
            AssetBridgeError::MalformedFormat(format!(
                "invalid or unsupported OBJ record at line {}",
                line_number + 1
            ))
        };
        match tag {
            "v" => {
                let mut point = [0.; 3];
                for value in &mut point {
                    *value = parts
                        .next()
                        .ok_or_else(malformed)?
                        .parse()
                        .map_err(|_| malformed())?;
                }
                if parts.next().is_some() {
                    return Err(malformed());
                }
                mesh.vertex(point, transform)?;
            }
            "f" => {
                let mut face = Vec::new();
                for element in parts {
                    limit(face.len() + 1, 256)?;
                    let mut refs = element.split('/');
                    let index: i64 = refs
                        .next()
                        .ok_or_else(malformed)?
                        .parse()
                        .map_err(|_| malformed())?;
                    let texture = refs.next();
                    let normal = refs.next();
                    if refs.next().is_some()
                        || texture.is_some_and(|t| {
                            !(t.is_empty() && normal.is_some()) && !valid_reference(t)
                        })
                        || normal.is_some_and(|n| !valid_reference(n))
                    {
                        return Err(malformed());
                    }
                    let size = mesh.vertices.len() as i64;
                    let offset = if index < 0 { size + index } else { index - 1 };
                    if !(0..size).contains(&offset) {
                        return Err(malformed());
                    }
                    face.push(offset as u32);
                }
                if face.len() < 3 {
                    return Err(malformed());
                }
                if face.len() > 3 {
                    budget.charge((face.len() * face.len()) as u64)?;
                    if !convex_planar(&face, &mesh.vertices) {
                        return Err(malformed());
                    }
                }
                for pair in face[1..].windows(2) {
                    budget.charge(1)?;
                    mesh.triangle([face[0], pair[0], pair[1]])?;
                }
            }
            // Ignore shading, grouping and names for the one declared role.
            // No referenced file is opened.
            "o" | "g" | "s" | "vt" | "vn" | "usemtl" | "mtllib" => {}
            _ => return Err(malformed()),
        }
    }
    Ok(mesh)
}

fn valid_reference(text: &str) -> bool {
    text.parse::<i64>().is_ok_and(|index| index != 0)
}

// Fan triangulation is unambiguous only for a simple convex planar face.
// Test every other vertex against each edge, including the closing edge.
fn convex_planar(face: &[u32], vertices: &[[f64; 3]]) -> bool {
    let sub = |a: [f64; 3], b: [f64; 3]| [a[0] - b[0], a[1] - b[1], a[2] - b[2]];
    let cross = |a: [f64; 3], b: [f64; 3]| {
        [
            a[1] * b[2] - a[2] * b[1],
            a[2] * b[0] - a[0] * b[2],
            a[0] * b[1] - a[1] * b[0],
        ]
    };
    let dot = |a: [f64; 3], b: [f64; 3]| a[0] * b[0] + a[1] * b[1] + a[2] * b[2];
    let point = |i: usize| vertices[face[i] as usize];
    let normal = cross(sub(point(1), point(0)), sub(point(2), point(0)));
    let squared = dot(normal, normal);
    if squared == 0.0 {
        return false;
    }
    for i in 0..face.len() {
        let delta = sub(point(i), point(0));
        if dot(normal, delta).abs() > 1e-10 * (squared * dot(delta, delta)).sqrt() {
            return false;
        }
        let next = (i + 1) % face.len();
        let edge = sub(point(next), point(i));
        for j in 0..face.len() {
            if j != i && j != next && dot(cross(edge, sub(point(j), point(i))), normal) <= 0.0 {
                return false;
            }
        }
    }
    true
}

/// Builds a minimal valid binary glTF 2.0 `.glb` buffer from vertices & triangles (useful for
/// deterministic self-contained fixtures with zero Blender dependency!).
#[must_use]
pub fn build_minimal_glb(vertices: &[BridgeVertex], triangles: &[[u32; 3]]) -> Vec<u8> {
    let mut min = [f32::INFINITY; 3];
    let mut max = [f32::NEG_INFINITY; 3];
    for v in vertices {
        for (i, value) in [v.x, v.y, v.z].into_iter().enumerate() {
            min[i] = min[i].min(value);
            max[i] = max[i].max(value);
        }
    }
    let vertex_bytes = vertices.len() * 12;
    let index_bytes = triangles.len() * 12;
    let mut json = format!(
        r#"{{"asset":{{"version":"2.0"}},"scene":0,"scenes":[{{"nodes":[0]}}],"nodes":[{{"mesh":0}}],"meshes":[{{"primitives":[{{"attributes":{{"POSITION":0}},"indices":1}}]}}],"buffers":[{{"byteLength":{size}}}],"bufferViews":[{{"buffer":0,"byteLength":{vertex_bytes},"target":34962}},{{"buffer":0,"byteOffset":{vertex_bytes},"byteLength":{index_bytes},"target":34963}}],"accessors":[{{"bufferView":0,"componentType":5126,"count":{nv},"type":"VEC3","min":{min:?},"max":{max:?}}},{{"bufferView":1,"componentType":5125,"count":{ni},"type":"SCALAR"}}]}}"#,
        size = vertex_bytes + index_bytes,
        nv = vertices.len(),
        ni = triangles.len() * 3
    );
    while json.len() % 4 != 0 {
        json.push(' ');
    }
    let mut bin = Vec::with_capacity(vertices.len() * 12 + triangles.len() * 12);
    for v in vertices {
        bin.extend_from_slice(&v.x.to_le_bytes());
        bin.extend_from_slice(&v.y.to_le_bytes());
        bin.extend_from_slice(&v.z.to_le_bytes());
    }
    for t in triangles {
        for idx in t {
            bin.extend_from_slice(&idx.to_le_bytes());
        }
    }
    while bin.len() % 4 != 0 {
        bin.push(0);
    }
    let total_len = (12 + 8 + json.len() + 8 + bin.len()) as u32;
    let mut out = Vec::with_capacity(total_len as usize);
    out.extend_from_slice(&GLB_MAGIC.to_le_bytes());
    out.extend_from_slice(&2u32.to_le_bytes());
    out.extend_from_slice(&total_len.to_le_bytes());
    out.extend_from_slice(&(json.len() as u32).to_le_bytes());
    out.extend_from_slice(&GLB_CHUNK_JSON.to_le_bytes());
    out.extend_from_slice(json.as_bytes());
    out.extend_from_slice(&(bin.len() as u32).to_le_bytes());
    out.extend_from_slice(&GLB_CHUNK_BIN.to_le_bytes());
    out.extend_from_slice(&bin);
    out
}

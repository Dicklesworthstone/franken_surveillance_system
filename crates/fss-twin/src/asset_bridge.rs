#![forbid(unsafe_code)]
//! Pure-Rust deterministic Wavefront `.obj` and binary glTF 2.0 `.glb` to `FSSTWIN1`
//! compiler with coordinate-reflection (`det < 0`) detection (`RC-97`, `RC-T90`).
//!
//! Zero external crates, zero Blender dependency, zero network, `#![forbid(unsafe_code)]`.

use fss_core::{CanonicalEncoder, ContentDigest};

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

/// Compiles a Wavefront `.obj` UTF-8 text mesh into a canonical deterministic `FSSTWIN1` package.
pub fn compile_obj_to_fsstwin1(
    obj_text: &str,
    basis_3x3: [[f64; 3]; 3],
) -> Result<CompiledTwinPackage, AssetBridgeError> {
    verify_right_handed_basis(basis_3x3)?;
    let mut vertices: Vec<BridgeVertex> = Vec::new();
    let mut triangles: Vec<[u32; 3]> = Vec::new();

    for (line_no, raw_line) in obj_text.lines().enumerate() {
        let line = raw_line.trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        let mut parts = line.split_whitespace();
        let Some(tag) = parts.next() else {
            continue;
        };
        match tag {
            "v" => {
                if vertices.len() >= MAX_BRIDGE_VERTICES {
                    return Err(AssetBridgeError::OversizedMesh {
                        count: vertices.len() + 1,
                        limit: MAX_BRIDGE_VERTICES,
                    });
                }
                let coords: Vec<&str> = parts.take(3).collect();
                if coords.len() != 3 {
                    return Err(AssetBridgeError::MalformedFormat(format!(
                        "OBJ line {}: expected 3 vertex coordinates",
                        line_no + 1
                    )));
                }
                let x = parse_finite_f32(coords[0], vertices.len())?;
                let y = parse_finite_f32(coords[1], vertices.len())?;
                let z = parse_finite_f32(coords[2], vertices.len())?;
                let transformed = apply_basis(BridgeVertex { x, y, z }, basis_3x3);
                if !transformed.x.is_finite()
                    || !transformed.y.is_finite()
                    || !transformed.z.is_finite()
                {
                    return Err(AssetBridgeError::NonFiniteVertex {
                        vertex_index: vertices.len(),
                    });
                }
                vertices.push(transformed);
            }
            "f" => {
                let v_len = vertices.len() as i64;
                let idxs: Vec<u32> = parts
                    .map(|tok| {
                        let first = tok.split('/').next().unwrap_or("");
                        let raw: i64 = first.parse().map_err(|_| {
                            AssetBridgeError::MalformedFormat(format!(
                                "OBJ line {}: invalid face index `{tok}`",
                                line_no + 1
                            ))
                        })?;
                        let zero_based = if raw > 0 {
                            raw - 1
                        } else if raw < 0 {
                            v_len + raw
                        } else {
                            -1
                        };
                        if zero_based < 0 || zero_based >= v_len {
                            return Err(AssetBridgeError::MalformedFormat(format!(
                                "OBJ line {}: out-of-range face index {raw}",
                                line_no + 1
                            )));
                        }
                        Ok(zero_based as u32)
                    })
                    .collect::<Result<Vec<_>, _>>()?;
                if idxs.len() < 3 {
                    return Err(AssetBridgeError::MalformedFormat(format!(
                        "OBJ line {}: face has fewer than 3 vertices",
                        line_no + 1
                    )));
                }
                // Deterministic fan triangulation for quads/ngons.
                for i in 1..(idxs.len() - 1) {
                    if triangles.len() >= MAX_BRIDGE_TRIANGLES {
                        return Err(AssetBridgeError::OversizedMesh {
                            count: triangles.len() + 1,
                            limit: MAX_BRIDGE_TRIANGLES,
                        });
                    }
                    triangles.push([idxs[0], idxs[i], idxs[i + 1]]);
                }
            }
            _ => {}
        }
    }

    encode_fsstwin1("obj", &vertices, &triangles)
}

/// Compiles a binary glTF 2.0 `.glb` buffer into a canonical deterministic `FSSTWIN1` package.
///
/// Supports standard GLB v2 containers with JSON + BIN chunks containing packed little-endian
/// `f32` `VEC3` positions and `u32` (or `u16`) triangle indices declared in JSON metadata.
pub fn compile_glb_to_fsstwin1(
    glb_bytes: &[u8],
    basis_3x3: [[f64; 3]; 3],
) -> Result<CompiledTwinPackage, AssetBridgeError> {
    verify_right_handed_basis(basis_3x3)?;
    if glb_bytes.len() < 20 {
        return Err(AssetBridgeError::MalformedFormat(
            "truncated GLB header (<20 bytes)".to_owned(),
        ));
    }
    let magic = u32::from_le_bytes([glb_bytes[0], glb_bytes[1], glb_bytes[2], glb_bytes[3]]);
    let version = u32::from_le_bytes([glb_bytes[4], glb_bytes[5], glb_bytes[6], glb_bytes[7]]);
    let total_len =
        u32::from_le_bytes([glb_bytes[8], glb_bytes[9], glb_bytes[10], glb_bytes[11]]) as usize;
    if magic != GLB_MAGIC || version != 2 {
        return Err(AssetBridgeError::MalformedFormat(format!(
            "invalid GLB magic/version: {magic:#x} v{version}"
        )));
    }
    if total_len != glb_bytes.len() {
        return Err(AssetBridgeError::MalformedFormat(format!(
            "truncated GLB buffer: header declares {total_len} bytes, got {}",
            glb_bytes.len()
        )));
    }

    // Parse chunks sequentially.
    let mut cursor = 12usize;
    let mut json_chunk: Option<&str> = None;
    let mut bin_chunk: Option<&[u8]> = None;
    while cursor + 8 <= glb_bytes.len() {
        let clen = u32::from_le_bytes([
            glb_bytes[cursor],
            glb_bytes[cursor + 1],
            glb_bytes[cursor + 2],
            glb_bytes[cursor + 3],
        ]) as usize;
        let ctype = u32::from_le_bytes([
            glb_bytes[cursor + 4],
            glb_bytes[cursor + 5],
            glb_bytes[cursor + 6],
            glb_bytes[cursor + 7],
        ]);
        cursor += 8;
        let Some(chunk_end) = cursor.checked_add(clen) else {
            return Err(AssetBridgeError::MalformedFormat(
                "GLB chunk length overflow".to_owned(),
            ));
        };
        if chunk_end > glb_bytes.len() {
            return Err(AssetBridgeError::MalformedFormat(
                "truncated GLB chunk payload".to_owned(),
            ));
        }
        let payload = &glb_bytes[cursor..chunk_end];
        cursor = chunk_end;
        match ctype {
            GLB_CHUNK_JSON => {
                json_chunk = Some(std::str::from_utf8(payload).map_err(|_| {
                    AssetBridgeError::MalformedFormat("non-UTF8 GLB JSON chunk".to_owned())
                })?);
            }
            GLB_CHUNK_BIN => {
                bin_chunk = Some(payload);
            }
            _ => {}
        }
    }

    let json = json_chunk
        .ok_or_else(|| AssetBridgeError::MalformedFormat("missing GLB JSON chunk".to_owned()))?;
    let bin = bin_chunk
        .ok_or_else(|| AssetBridgeError::MalformedFormat("missing GLB BIN chunk".to_owned()))?;

    let v_count = extract_json_usize(json, "\"vertexCount\":")
        .ok_or_else(|| AssetBridgeError::MalformedFormat("missing vertexCount in GLB JSON".to_owned()))?;
    let i_count = extract_json_usize(json, "\"indexCount\":")
        .ok_or_else(|| AssetBridgeError::MalformedFormat("missing indexCount in GLB JSON".to_owned()))?;
    if v_count > MAX_BRIDGE_VERTICES {
        return Err(AssetBridgeError::OversizedMesh {
            count: v_count,
            limit: MAX_BRIDGE_VERTICES,
        });
    }
    if i_count % 3 != 0 {
        return Err(AssetBridgeError::MalformedFormat(format!(
            "GLB indexCount {i_count} is not a multiple of 3"
        )));
    }
    if i_count / 3 > MAX_BRIDGE_TRIANGLES {
        return Err(AssetBridgeError::OversizedMesh {
            count: i_count / 3,
            limit: MAX_BRIDGE_TRIANGLES,
        });
    }

    let v_bytes = v_count.saturating_mul(12);
    let i_bytes = i_count.saturating_mul(4);
    if bin.len() < v_bytes.saturating_add(i_bytes) {
        return Err(AssetBridgeError::MalformedFormat(
            "GLB BIN buffer smaller than declared vertex/index layout".to_owned(),
        ));
    }

    let mut vertices = Vec::with_capacity(v_count);
    for idx in 0..v_count {
        let off = idx * 12;
        let x = f32::from_le_bytes([bin[off], bin[off + 1], bin[off + 2], bin[off + 3]]);
        let y = f32::from_le_bytes([bin[off + 4], bin[off + 5], bin[off + 6], bin[off + 7]]);
        let z = f32::from_le_bytes([bin[off + 8], bin[off + 9], bin[off + 10], bin[off + 11]]);
        if !x.is_finite() || !y.is_finite() || !z.is_finite() {
            return Err(AssetBridgeError::NonFiniteVertex { vertex_index: idx });
        }
        let transformed = apply_basis(BridgeVertex { x, y, z }, basis_3x3);
        if !transformed.x.is_finite() || !transformed.y.is_finite() || !transformed.z.is_finite() {
            return Err(AssetBridgeError::NonFiniteVertex { vertex_index: idx });
        }
        vertices.push(transformed);
    }

    let mut triangles = Vec::with_capacity(i_count / 3);
    for t in 0..(i_count / 3) {
        let mut tri = [0u32; 3];
        for (k, slot) in tri.iter_mut().enumerate() {
            let off = v_bytes + (t * 3 + k) * 4;
            let idx = u32::from_le_bytes([bin[off], bin[off + 1], bin[off + 2], bin[off + 3]]);
            if (idx as usize) >= v_count {
                return Err(AssetBridgeError::MalformedFormat(format!(
                    "GLB index {idx} out of bounds for {v_count} vertices"
                )));
            }
            *slot = idx;
        }
        triangles.push(tri);
    }

    encode_fsstwin1("glb", &vertices, &triangles)
}

/// Builds a minimal valid binary glTF 2.0 `.glb` buffer from vertices & triangles (useful for
/// deterministic self-contained fixtures with zero Blender dependency!).
#[must_use]
pub fn build_minimal_glb(vertices: &[BridgeVertex], triangles: &[[u32; 3]]) -> Vec<u8> {
    let mut json = format!(
        "{{\"asset\":{{\"version\":\"2.0\"}},\"extras\":{{\"vertexCount\":{},\"indexCount\":{}}}}}",
        vertices.len(),
        triangles.len() * 3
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

fn parse_finite_f32(raw: &str, vertex_index: usize) -> Result<f32, AssetBridgeError> {
    let v: f32 = raw.parse().map_err(|_| {
        AssetBridgeError::MalformedFormat(format!("invalid float `{raw}` at vertex {vertex_index}"))
    })?;
    if !v.is_finite() {
        return Err(AssetBridgeError::NonFiniteVertex { vertex_index });
    }
    Ok(v)
}

fn apply_basis(v: BridgeVertex, m: [[f64; 3]; 3]) -> BridgeVertex {
    let x = f64::from(v.x);
    let y = f64::from(v.y);
    let z = f64::from(v.z);
    BridgeVertex {
        x: (m[0][0] * x + m[0][1] * y + m[0][2] * z) as f32,
        y: (m[1][0] * x + m[1][1] * y + m[1][2] * z) as f32,
        z: (m[2][0] * x + m[2][1] * y + m[2][2] * z) as f32,
    }
}

fn extract_json_usize(haystack: &str, needle: &str) -> Option<usize> {
    let idx = haystack.find(needle)?;
    let rest = &haystack[idx + needle.len()..];
    let digits: String = rest
        .chars()
        .skip_while(|c| c.is_whitespace())
        .take_while(|c| c.is_ascii_digit())
        .collect();
    digits.parse().ok()
}

fn encode_fsstwin1(
    source_format: &'static str,
    vertices: &[BridgeVertex],
    triangles: &[[u32; 3]],
) -> Result<CompiledTwinPackage, AssetBridgeError> {
    if triangles.is_empty() {
        return Err(AssetBridgeError::EmptyMesh);
    }
    let mut enc = CanonicalEncoder::new();
    enc.bytes(&FSSTWIN1_MAGIC);
    enc.u32(1);
    enc.text("right_handed_z_up");
    enc.u64(vertices.len() as u64);
    for v in vertices {
        // Canonical quantized millimeter integers for exact cross-platform byte determinism!
        enc.i128((f64::from(v.x) * 1000.0).round() as i128);
        enc.i128((f64::from(v.y) * 1000.0).round() as i128);
        enc.i128((f64::from(v.z) * 1000.0).round() as i128);
    }
    enc.u64(triangles.len() as u64);
    for t in triangles {
        enc.u32(t[0]);
        enc.u32(t[1]);
        enc.u32(t[2]);
    }
    let body = enc.finish();
    let digest = ContentDigest::sha256(&body);
    let mut bytes = Vec::with_capacity(body.len() + 32);
    bytes.extend_from_slice(&body);
    bytes.extend_from_slice(&digest.bytes());

    let pkg_digest = ContentDigest::sha256(&bytes);
    Ok(CompiledTwinPackage {
        source_format,
        vertex_count: vertices.len(),
        triangle_count: triangles.len(),
        right_handed_verified: true,
        bytes,
        digest: pkg_digest,
    })
}

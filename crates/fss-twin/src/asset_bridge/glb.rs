#![forbid(unsafe_code)]
//! Static glTF 2.0 geometry-only subset. All offsets are relative to the
//! declared buffer view. No external resources or extension decoders.
use super::{
    AssetBridgeError, GLB_CHUNK_BIN, GLB_CHUNK_JSON, GLB_MAGIC, MAX_BRIDGE_TRIANGLES,
    MAX_BRIDGE_VERTICES, Mesh, WorkBudget, bad, limit,
};
use fss_core::json_input::{self, Value};
use std::collections::BTreeMap;

type Result<T> = std::result::Result<T, AssetBridgeError>;
type Fields = BTreeMap<String, Value>;

fn take<'a>(src: &mut &'a [u8], n: usize) -> Result<&'a [u8]> {
    let (value, tail) = src
        .split_at_checked(n)
        .ok_or_else(|| bad("truncated GLB"))?;
    *src = tail;
    Ok(value)
}

fn u32_le(bytes: &[u8]) -> Result<u32> {
    Ok(u32::from_le_bytes(
        bytes.try_into().map_err(|_| bad("invalid GLB word"))?,
    ))
}

fn chunk<'a>(src: &mut &'a [u8], kind: u32) -> Result<&'a [u8]> {
    let size = u32_le(take(src, 4)?)? as usize;
    if size == 0 || !size.is_multiple_of(4) || u32_le(take(src, 4)?)? != kind {
        return Err(bad("expected aligned GLB JSON then BIN chunks"));
    }
    take(src, size)
}

fn fields<'a>(value: &'a Value, allowed: &[&str]) -> Result<&'a Fields> {
    let data = value.object().ok_or_else(|| bad("expected GLB object"))?;
    if data
        .keys()
        .any(|name| name != "extras" && name != "name" && !allowed.contains(&name.as_str()))
    {
        return Err(bad("unsupported GLB field or transform"));
    }
    Ok(data)
}

fn field<'a>(data: &'a Fields, name: &str) -> Result<&'a Value> {
    data.get(name).ok_or_else(|| bad("missing GLB field"))
}

fn array<'a>(data: &'a Fields, name: &str) -> Result<&'a [Value]> {
    field(data, name)?
        .array()
        .ok_or_else(|| bad("expected GLB array"))
}

fn one<'a>(data: &'a Fields, name: &str) -> Result<&'a Value> {
    let [item] = array(data, name)? else {
        return Err(bad("expected one static GLB resource"));
    };
    Ok(item)
}

fn uint(value: &Value) -> Result<usize> {
    if let Value::Number(number) = value
        && let Ok(parsed) = number.parse::<u32>()
    {
        return Ok(parsed as usize);
    }
    Err(bad("expected unsigned GLB integer"))
}

fn required(data: &Fields, name: &str) -> Result<usize> {
    uint(field(data, name)?)
}

fn optional(data: &Fields, name: &str, default: usize) -> Result<usize> {
    data.get(name)
        .map(uint)
        .transpose()
        .map(|v| v.unwrap_or(default))
}

fn item(values: &[Value], index: usize) -> Result<&Value> {
    values
        .get(index)
        .ok_or_else(|| bad("GLB reference outside table"))
}

fn primitive(root: &Fields) -> Result<&Fields> {
    let asset = fields(
        field(root, "asset")?,
        &["version", "minVersion", "generator", "copyright"],
    )?;
    if field(asset, "version")?.text() != Some("2.0")
        || asset
            .get("minVersion")
            .is_some_and(|v| v.text() != Some("2.0"))
    {
        return Err(bad("expected glTF 2.0 asset"));
    }
    if ["scene", "scenes", "nodes"]
        .iter()
        .any(|key| root.contains_key(*key))
    {
        let scene = fields(one(root, "scenes")?, &["nodes"])?;
        let node = fields(one(root, "nodes")?, &["mesh"])?;
        if optional(root, "scene", 0)? != 0
            || uint(one(scene, "nodes")?)? != 0
            || required(node, "mesh")? != 0
        {
            return Err(bad("expected one evaluated root mesh"));
        }
    }
    let mesh = fields(one(root, "meshes")?, &["primitives"])?;
    let primitive = fields(one(mesh, "primitives")?, &["attributes", "indices", "mode"])?;
    if optional(primitive, "mode", 4)? != 4 {
        return Err(bad("GLB primitive must use TRIANGLES"));
    }
    Ok(primitive)
}

struct Stream<'a> {
    values: &'a Fields,
    bytes: &'a [u8],
    stride: usize,
    width: usize,
    count: usize,
}

impl<'a> Stream<'a> {
    fn open(root: &'a Fields, bin: &'a [u8], index: usize, position: bool) -> Result<Self> {
        let values = fields(
            item(array(root, "accessors")?, index)?,
            &[
                "bufferView",
                "byteOffset",
                "componentType",
                "normalized",
                "count",
                "type",
                "min",
                "max",
            ],
        )?;
        let component = required(values, "componentType")?;
        let width = match (position, field(values, "type")?.text(), component) {
            (true, Some("VEC3"), 5126) => 12,
            (false, Some("SCALAR"), 5121) => 1,
            (false, Some("SCALAR"), 5123) => 2,
            (false, Some("SCALAR"), 5125) => 4,
            _ => return Err(bad("invalid position or triangle index type")),
        };
        if values
            .get("normalized")
            .is_some_and(|v| v.boolean() != Some(false))
        {
            return Err(bad("normalized GLB data is unsupported"));
        }
        let count = required(values, "count")?;
        if count == 0 || (!position && !count.is_multiple_of(3)) {
            return Err(bad("invalid GLB element count"));
        }
        limit(
            count,
            if position {
                MAX_BRIDGE_VERTICES
            } else {
                3 * MAX_BRIDGE_TRIANGLES
            },
        )?;
        let view_id = required(values, "bufferView")?;
        let view = fields(
            item(array(root, "bufferViews")?, view_id)?,
            &["buffer", "byteLength", "byteOffset", "byteStride", "target"],
        )?;
        let target = if position { 34962 } else { 34963 };
        if required(view, "buffer")? != 0 || optional(view, "target", target)? != target {
            return Err(bad("incompatible GLB buffer or target"));
        }
        let start = optional(view, "byteOffset", 0)?;
        let len = required(view, "byteLength")?;
        let offset = optional(values, "byteOffset", 0)?;
        let stride = optional(view, "byteStride", width)?;
        let alignment = if position { 4 } else { width };
        if !offset.is_multiple_of(alignment)
            || !start.is_multiple_of(alignment)
            || (!position && view.contains_key("byteStride"))
            || (position && (!(width..=252).contains(&stride) || !stride.is_multiple_of(4)))
        {
            return Err(bad("invalid GLB alignment or stride"));
        }
        let end = start
            .checked_add(len)
            .ok_or_else(|| bad("GLB view size overflow"))?;
        let bytes = bin
            .get(start..end)
            .and_then(|v| v.get(offset..))
            .ok_or_else(|| bad("GLB view exceeds its buffer"))?;
        // Count and stride were independently capped before multiplication.
        let needed = (count - 1) * stride + width;
        if needed > bytes.len() {
            return Err(bad("GLB accessor exceeds its view"));
        }
        Ok(Self {
            values,
            bytes,
            stride,
            width,
            count,
        })
    }

    fn elements(&self) -> impl Iterator<Item = &[u8]> {
        self.bytes
            .chunks(self.stride)
            .take(self.count)
            .map(|row| &row[..self.width])
    }
}

fn check_bounds(values: &Fields, name: &str, expected: [f32; 3]) -> Result<()> {
    let bounds = array(values, name)?;
    if bounds.len() != 3 || bounds.iter().zip(expected).any(|(value, actual)| {
        !matches!(value, Value::Number(s) if s.parse::<f32>().ok() == Some(actual))
    }) {
        return Err(bad("GLB position bounds disagree with data"));
    }
    Ok(())
}

fn read_positions(
    mesh: &mut Mesh,
    stream: &Stream<'_>,
    transform: [[f64; 3]; 3],
    budget: &mut WorkBudget<'_>,
) -> Result<()> {
    let mut min = [f32::INFINITY; 3];
    let mut max = [f32::NEG_INFINITY; 3];
    for row in stream.elements() {
        budget.charge(1)?;
        let mut xyz = [0.0; 3];
        for (axis, word) in row.as_chunks::<4>().0.iter().enumerate() {
            let value = f32::from_le_bytes(*word);
            min[axis] = min[axis].min(value);
            max[axis] = max[axis].max(value);
            xyz[axis] = f64::from(value);
        }
        mesh.vertex(xyz, transform)?;
    }
    check_bounds(stream.values, "min", min)?;
    check_bounds(stream.values, "max", max)
}

fn read_indices(mesh: &mut Mesh, stream: &Stream<'_>, budget: &mut WorkBudget<'_>) -> Result<()> {
    let mut face = [0; 3];
    let mut min = u32::MAX;
    let mut max = 0;
    for (n, word) in stream.elements().enumerate() {
        budget.charge(1)?;
        let (index, reserved) = match word {
            [a] => (u32::from(*a), u32::from(u8::MAX)),
            [a, b] => (u32::from(u16::from_le_bytes([*a, *b])), u32::from(u16::MAX)),
            _ => (u32_le(word)?, u32::MAX),
        };
        if index == reserved || index as usize >= mesh.vertices.len() {
            return Err(bad("invalid GLB triangle index"));
        }
        min = min.min(index);
        max = max.max(index);
        face[n % 3] = index;
        if n % 3 == 2 {
            mesh.triangle(face)?;
        }
    }
    for (name, bound) in [("min", min), ("max", max)] {
        if stream.values.contains_key(name) && uint(one(stream.values, name)?)? != bound as usize {
            return Err(bad("GLB index bounds disagree with data"));
        }
    }
    Ok(())
}

pub(super) fn read(
    source: &[u8],
    transform: [[f64; 3]; 3],
    budget: &mut WorkBudget<'_>,
) -> Result<Mesh> {
    let mut cursor = source;
    if u32_le(take(&mut cursor, 4)?)? != GLB_MAGIC
        || u32_le(take(&mut cursor, 4)?)? != 2
        || u32_le(take(&mut cursor, 4)?)? as usize != source.len()
    {
        return Err(bad("invalid GLB header"));
    }
    let json = chunk(&mut cursor, GLB_CHUNK_JSON)?;
    let binary = chunk(&mut cursor, GLB_CHUNK_BIN)?;
    if !cursor.is_empty() {
        return Err(bad("unexpected GLB chunks"));
    }
    limit(json.len(), json_input::MAX_INPUT_BYTES)?;
    let doc = json_input::parse(std::str::from_utf8(json).map_err(|_| bad("GLB JSON encoding"))?)
        .map_err(|_| bad("invalid GLB JSON"))?;
    budget.charge(0)?;
    let root = fields(
        &doc,
        &[
            "asset",
            "scene",
            "scenes",
            "nodes",
            "meshes",
            "accessors",
            "bufferViews",
            "buffers",
        ],
    )?;
    let primitive = primitive(root)?;
    let buffer = fields(one(root, "buffers")?, &["byteLength"])?;
    let size = required(buffer, "byteLength")?;
    let bin = binary
        .get(..size)
        .ok_or_else(|| bad("GLB buffer exceeds BIN"))?;
    if binary.len() - size > 3 || binary[size..].iter().any(|b| *b != 0) {
        return Err(bad("invalid GLB binary padding"));
    }
    let attrs = fields(field(primitive, "attributes")?, &["POSITION"])?;
    let position = required(attrs, "POSITION")?;
    let indices = primitive.get("indices").map(uint).transpose()?;
    let resources = 1 + usize::from(indices.is_some());
    if attrs.len() != 1
        || array(root, "accessors")?.len() != resources
        || array(root, "bufferViews")?.len() != resources
    {
        return Err(bad(
            "only one complete position stream and optional triangle indices are supported",
        ));
    }
    let positions = Stream::open(root, bin, position, true)?;
    let mut mesh = Mesh::default();
    read_positions(&mut mesh, &positions, transform, budget)?;
    if let Some(index) = indices {
        let indices = Stream::open(root, bin, index, false)?;
        if required(positions.values, "bufferView")? == required(indices.values, "bufferView")? {
            return Err(bad("positions and indices must use distinct GLB views"));
        }
        read_indices(&mut mesh, &indices, budget)?;
    } else {
        if !positions.count.is_multiple_of(3) {
            return Err(bad("nonindexed triangles require position triples"));
        }
        for vertex in (0..positions.count as u32).step_by(3) {
            budget.charge(1)?;
            mesh.triangle([vertex, vertex + 1, vertex + 2])?;
        }
    }
    Ok(mesh)
}

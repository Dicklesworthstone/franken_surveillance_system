#![forbid(unsafe_code)]
#![cfg_attr(not(test), deny(clippy::unreachable))]
//! Offline Forge-style safe-Rust specialization proof path (`FSS-168`, `fss-x4a.23.18`).
//!
//! Implements the normative contract from `docs/GRAPH_INTELLIGENCE_ARCHITECTURE.md` §11 and
//! `docs/deep-dives/FRANKEN_NETWORKX.md` §11:
//! - Deterministic offline safe-Rust code emission (`#![forbid(unsafe_code)]`, zero runtime JIT)
//!   pinned to exact generator inputs, source output digest, toolchain identity, contract basis,
//!   and reference oracle digest.
//! - Precomputed immutable CSR (Compressed Sparse Row) adjacency layout + bounded scratch-arena
//!   memory plan (`ForgeMemoryPlan`) with strict capability pre-filtering BEFORE expansion.
//! - Default-off artifact lifecycle (`Disabled` / `Staged` / `Qualified` / `Enabled` / `Quarantined`)
//!   with explicit `inspect`, `doctor`, `qualify_against_reference_oracle`, `enable`, `disable`,
//!   and `quarantine` operations.
//! - Same-binary A/A determinism + A/B differential parity qualification via `FSS-196`
//!   [`ExperimentReceipt`] across 10 adversarial graph families, `FSS-153`
//!   [`CanonicalGraphEnvelope`] integrity checks, and `FSS-165` [`GraphAlgorithmWitness`].
//! - Automatic fail-closed fallback to the generic reference path (`analyse_bridges`) whenever an
//!   artifact is disabled, unqualified, quarantined, out-of-shape-region, stale, or fails `doctor`.
//! - `FSS-109` durable wire serialization (`FSSFRG01` v1) with fail-closed checksum & decode checks.

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;

use fss_core::durable::{DurableError, DurableFormat};
use fss_core::experiment::{
    ComparisonOutcome, ExperimentError, ExperimentKind, ExperimentReceipt, ExperimentRun,
};
use fss_core::{
    CanonicalDecode, CanonicalDecoder, CanonicalEncode, CanonicalEncoder, ContentDigest,
    ContractError, GraphAlgorithmWitness, GraphAlgorithmWitnessParams, LedgerAnchor,
};

use crate::bridges::{
    BridgeAnalysis, BridgeCounters, BridgeOutput, BridgeSeparation, ComplexityBound, GraphBudget,
    VertexSeparation, analyse_bridges,
};
use crate::canonical_codec::CanonicalGraphEnvelope;
use crate::graph::{GraphBuilder, GraphError, UndirectedGraph};
use crate::registry::{
    ALGORITHM_ID, DECISION_PATH_DIGEST_DOMAIN, EXACTNESS, POLICY_ID, TIE_BREAK_POLICY_ID,
};

/// Durable wire magic for serialized [`ForgeCompiledArtifact`] (`FSS-109`).
pub const FORGE_ARTIFACT_MAGIC: [u8; 8] = *b"FSSFRG01";
/// Supported durable wire format version.
pub const FORGE_ARTIFACT_VERSION: u32 = 1;
/// Hard ceiling on serialized artifact wire bytes (512 KiB).
pub const MAX_FORGE_ARTIFACT_WIRE_BYTES: usize = 512 * 1024;
/// Registered implementation identity for specialized CSR `ALG-BRIDGE-001` witnesses.
pub const FORGE_SPECIALIZED_IMPLEMENTATION_ID: &str =
    "fss-graph-algorithms:alg-bridge-001:forge-csr-specialized:v1";

const FORGE_SPEC_DIGEST_DOMAIN: &str = "graph_forge.spec.v1";
const FORGE_SOURCE_DIGEST_DOMAIN: &str = "graph_forge.generated_source.v1";
const FORGE_ORACLE_DIGEST_DOMAIN: &str = "graph_forge.reference_oracle_parity.v1";
const FORGE_ARTIFACT_DIGEST_DOMAIN: &str = "graph_forge.compiled_artifact.v1";
const FORGE_BINARY_SPECIALIZED_DOMAIN: &str = "graph_forge.variant.specialized_csr.v1";
const FORGE_BINARY_REFERENCE_DOMAIN: &str = "graph_forge.variant.generic_reference.v1";
const UNSET: u32 = u32::MAX;

/// Proven shape and projection envelope within which a specialized artifact may run.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeShapeRegion {
    /// Maximum node count admitted by this specialization.
    pub max_nodes: usize,
    /// Maximum edge count admitted by this specialization.
    pub max_edges: usize,
    /// Maximum precomputed scratch arena bytes admitted.
    pub max_scratch_bytes: u64,
    /// Projection identities admitted by this specialization.
    pub allowed_projections: BTreeSet<String>,
    /// Required canonical tie-break policy identity.
    pub required_tie_policy: String,
    /// Must remain `true` for undirected simple graphs (`ALG-BRIDGE-001`).
    pub require_undirected_simple: bool,
}

impl ForgeShapeRegion {
    /// Returns whether `(projection_id, node_count, edge_count, tie_policy)` lies strictly inside
    /// this proven region.
    #[must_use]
    pub fn admits(
        &self,
        projection_id: &str,
        node_count: usize,
        edge_count: usize,
        tie_policy: &str,
    ) -> bool {
        self.require_undirected_simple
            && node_count <= self.max_nodes
            && edge_count <= self.max_edges
            && self.allowed_projections.contains(projection_id)
            && self.required_tie_policy == tie_policy
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.max_nodes as u64);
        enc.u64(self.max_edges as u64);
        enc.u64(self.max_scratch_bytes);
        enc.u64(self.allowed_projections.len() as u64);
        for p in &self.allowed_projections {
            enc.text(p);
        }
        enc.text(&self.required_tie_policy);
        enc.bool(self.require_undirected_simple);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let max_nodes = dec.u64()? as usize;
        let max_edges = dec.u64()? as usize;
        let max_scratch_bytes = dec.u64()?;
        let proj_count = dec.u64()? as usize;
        if proj_count == 0 || proj_count > 256 {
            return Err(ContractError::InvalidIdentifier);
        }
        let mut allowed_projections = BTreeSet::new();
        for _ in 0..proj_count {
            allowed_projections.insert(dec.text()?.to_owned());
        }
        let required_tie_policy = dec.text()?.to_owned();
        let require_undirected_simple = dec.bool()?;
        Ok(Self {
            max_nodes,
            max_edges,
            max_scratch_bytes,
            allowed_projections,
            required_tie_policy,
            require_undirected_simple,
        })
    }
}

/// Deterministic bounded scratch-arena memory plan for one CSR specialization.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct ForgeMemoryPlan {
    /// Bytes reserved for CSR row offsets `(max_nodes + 1) * 4`.
    pub csr_offsets_bytes: u64,
    /// Bytes reserved for CSR flat adjacency targets `(2 * max_edges) * 8`.
    pub csr_targets_bytes: u64,
    /// Bytes reserved for iterative Tarjan DFS stack and index arrays.
    pub tarjan_scratch_bytes: u64,
    /// Total planned working bytes (`csr_offsets + csr_targets + tarjan_scratch`).
    pub total_planned_bytes: u64,
}

impl ForgeMemoryPlan {
    /// Computes the exact deterministic memory plan for `region`, failing closed on overflow or
    /// `max_scratch_bytes` exceedance.
    pub fn compute(region: &ForgeShapeRegion) -> Result<Self, ForgeError> {
        let n = region.max_nodes as u64;
        let m = region.max_edges as u64;
        let csr_offsets_bytes = n.checked_add(1).and_then(|v| v.checked_mul(4)).ok_or(
            ForgeError::ScratchBudgetExceeded {
                planned_bytes: u64::MAX,
                max_scratch_bytes: region.max_scratch_bytes,
            },
        )?;
        let csr_targets_bytes = m.checked_mul(2).and_then(|v| v.checked_mul(8)).ok_or(
            ForgeError::ScratchBudgetExceeded {
                planned_bytes: u64::MAX,
                max_scratch_bytes: region.max_scratch_bytes,
            },
        )?;
        // 6 u32 arrays (disc, low, end, parent_edge, cursor, stack) + order + is_cut = 29 bytes/node.
        let tarjan_scratch_bytes = n.checked_mul(29).ok_or(ForgeError::ScratchBudgetExceeded {
            planned_bytes: u64::MAX,
            max_scratch_bytes: region.max_scratch_bytes,
        })?;
        let total_planned_bytes = csr_offsets_bytes
            .checked_add(csr_targets_bytes)
            .and_then(|v| v.checked_add(tarjan_scratch_bytes))
            .ok_or(ForgeError::ScratchBudgetExceeded {
                planned_bytes: u64::MAX,
                max_scratch_bytes: region.max_scratch_bytes,
            })?;
        if total_planned_bytes > region.max_scratch_bytes {
            return Err(ForgeError::ScratchBudgetExceeded {
                planned_bytes: total_planned_bytes,
                max_scratch_bytes: region.max_scratch_bytes,
            });
        }
        Ok(Self {
            csr_offsets_bytes,
            csr_targets_bytes,
            tarjan_scratch_bytes,
            total_planned_bytes,
        })
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.u64(self.csr_offsets_bytes);
        enc.u64(self.csr_targets_bytes);
        enc.u64(self.tarjan_scratch_bytes);
        enc.u64(self.total_planned_bytes);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        Ok(Self {
            csr_offsets_bytes: dec.u64()?,
            csr_targets_bytes: dec.u64()?,
            tarjan_scratch_bytes: dec.u64()?,
            total_planned_bytes: dec.u64()?,
        })
    }
}

/// Lifecycle state of a [`ForgeCompiledArtifact`].
///
/// Specialization is strictly **default-off** (`Disabled` / `Staged`) until same-binary A/A
/// determinism and A/B oracle parity pass and an explicit activation transition occurs.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ForgeArtifactState {
    /// Default-off / explicitly deactivated; execution falls back to the generic reference path.
    Disabled = 0,
    /// Generated offline and staged for parity qualification; not yet eligible for execution.
    Staged = 1,
    /// Passed A/A determinism and A/B oracle parity; ready for explicit activation.
    Qualified = 2,
    /// Explicitly activated inside its proven shape region and compatibility basis.
    Enabled = 3,
    /// Quarantined after parity divergence, determinism alarm, or integrity failure.
    Quarantined = 4,
}

impl ForgeArtifactState {
    /// Stable lowercase wire label.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Disabled => "disabled",
            Self::Staged => "staged",
            Self::Qualified => "qualified",
            Self::Enabled => "enabled",
            Self::Quarantined => "quarantined",
        }
    }

    const fn tag(self) -> u8 {
        self as u8
    }

    fn from_tag(tag: u8) -> Result<Self, ContractError> {
        match tag {
            0 => Ok(Self::Disabled),
            1 => Ok(Self::Staged),
            2 => Ok(Self::Qualified),
            3 => Ok(Self::Enabled),
            4 => Ok(Self::Quarantined),
            _ => Err(ContractError::InvalidIdentifier),
        }
    }
}

/// Canonical adversarial graph families exercised during offline Forge parity qualification.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd)]
pub enum ForgeAdversarialFamily {
    /// Empty graph `(0, 0)`.
    Empty,
    /// Singleton graph `(1, 0)`.
    Singleton,
    /// Path chain `P_8` (every edge is a bridge; all interior nodes are cut vertices).
    Path,
    /// Simple cycle `C_8` (zero bridges, zero cut vertices).
    Cycle,
    /// Star graph `S_7` (center is sole cut vertex; every spoke is a bridge).
    Star,
    /// Barbell of two `K_4` cliques linked by a single bridge edge.
    Barbell,
    /// Multiple disconnected components (tests unreachable-from-root reporting).
    DisconnectedComponents,
    /// Complete graph `K_6` (2-edge- and 2-vertex-connected).
    CompleteKn,
    /// Wheel graph `W_7` (hub + rim).
    Wheel,
    /// Nested biconnected rings sharing one articulation point (figure-8 + tail bridge).
    NestedRings,
}

impl ForgeAdversarialFamily {
    /// Complete deterministic roster of all 10 adversarial families.
    pub const ALL: [Self; 10] = [
        Self::Empty,
        Self::Singleton,
        Self::Path,
        Self::Cycle,
        Self::Star,
        Self::Barbell,
        Self::DisconnectedComponents,
        Self::CompleteKn,
        Self::Wheel,
        Self::NestedRings,
    ];

    /// Canonical lowercase name.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Empty => "empty",
            Self::Singleton => "singleton",
            Self::Path => "path_8",
            Self::Cycle => "cycle_8",
            Self::Star => "star_7",
            Self::Barbell => "barbell_k4_k4",
            Self::DisconnectedComponents => "disconnected_3_comp",
            Self::CompleteKn => "complete_k6",
            Self::Wheel => "wheel_7",
            Self::NestedRings => "nested_rings_tail",
        }
    }

    /// Generates the deterministic canonical [`UndirectedGraph`] and optional root for this family.
    pub fn generate(self) -> Result<(UndirectedGraph, Option<String>), GraphError> {
        let mut b = GraphBuilder::new();
        match self {
            Self::Empty => Ok((b.build()?, None)),
            Self::Singleton => {
                b.add_node("n00");
                Ok((b.build()?, Some("n00".to_owned())))
            }
            Self::Path => {
                for i in 0..8 {
                    b.add_node(format!("p{i:02}"));
                }
                for i in 0..7 {
                    b.add_edge(format!("p{i:02}"), format!("p{:02}", i + 1));
                }
                Ok((b.build()?, Some("p00".to_owned())))
            }
            Self::Cycle => {
                for i in 0..8 {
                    b.add_node(format!("c{i:02}"));
                }
                for i in 0..8 {
                    b.add_edge(format!("c{i:02}"), format!("c{:02}", (i + 1) % 8));
                }
                Ok((b.build()?, Some("c00".to_owned())))
            }
            Self::Star => {
                b.add_node("hub");
                for i in 0..7 {
                    let leaf = format!("leaf{i:02}");
                    b.add_node(&leaf);
                    b.add_edge("hub", &leaf);
                }
                Ok((b.build()?, Some("leaf00".to_owned())))
            }
            Self::Barbell => {
                for i in 0..4 {
                    b.add_node(format!("a{i}"));
                    b.add_node(format!("b{i}"));
                }
                for i in 0..4 {
                    for j in (i + 1)..4 {
                        b.add_edge(format!("a{i}"), format!("a{j}"));
                        b.add_edge(format!("b{i}"), format!("b{j}"));
                    }
                }
                b.add_edge("a3", "b0");
                Ok((b.build()?, Some("a0".to_owned())))
            }
            Self::DisconnectedComponents => {
                for id in ["x0", "x1", "x2", "y0", "y1", "z0"] {
                    b.add_node(id);
                }
                b.add_edge("x0", "x1");
                b.add_edge("x1", "x2");
                b.add_edge("y0", "y1");
                Ok((b.build()?, Some("x0".to_owned())))
            }
            Self::CompleteKn => {
                for i in 0..6 {
                    b.add_node(format!("k{i}"));
                }
                for i in 0..6 {
                    for j in (i + 1)..6 {
                        b.add_edge(format!("k{i}"), format!("k{j}"));
                    }
                }
                Ok((b.build()?, Some("k0".to_owned())))
            }
            Self::Wheel => {
                b.add_node("w_hub");
                for i in 0..7 {
                    b.add_node(format!("w{i}"));
                }
                for i in 0..7 {
                    b.add_edge("w_hub", format!("w{i}"));
                    b.add_edge(format!("w{i}"), format!("w{}", (i + 1) % 7));
                }
                Ok((b.build()?, Some("w0".to_owned())))
            }
            Self::NestedRings => {
                for id in ["r0", "r1", "r2", "r3", "r4", "r5", "tail0", "tail1"] {
                    b.add_node(id);
                }
                // Ring 1: r0-r1-r2-r0
                b.add_edge("r0", "r1");
                b.add_edge("r1", "r2");
                b.add_edge("r2", "r0");
                // Ring 2 sharing articulation point r2: r2-r3-r4-r5-r2
                b.add_edge("r2", "r3");
                b.add_edge("r3", "r4");
                b.add_edge("r4", "r5");
                b.add_edge("r5", "r2");
                // Tail hanging off r4
                b.add_edge("r4", "tail0");
                b.add_edge("tail0", "tail1");
                Ok((b.build()?, Some("r0".to_owned())))
            }
        }
    }
}

/// Deterministic specification driving offline Forge safe-Rust specialization.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeSpecializedKernelSpec {
    /// Stable artifact identity (e.g. `forge:alg-bridge-001:sensor-coverage:v1`).
    pub artifact_id: String,
    /// Registered algorithm identity (`ALG-BRIDGE-001`).
    pub algorithm_id: String,
    /// Registered primary projection identity (e.g. `SensorCoverageGraph`).
    pub projection_id: String,
    /// Pinned `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Pinned authority anchor at artifact generation.
    pub anchor: LedgerAnchor,
    /// Immutable artifact generation counter (`>= 1`).
    pub generation: u64,
    /// Exact proven shape region.
    pub shape_region: ForgeShapeRegion,
    /// Pinned Rust toolchain identity used for offline safe-Rust emission.
    pub toolchain_identity: String,
}

impl ForgeSpecializedKernelSpec {
    /// Validates every field of this specialization specification fail-closed.
    pub fn validate(&self) -> Result<(), ForgeError> {
        if self.artifact_id.trim().is_empty()
            || self.artifact_id.len() > 256
            || self
                .artifact_id
                .bytes()
                .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\')
        {
            return Err(ForgeError::InvalidSpec("artifact_id"));
        }
        if self.algorithm_id != ALGORITHM_ID {
            return Err(ForgeError::InvalidSpec("algorithm_id"));
        }
        if self.shape_region.allowed_projections.is_empty()
            || self.shape_region.allowed_projections.len() > 256
            || self.shape_region.allowed_projections.iter().any(|p| {
                p.trim().is_empty()
                    || p.len() > 256
                    || p.bytes()
                        .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\')
            })
        {
            return Err(ForgeError::InvalidSpec("allowed_projections"));
        }
        if self.projection_id.trim().is_empty()
            || !self
                .shape_region
                .allowed_projections
                .contains(&self.projection_id)
        {
            return Err(ForgeError::InvalidSpec("projection_id"));
        }
        if self.generation == 0 {
            return Err(ForgeError::InvalidSpec("generation"));
        }
        if self.contract_basis_digest.is_laboratory()
            || self.contract_basis_digest.bytes() == [0_u8; 32]
        {
            return Err(ForgeError::InvalidSpec("contract_basis_digest"));
        }
        if self.toolchain_identity.trim().is_empty()
            || self.toolchain_identity.len() > 256
            || self
                .toolchain_identity
                .bytes()
                .any(|b| b.is_ascii_control() || b == b'"' || b == b'\\')
        {
            return Err(ForgeError::InvalidSpec("toolchain_identity"));
        }
        if self.shape_region.required_tie_policy != TIE_BREAK_POLICY_ID
            || !self.shape_region.require_undirected_simple
        {
            return Err(ForgeError::InvalidSpec("shape_region"));
        }
        let _ = ForgeMemoryPlan::compute(&self.shape_region)?;
        Ok(())
    }

    /// Canonical SHA-256 digest of all generator inputs.
    #[must_use]
    pub fn generator_input_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FORGE_SPEC_DIGEST_DOMAIN);
        enc.text(&self.artifact_id);
        enc.text(&self.algorithm_id);
        enc.text(&self.projection_id);
        enc.digest(self.contract_basis_digest);
        self.anchor.encode_canonical(&mut enc);
        enc.u64(self.generation);
        self.shape_region.encode_canonical(&mut enc);
        enc.text(&self.toolchain_identity);
        ContentDigest::sha256(&enc.finish())
    }

    fn encode_canonical(&self, enc: &mut CanonicalEncoder) {
        enc.text(&self.artifact_id);
        enc.text(&self.algorithm_id);
        enc.text(&self.projection_id);
        enc.digest(self.contract_basis_digest);
        self.anchor.encode_canonical(enc);
        enc.u64(self.generation);
        self.shape_region.encode_canonical(enc);
        enc.text(&self.toolchain_identity);
    }

    fn decode_canonical(dec: &mut CanonicalDecoder<'_>) -> Result<Self, ContractError> {
        let artifact_id = dec.text()?.to_owned();
        let algorithm_id = dec.text()?.to_owned();
        let projection_id = dec.text()?.to_owned();
        let contract_basis_digest = dec.digest()?;
        let anchor = LedgerAnchor::decode_canonical(dec)?;
        let generation = dec.u64()?;
        let shape_region = ForgeShapeRegion::decode_canonical(dec)?;
        let toolchain_identity = dec.text()?.to_owned();
        Ok(Self {
            artifact_id,
            algorithm_id,
            projection_id,
            contract_basis_digest,
            anchor,
            generation,
            shape_region,
            toolchain_identity,
        })
    }
}

/// Emits deterministic offline `#![forbid(unsafe_code)]` specialized Rust source code for `spec`.
///
/// Generated source is strictly offline, safe Rust, zero-JIT, and carries exact generator input,
/// shape region, memory plan, tie policy, and toolchain provenance comments.
pub fn emit_specialized_rust_source(
    spec: &ForgeSpecializedKernelSpec,
) -> Result<String, ForgeError> {
    spec.validate()?;
    let plan = ForgeMemoryPlan::compute(&spec.shape_region)?;
    let input_digest = spec.generator_input_digest();
    let projections: Vec<&str> = spec
        .shape_region
        .allowed_projections
        .iter()
        .map(String::as_str)
        .collect();
    Ok(format!(
        "#![forbid(unsafe_code)]\n\
         //! Offline Forge-generated safe-Rust specialization for `{}` (`{}`).\n\
         //! Generator input digest: `{}`\n\
         //! Toolchain: `{}` | Generation: {} | Anchor commit: {}\n\
         //! Tie policy: `{}` | Allowed projections: [{}]\n\
         //! Planned scratch bytes: {} (offsets={}, targets={}, tarjan={})\n\
         //! Constitutional rule: default-off until A/A + A/B parity passes; zero effect authority; automatic reference fallback.\n\
         pub const ARTIFACT_ID: &str = \"{}\";\n\
         pub const ALGORITHM_ID: &str = \"{}\";\n\
         pub const MAX_NODES: usize = {};\n\
         pub const MAX_EDGES: usize = {};\n\
         pub const MAX_SCRATCH_BYTES: u64 = {};\n\
         pub const PLANNED_SCRATCH_BYTES: u64 = {};\n\
         pub const GRANTS_EFFECT_AUTHORITY: bool = false;\n\n\
         #[must_use]\n\
         pub const fn admits_shape(nodes: usize, edges: usize) -> bool {{\n\
             nodes <= MAX_NODES && edges <= MAX_EDGES\n\
         }}\n",
        spec.artifact_id,
        spec.algorithm_id,
        input_digest.to_text(),
        spec.toolchain_identity,
        spec.generation,
        spec.anchor.commit_sequence,
        spec.shape_region.required_tie_policy,
        projections.join(", "),
        plan.total_planned_bytes,
        plan.csr_offsets_bytes,
        plan.csr_targets_bytes,
        plan.tarjan_scratch_bytes,
        spec.artifact_id,
        spec.algorithm_id,
        spec.shape_region.max_nodes,
        spec.shape_region.max_edges,
        spec.shape_region.max_scratch_bytes,
        plan.total_planned_bytes,
    ))
}

/// Computes the canonical SHA-256 digest of generated offline Rust source text.
#[must_use]
pub fn generated_source_digest(source: &str) -> ContentDigest {
    let mut enc = CanonicalEncoder::new();
    enc.text(FORGE_SOURCE_DIGEST_DOMAIN);
    enc.text(source);
    ContentDigest::sha256(&enc.finish())
}

/// Precomputed immutable CSR (Compressed Sparse Row) layout after strict capability pre-filtering.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeCsrLayout {
    /// Authorized canonical node identities in ascending byte order.
    ids: Vec<String>,
    /// Authorized canonical edges `(lo, hi)` in ascending endpoint order.
    edges: Vec<(u32, u32)>,
    /// CSR row offsets of length `ids.len() + 1`.
    offsets: Vec<u32>,
    /// Flat CSR target array storing `(neighbour_idx, edge_idx)` in ascending neighbour order.
    targets: Vec<(u32, u32)>,
    /// Canonical projection digest of the capability-filtered graph (matches `UndirectedGraph::digest`).
    filtered_graph_digest: ContentDigest,
    /// Exact bytes occupied by this CSR layout.
    layout_bytes: u64,
}

impl ForgeCsrLayout {
    /// Compiles a capability-filtered immutable CSR layout from `graph`.
    ///
    /// **Capability non-interference:** When `allowed_nodes` is `Some(set)`, nodes outside `set`
    /// and every incident edge are excluded BEFORE CSR allocation, adjacency construction, or any
    /// DFS expansion, so hidden topology can never alter node indices, counts, degrees, or output.
    pub fn compile_capability_filtered(
        graph: &UndirectedGraph,
        allowed_nodes: Option<&BTreeSet<String>>,
        max_scratch_bytes: u64,
    ) -> Result<(Self, UndirectedGraph), ForgeError> {
        let filtered = filter_graph_by_capability(graph, allowed_nodes)?;
        let n = filtered.node_count();
        let m = filtered.edge_count();
        let offsets_bytes = (n as u64 + 1).saturating_mul(4);
        let targets_bytes = (m as u64).saturating_mul(2).saturating_mul(8);
        let tarjan_bytes = (n as u64).saturating_mul(29);
        let layout_bytes = offsets_bytes.saturating_add(targets_bytes);
        let total_needed = layout_bytes.saturating_add(tarjan_bytes);
        if total_needed > max_scratch_bytes {
            return Err(ForgeError::ScratchBudgetExceeded {
                planned_bytes: total_needed,
                max_scratch_bytes,
            });
        }
        let mut offsets = Vec::with_capacity(n + 1);
        let mut targets = Vec::with_capacity(m * 2);
        let mut cursor = 0_u32;
        for u in 0..n {
            offsets.push(cursor);
            let nbrs = filtered.neighbours(u as u32);
            targets.extend_from_slice(nbrs);
            cursor = cursor.saturating_add(nbrs.len() as u32);
        }
        offsets.push(cursor);
        let csr = Self {
            ids: filtered.ids().to_vec(),
            edges: filtered.edges().to_vec(),
            offsets,
            targets,
            filtered_graph_digest: filtered.digest(),
            layout_bytes,
        };
        Ok((csr, filtered))
    }

    /// Number of authorized nodes in this CSR layout.
    #[must_use]
    pub fn node_count(&self) -> usize {
        self.ids.len()
    }

    /// Number of authorized edges in this CSR layout.
    #[must_use]
    pub fn edge_count(&self) -> usize {
        self.edges.len()
    }

    /// Canonical digest of the capability-filtered graph.
    #[must_use]
    pub const fn filtered_graph_digest(&self) -> ContentDigest {
        self.filtered_graph_digest
    }

    /// Bytes occupied by the CSR offset + target arrays.
    #[must_use]
    pub const fn layout_bytes(&self) -> u64 {
        self.layout_bytes
    }

    #[inline]
    fn row(&self, u: u32) -> &[(u32, u32)] {
        let start = self.offsets[u as usize] as usize;
        let end = self.offsets[u as usize + 1] as usize;
        &self.targets[start..end]
    }
}

/// Filters `graph` strictly to `allowed_nodes` BEFORE any algorithm expansion.
pub fn filter_graph_by_capability(
    graph: &UndirectedGraph,
    allowed_nodes: Option<&BTreeSet<String>>,
) -> Result<UndirectedGraph, GraphError> {
    let Some(allowed) = allowed_nodes else {
        return Ok(graph.clone());
    };
    let mut builder = GraphBuilder::new();
    for id in graph.ids() {
        if allowed.contains(id) {
            builder.add_node(id);
        }
    }
    for &(lo, hi) in graph.edges() {
        let a = graph.id(lo);
        let b = graph.id(hi);
        if allowed.contains(a) && allowed.contains(b) {
            builder.add_edge(a, b);
        }
    }
    builder.build()
}

/// Output of the monomorphic specialized CSR Tarjan bridge kernel.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct SpecializedBridgeRun {
    /// Canonical `ALG-BRIDGE-001` output (bit-identical to `analyse_bridges`).
    pub output: BridgeOutput,
    /// Observed dominant operation counters.
    pub counters: BridgeCounters,
    /// Operations charged (`dfs_node_visits + adjacency_scans`).
    pub operations: u64,
    /// Emitted output entry count.
    pub output_entries: u64,
    /// Peak working scratch bytes.
    pub peak_working_bytes: u64,
    /// Decision-path digest over DFS traversal order.
    pub decision_path_digest: ContentDigest,
    /// Canonical output digest (`output.digest()`).
    pub output_digest: ContentDigest,
}

/// Executes the monomorphic safe-Rust specialized CSR Tarjan kernel over `csr`.
///
/// Honors declared [`GraphBudget`], registered [`ComplexityBound`], and cooperative `cancelled()`.
pub fn execute_specialized_csr_bridges(
    csr: &ForgeCsrLayout,
    root: Option<&str>,
    budget: GraphBudget,
    cancelled: &dyn Fn() -> bool,
) -> Result<SpecializedBridgeRun, GraphError> {
    if cancelled() {
        return Err(GraphError::Cancelled);
    }
    let n = csr.node_count();
    let m = csr.edge_count();
    let node_total = u32::try_from(n).map_err(|_| GraphError::TooLarge)?;
    let root_index = match root {
        None => None,
        Some(id) => Some(
            csr.ids
                .binary_search_by(|probe| probe.as_str().cmp(id))
                .map_err(|_| GraphError::UnknownNode(id.to_owned()))
                .and_then(|pos| u32::try_from(pos).map_err(|_| GraphError::TooLarge))?,
        ),
    };

    let mut disc = vec![UNSET; n];
    let mut low = vec![UNSET; n];
    let mut end = vec![0_u32; n];
    let mut parent_edge = vec![UNSET; n];
    let mut cursor = vec![0_u32; n];
    let mut is_cut = vec![false; n];
    let mut order: Vec<u32> = Vec::with_capacity(n);
    let mut bridge_edges: Vec<u32> = Vec::new();
    let mut stack: Vec<u32> = Vec::with_capacity(n);
    let mut max_stack = 0_usize;
    let mut counters = BridgeCounters::default();
    let mut operations = 0_u64;
    let mut time = 0_u32;
    let mut path = CanonicalEncoder::new();
    path.text(DECISION_PATH_DIGEST_DOMAIN);
    path.text(TIE_BREAK_POLICY_ID);

    let charge_op = |ops: &mut u64| -> Result<(), GraphError> {
        *ops += 1;
        if *ops > budget.max_operations {
            return Err(GraphError::BudgetExhausted {
                dimension: "operations",
                limit: budget.max_operations,
            });
        }
        Ok(())
    };

    for start in root_index.into_iter().chain(0..node_total) {
        if cancelled() {
            return Err(GraphError::Cancelled);
        }
        if disc[start as usize] != UNSET {
            continue;
        }
        charge_op(&mut operations)?;
        counters.dfs_node_visits += 1;
        disc[start as usize] = time;
        low[start as usize] = time;
        time += 1;
        order.push(start);
        path.tag(0);
        path.u64(u64::from(start));
        let mut root_children = 0_u32;
        stack.push(start);
        max_stack = max_stack.max(stack.len());

        while let Some(&u) = stack.last() {
            if cancelled() {
                return Err(GraphError::Cancelled);
            }
            let pos = cursor[u as usize] as usize;
            let row = csr.row(u);
            if let Some(&(v, edge)) = row.get(pos) {
                cursor[u as usize] += 1;
                charge_op(&mut operations)?;
                counters.adjacency_scans += 1;
                if edge == parent_edge[u as usize] {
                    continue;
                }
                if disc[v as usize] == UNSET {
                    charge_op(&mut operations)?;
                    counters.dfs_node_visits += 1;
                    counters.tree_edges += 1;
                    parent_edge[v as usize] = edge;
                    disc[v as usize] = time;
                    low[v as usize] = time;
                    time += 1;
                    order.push(v);
                    path.tag(1);
                    path.u64(u64::from(v));
                    path.u64(u64::from(edge));
                    if u == start {
                        root_children += 1;
                    }
                    stack.push(v);
                    max_stack = max_stack.max(stack.len());
                } else if disc[v as usize] < low[u as usize] {
                    low[u as usize] = disc[v as usize];
                    counters.low_link_updates += 1;
                }
            } else {
                stack.pop();
                end[u as usize] = time.saturating_sub(1);
                if let Some(&p) = stack.last() {
                    if low[u as usize] < low[p as usize] {
                        low[p as usize] = low[u as usize];
                        counters.low_link_updates += 1;
                    }
                    if p != start && low[u as usize] >= disc[p as usize] {
                        is_cut[p as usize] = true;
                    }
                    if low[u as usize] > disc[p as usize] {
                        bridge_edges.push(parent_edge[u as usize]);
                    }
                }
            }
        }
        if root_children >= 2 {
            is_cut[start as usize] = true;
        }
    }

    let id = |node: u32| csr.ids[node as usize].clone();
    let articulation_points: Vec<String> = (0..node_total)
        .filter(|&node| is_cut[node as usize])
        .map(id)
        .collect();
    bridge_edges.sort_unstable();
    let bridges: Vec<(String, String)> = bridge_edges
        .iter()
        .map(|&edge| {
            let (lo, hi) = csr.edges[edge as usize];
            (id(lo), id(hi))
        })
        .collect();

    let mut unreachable_from_root = Vec::new();
    let mut vertex_separations = Vec::new();
    let mut bridge_separations = Vec::new();
    let mut max_separation = 0_usize;

    if let Some(root_idx) = root_index {
        let reach_end = end[root_idx as usize];
        let reachable = |node: u32| disc[node as usize] <= reach_end;
        unreachable_from_root = (0..node_total)
            .filter(|&node| !reachable(node))
            .map(id)
            .collect();
        let mut children: Vec<Vec<u32>> = vec![Vec::new(); n];
        for child in 0..node_total {
            let edge = parent_edge[child as usize];
            if edge != UNSET {
                let (lo, hi) = csr.edges[edge as usize];
                let parent = if lo == child { hi } else { lo };
                children[parent as usize].push(child);
            }
        }
        let subtree = |node: u32| -> &[u32] {
            &order[disc[node as usize] as usize..=end[node as usize] as usize]
        };
        for node in 0..node_total {
            if node == root_idx || !is_cut[node as usize] || !reachable(node) {
                continue;
            }
            let mut separated: Vec<String> = Vec::new();
            for &child in &children[node as usize] {
                if low[child as usize] >= disc[node as usize] {
                    separated.extend(subtree(child).iter().map(|&member| id(member)));
                }
            }
            separated.sort_unstable();
            max_separation = max_separation.max(separated.len());
            counters.separation_entries += separated.len() as u64;
            vertex_separations.push(VertexSeparation {
                node: id(node),
                separated,
            });
        }
        for &edge in &bridge_edges {
            let (lo, hi) = csr.edges[edge as usize];
            let child = if parent_edge[hi as usize] == edge {
                hi
            } else {
                lo
            };
            if !reachable(child) {
                continue;
            }
            let mut separated: Vec<String> =
                subtree(child).iter().map(|&member| id(member)).collect();
            separated.sort_unstable();
            max_separation = max_separation.max(separated.len());
            counters.separation_entries += separated.len() as u64;
            bridge_separations.push(BridgeSeparation {
                edge: (id(lo), id(hi)),
                separated,
            });
        }
    }

    let output = BridgeOutput {
        root: root.map(str::to_owned),
        articulation_points,
        bridges,
        unreachable_from_root,
        vertex_separations,
        bridge_separations,
    };
    let output_entries = output.entries();
    if output_entries > budget.max_output_entries {
        return Err(GraphError::BudgetExhausted {
            dimension: "output_entries",
            limit: budget.max_output_entries,
        });
    }

    let bound = ComplexityBound::for_size(n as u64, m as u64);
    bound.check(
        &counters,
        output.articulation_points.len() as u64,
        output.bridges.len() as u64,
    )?;

    let peak_working_bytes = ((n * 25) + (max_stack * 4) + (max_separation * 4)) as u64;
    let decision_path_digest = ContentDigest::sha256(&path.finish());
    let output_digest = output.digest();

    Ok(SpecializedBridgeRun {
        output,
        counters,
        operations,
        output_entries,
        peak_working_bytes,
        decision_path_digest,
        output_digest,
    })
}

/// Complete offline Forge-specialized artifact with default-off lifecycle, parity proof receipts,
/// doctor diagnostics, and `FSS-109` durable wire persistence.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeCompiledArtifact {
    /// Frozen specialization specification.
    pub spec: ForgeSpecializedKernelSpec,
    /// Precomputed bounded scratch-arena memory plan.
    pub memory_plan: ForgeMemoryPlan,
    /// Deterministic SHA-256 of all generator inputs.
    pub generator_input_digest: ContentDigest,
    /// Deterministic SHA-256 of the emitted offline safe-Rust source.
    pub generated_source_digest: ContentDigest,
    /// Aggregate SHA-256 of reference oracle parity digests across all 10 adversarial families.
    pub reference_oracle_digest: Option<ContentDigest>,
    /// Current lifecycle state (starts `Staged` or `Disabled`; default-off until qualified & enabled).
    pub state: ForgeArtifactState,
    /// Same-binary A/A determinism receipt (`FSS-196`), populated by qualification.
    pub aa_receipt: Option<ExperimentReceipt>,
    /// Reference-vs-Specialized A/B parity receipt (`FSS-196`), populated by qualification.
    pub ab_receipt: Option<ExperimentReceipt>,
    /// Count of adversarial families that passed bit-identical parity.
    pub parity_families_passed: u32,
    /// Optional quarantine reason when `state == Quarantined`.
    pub quarantine_reason: Option<String>,
    /// Constitutional non-authority bit; MUST always be `false`.
    pub grants_effect_authority: bool,
    /// Canonical artifact commitment digest.
    pub artifact_digest: ContentDigest,
}

/// Structured report emitted by [`ForgeCompiledArtifact::inspect`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeInspectReport {
    /// Artifact identity.
    pub artifact_id: String,
    /// Registered algorithm identity.
    pub algorithm_id: String,
    /// Current lifecycle state.
    pub state: ForgeArtifactState,
    /// Immutable generation.
    pub generation: u64,
    /// Planned scratch bytes.
    pub total_planned_bytes: u64,
    /// Count of verified adversarial families.
    pub parity_families_passed: u32,
    /// Whether A/A and A/B receipts both record `ComparisonOutcome::Identical`.
    pub parity_certified: bool,
    /// Always `false`.
    pub grants_effect_authority: bool,
    /// Artifact commitment digest.
    pub artifact_digest: ContentDigest,
}

/// Structured health check emitted by [`ForgeCompiledArtifact::doctor`].
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeDoctorReport {
    /// True iff zero integrity, basis, anchor, or qualification findings exist.
    pub healthy: bool,
    /// Deterministic list of findings (empty iff healthy).
    pub findings: Vec<String>,
    /// Safe recovery guidance.
    pub recovery_guidance: ForgeRecoveryGuidance,
}

/// Safe operator/agent recovery guidance for Forge specialization refusals or fallbacks.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForgeRecoveryGuidance {
    /// Artifact is healthy and eligible when explicitly enabled.
    HealthyNoAction,
    /// Execute generic reference path; safe read-only fallback preserves exact semantics.
    FallbackToGenericReference,
    /// Run offline qualification over all adversarial families before enabling.
    RunOfflineQualification,
    /// Disable or rebuild artifact from the current canonical contract basis and anchor.
    RebuildFromCurrentBasis,
    /// Retry cleanly after cooperative cancellation or budget expansion.
    RetryWithHigherBudget,
}

/// Exact runtime execution path selected by [`execute_with_reference_fallback`].
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForgeExecutionPath {
    /// Ran the qualified, enabled specialized CSR kernel inside its proven shape region.
    SpecializedCsr,
    /// Automatically fell back to the generic reference `analyse_bridges` path.
    FallbackReference {
        /// Exact deterministic reason the specialized artifact was not used.
        reason: ForgeFallbackReason,
    },
}

/// Deterministic fallback reasons guaranteeing zero silent semantic drift.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ForgeFallbackReason {
    /// Artifact is in default-off `Disabled` state.
    DefaultOffDisabled,
    /// Artifact is `Staged` or `Qualified` (not yet explicitly enabled).
    NotEnabled,
    /// Artifact is `Quarantined`.
    Quarantined,
    /// Input graph shape or tie policy fell outside `shape_region`.
    OutOfShapeRegion,
    /// Caller projection identity is not admitted by this artifact.
    ProjectionMismatch,
    /// Authority anchor, contract basis digest, or generation drifted from the artifact's pin.
    AnchorBasisOrGenerationDrift,
    /// Artifact failed `doctor()` integrity verification.
    DoctorIntegrityFailed,
}

/// Caller execution context pinning exact authority basis, anchor, projection, and generation.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ForgeExecutionContext {
    /// Registered projection identity being queried.
    pub projection_id: String,
    /// Exact `ContractBasis` digest.
    pub contract_basis_digest: ContentDigest,
    /// Exact authority anchor.
    pub anchor: LedgerAnchor,
    /// Expected artifact generation (`== artifact.spec.generation` to use specialized path).
    pub expected_generation: u64,
    /// Canonical tie-break policy identity.
    pub tie_policy: String,
}

/// Complete witness-carrying result returned by [`execute_with_reference_fallback`].
#[derive(Clone, Debug, PartialEq)]
pub struct ForgeExecutionResult {
    /// Exact path taken (specialized CSR or automatic generic reference fallback).
    pub execution_path: ForgeExecutionPath,
    /// Exact canonical `ALG-BRIDGE-001` output.
    pub output: BridgeOutput,
    /// Registered `FSS-165` complexity and output witness.
    pub witness: GraphAlgorithmWitness,
    /// Canonical output digest (`output.digest()`).
    pub output_digest: ContentDigest,
    /// Always `false` (cognition-only; never grants effect authority).
    pub grants_effect_authority: bool,
    /// Recovery guidance accompanying this result.
    pub recovery_guidance: ForgeRecoveryGuidance,
}

/// Typed fail-closed errors returned by Forge specialization operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ForgeError {
    /// Invalid specification field.
    InvalidSpec(&'static str),
    /// Planned or actual scratch memory exceeded `max_scratch_bytes`.
    ScratchBudgetExceeded {
        /// Planned working bytes.
        planned_bytes: u64,
        /// Declared maximum scratch bytes.
        max_scratch_bytes: u64,
    },
    /// Invalid lifecycle state transition (e.g. enabling an unqualified or quarantined artifact).
    InvalidLifecycleTransition {
        /// Current state.
        from: ForgeArtifactState,
        /// Requested target state.
        to: ForgeArtifactState,
    },
    /// Artifact attempted to claim effect authority (`grants_effect_authority == true`).
    AuthorityForbidden,
    /// A/A determinism alarm or A/B reference parity divergence detected; artifact quarantined.
    ParityDivergence {
        /// Adversarial family where divergence occurred.
        family: &'static str,
        /// Detail string.
        detail: String,
    },
    /// Underlying graph algorithm error (budget, cancellation, malformed graph, complexity bound).
    Graph(GraphError),
    /// Underlying experiment receipt error (`FSS-196`).
    Experiment(ExperimentError),
    /// Underlying `fss_core` contract error.
    Contract(ContractError),
    /// Durable wire encoding/decoding error (`FSS-109`).
    Durable(String),
}

impl fmt::Display for ForgeError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidSpec(field) => {
                write!(f, "invalid Forge specialization spec field: {field}")
            }
            Self::ScratchBudgetExceeded {
                planned_bytes,
                max_scratch_bytes,
            } => write!(
                f,
                "Forge scratch plan {planned_bytes} bytes exceeds bound {max_scratch_bytes}"
            ),
            Self::InvalidLifecycleTransition { from, to } => write!(
                f,
                "illegal Forge artifact transition {} -> {}",
                from.as_str(),
                to.as_str()
            ),
            Self::AuthorityForbidden => {
                f.write_str("Forge specialization artifact cannot grant effect authority")
            }
            Self::ParityDivergence { family, detail } => {
                write!(f, "Forge parity divergence on family {family}: {detail}")
            }
            Self::Graph(e) => write!(f, "Forge graph error: {e}"),
            Self::Experiment(e) => write!(f, "Forge experiment receipt error: {e}"),
            Self::Contract(e) => write!(f, "Forge contract error: {e}"),
            Self::Durable(msg) => write!(f, "Forge durable codec error: {msg}"),
        }
    }
}

impl std::error::Error for ForgeError {}

impl From<GraphError> for ForgeError {
    fn from(value: GraphError) -> Self {
        Self::Graph(value)
    }
}

impl From<ExperimentError> for ForgeError {
    fn from(value: ExperimentError) -> Self {
        Self::Experiment(value)
    }
}

impl From<ContractError> for ForgeError {
    fn from(value: ContractError) -> Self {
        Self::Contract(value)
    }
}

impl From<DurableError> for ForgeError {
    fn from(value: DurableError) -> Self {
        Self::Durable(value.to_string())
    }
}

impl ForgeCompiledArtifact {
    /// Builds a new default-off (`Staged`) offline Forge specialization artifact from `spec`.
    ///
    /// Also returns the deterministically generated safe-Rust source string.
    pub fn stage_offline(spec: ForgeSpecializedKernelSpec) -> Result<(Self, String), ForgeError> {
        spec.validate()?;
        let memory_plan = ForgeMemoryPlan::compute(&spec.shape_region)?;
        let source = emit_specialized_rust_source(&spec)?;
        let generator_input_digest = spec.generator_input_digest();
        let source_digest = generated_source_digest(&source);
        let mut artifact = Self {
            spec,
            memory_plan,
            generator_input_digest,
            generated_source_digest: source_digest,
            reference_oracle_digest: None,
            state: ForgeArtifactState::Staged,
            aa_receipt: None,
            ab_receipt: None,
            parity_families_passed: 0,
            quarantine_reason: None,
            grants_effect_authority: false,
            artifact_digest: ContentDigest::sha256(b"uncomputed"),
        };
        artifact.artifact_digest = artifact.computed_digest();
        Ok((artifact, source))
    }

    /// Recomputes the canonical SHA-256 commitment digest of this artifact.
    #[must_use]
    pub fn computed_digest(&self) -> ContentDigest {
        let mut enc = CanonicalEncoder::new();
        enc.text(FORGE_ARTIFACT_DIGEST_DOMAIN);
        self.spec.encode_canonical(&mut enc);
        self.memory_plan.encode_canonical(&mut enc);
        enc.digest(self.generator_input_digest);
        enc.digest(self.generated_source_digest);
        enc.bool(self.reference_oracle_digest.is_some());
        if let Some(d) = self.reference_oracle_digest {
            enc.digest(d);
        }
        enc.u8(self.state.tag());
        enc.bool(self.aa_receipt.is_some());
        if let Some(r) = &self.aa_receipt {
            r.encode_canonical(&mut enc);
        }
        enc.bool(self.ab_receipt.is_some());
        if let Some(r) = &self.ab_receipt {
            r.encode_canonical(&mut enc);
        }
        enc.u32(self.parity_families_passed);
        enc.bool(self.quarantine_reason.is_some());
        if let Some(reason) = &self.quarantine_reason {
            enc.text(reason);
        }
        enc.bool(self.grants_effect_authority);
        ContentDigest::sha256(&enc.finish())
    }

    /// Runs same-binary A/A determinism and A/B differential parity qualification across all 10
    /// adversarial graph families (`FSS-153`, `FSS-165`, `FSS-166`, `FSS-196`).
    ///
    /// Transitions `Staged -> Qualified` only when every family agrees bit-identically with the
    /// generic `analyse_bridges` oracle and A/A determinism produces zero alarms.
    pub fn qualify_against_reference_oracle(
        &mut self,
        binary_identity: ContentDigest,
        seed: u64,
        cancelled: &dyn Fn() -> bool,
    ) -> Result<(), ForgeError> {
        if self.state != ForgeArtifactState::Staged && self.state != ForgeArtifactState::Disabled {
            return Err(ForgeError::InvalidLifecycleTransition {
                from: self.state,
                to: ForgeArtifactState::Qualified,
            });
        }
        let mut ref_enc = CanonicalEncoder::new();
        ref_enc.text(FORGE_ORACLE_DIGEST_DOMAIN);
        let mut spec_run1_enc = CanonicalEncoder::new();
        spec_run1_enc.text(FORGE_ORACLE_DIGEST_DOMAIN);
        let mut spec_run2_enc = CanonicalEncoder::new();
        spec_run2_enc.text(FORGE_ORACLE_DIGEST_DOMAIN);
        let mut inputs_enc = CanonicalEncoder::new();
        inputs_enc.text(FORGE_ORACLE_DIGEST_DOMAIN);
        inputs_enc.u64(seed);

        let mut passed = 0_u32;
        for family in ForgeAdversarialFamily::ALL {
            if cancelled() {
                return Err(ForgeError::Graph(GraphError::Cancelled));
            }
            let (graph, root) = family.generate()?;
            // Verify FSS-153 canonical graph envelope integrity on every adversarial fixture.
            let env = CanonicalGraphEnvelope::from_undirected(&graph, cancelled())
                .map_err(|e| ForgeError::Durable(e.to_string()))?;
            let wire = env
                .to_canonical_bytes()
                .map_err(|e| ForgeError::Durable(e.to_string()))?;
            let (decoded, _payload) = CanonicalGraphEnvelope::from_canonical_bytes(
                &wire,
                Some(graph.digest()),
                Some(env.envelope_digest),
                cancelled(),
            )
            .map_err(|e| ForgeError::Durable(e.to_string()))?;
            if decoded.hashes.graph_digest != graph.digest() {
                return Err(ForgeError::ParityDivergence {
                    family: family.as_str(),
                    detail: "FSS-153 canonical graph envelope digest mismatch".to_owned(),
                });
            }
            inputs_enc.text(family.as_str());
            inputs_enc.digest(graph.digest());

            let budget = GraphBudget::registered(&graph);
            let reference: BridgeAnalysis = analyse_bridges(&graph, root.as_deref(), budget)?;
            let _ref_witness =
                reference.witness(&self.spec.projection_id, self.spec.anchor.clone())?;

            let family_needed_bytes = (graph.node_count() as u64 + 1)
                .saturating_mul(4)
                .saturating_add((graph.edge_count() as u64).saturating_mul(16))
                .saturating_add((graph.node_count() as u64).saturating_mul(29));
            let qual_scratch_limit = self
                .spec
                .shape_region
                .max_scratch_bytes
                .max(family_needed_bytes);
            let (csr, _) =
                ForgeCsrLayout::compile_capability_filtered(&graph, None, qual_scratch_limit)?;
            let run1 = execute_specialized_csr_bridges(&csr, root.as_deref(), budget, cancelled)?;
            let run2 = execute_specialized_csr_bridges(&csr, root.as_deref(), budget, cancelled)?;

            if run1.output_digest != run2.output_digest || run1.output != run2.output {
                self.quarantine(format!(
                    "A/A determinism alarm on family {}",
                    family.as_str()
                ));
                return Err(ForgeError::ParityDivergence {
                    family: family.as_str(),
                    detail: "same-binary A/A determinism alarm".to_owned(),
                });
            }
            if run1.output_digest != reference.output_digest || run1.output != reference.output {
                self.quarantine(format!(
                    "A/B oracle divergence on family {}",
                    family.as_str()
                ));
                return Err(ForgeError::ParityDivergence {
                    family: family.as_str(),
                    detail: "specialized CSR output diverged from generic reference oracle"
                        .to_owned(),
                });
            }
            ref_enc.text(family.as_str());
            ref_enc.digest(reference.output_digest);
            spec_run1_enc.text(family.as_str());
            spec_run1_enc.digest(run1.output_digest);
            spec_run2_enc.text(family.as_str());
            spec_run2_enc.digest(run2.output_digest);
            passed += 1;
        }

        let inputs_digest = ContentDigest::sha256(&inputs_enc.finish());
        let ref_digest = ContentDigest::sha256(&ref_enc.finish());
        let spec_digest_1 = ContentDigest::sha256(&spec_run1_enc.finish());
        let spec_digest_2 = ContentDigest::sha256(&spec_run2_enc.finish());

        // FSS-196 same-binary A/A determinism receipt.
        let aa_receipt = ExperimentReceipt::compare(
            format!("exp:aa:{}:{seed}", self.spec.artifact_id),
            ExperimentKind::Aa,
            ExperimentRun {
                run_id: "aa:specialized:1".to_owned(),
                variant_id: None,
                binary_identity,
                inputs_digest,
                schedule_seed: Some(seed),
                outcome_digest: Some(spec_digest_1),
            },
            ExperimentRun {
                run_id: "aa:specialized:2".to_owned(),
                variant_id: None,
                binary_identity,
                inputs_digest,
                schedule_seed: Some(seed),
                outcome_digest: Some(spec_digest_2),
            },
        )?;
        if aa_receipt.comparison != ComparisonOutcome::Identical
            || aa_receipt.is_determinism_alarm()
        {
            self.quarantine("A/A receipt recorded determinism alarm".to_owned());
            return Err(ForgeError::ParityDivergence {
                family: "aggregate",
                detail: "A/A receipt failed determinism".to_owned(),
            });
        }

        // FSS-196 A/B reference vs specialized parity receipt.
        let ref_binary = ContentDigest::sha256(FORGE_BINARY_REFERENCE_DOMAIN.as_bytes());
        let spec_binary = ContentDigest::sha256(FORGE_BINARY_SPECIALIZED_DOMAIN.as_bytes());
        let ab_receipt = ExperimentReceipt::compare(
            format!("exp:ab:{}:{seed}", self.spec.artifact_id),
            ExperimentKind::Ab,
            ExperimentRun {
                run_id: "ab:generic-reference".to_owned(),
                variant_id: Some("generic_reference".to_owned()),
                binary_identity: ref_binary,
                inputs_digest,
                schedule_seed: Some(seed),
                outcome_digest: Some(ref_digest),
            },
            ExperimentRun {
                run_id: "ab:forge-specialized-csr".to_owned(),
                variant_id: Some("forge_specialized_csr".to_owned()),
                binary_identity: spec_binary,
                inputs_digest,
                schedule_seed: Some(seed),
                outcome_digest: Some(spec_digest_1),
            },
        )?;
        if ab_receipt.comparison != ComparisonOutcome::Identical {
            self.quarantine("A/B receipt recorded oracle divergence".to_owned());
            return Err(ForgeError::ParityDivergence {
                family: "aggregate",
                detail: "A/B receipt failed parity".to_owned(),
            });
        }

        self.reference_oracle_digest = Some(ref_digest);
        self.aa_receipt = Some(aa_receipt);
        self.ab_receipt = Some(ab_receipt);
        self.parity_families_passed = passed;
        self.quarantine_reason = None;
        self.state = ForgeArtifactState::Qualified;
        self.artifact_digest = self.computed_digest();
        Ok(())
    }

    /// Explicitly activates a qualified artifact (`Qualified -> Enabled`).
    ///
    /// Refuses fail-closed from `Disabled`, `Staged`, or `Quarantined`.
    pub fn enable(&mut self) -> Result<(), ForgeError> {
        if self.grants_effect_authority {
            return Err(ForgeError::AuthorityForbidden);
        }
        if self.state != ForgeArtifactState::Qualified {
            return Err(ForgeError::InvalidLifecycleTransition {
                from: self.state,
                to: ForgeArtifactState::Enabled,
            });
        }
        let parity_ok = self.reference_oracle_digest.is_some()
            && self
                .aa_receipt
                .as_ref()
                .is_some_and(|r| r.comparison == ComparisonOutcome::Identical)
            && self
                .ab_receipt
                .as_ref()
                .is_some_and(|r| r.comparison == ComparisonOutcome::Identical)
            && self.parity_families_passed as usize == ForgeAdversarialFamily::ALL.len();
        if !parity_ok {
            return Err(ForgeError::InvalidLifecycleTransition {
                from: self.state,
                to: ForgeArtifactState::Enabled,
            });
        }
        self.state = ForgeArtifactState::Enabled;
        self.artifact_digest = self.computed_digest();
        Ok(())
    }

    /// Safely deactivates the artifact back to default-off `Disabled` (instant rollback).
    pub fn disable(&mut self) {
        self.state = ForgeArtifactState::Disabled;
        self.artifact_digest = self.computed_digest();
    }

    /// Quarantines the artifact with an explicit diagnostic reason.
    pub fn quarantine(&mut self, reason: String) {
        self.state = ForgeArtifactState::Quarantined;
        self.quarantine_reason = Some(reason);
        self.artifact_digest = self.computed_digest();
    }

    /// Returns a read-only inspection summary of this artifact.
    #[must_use]
    pub fn inspect(&self) -> ForgeInspectReport {
        let parity_certified = self.reference_oracle_digest.is_some()
            && self
                .aa_receipt
                .as_ref()
                .is_some_and(|r| r.comparison == ComparisonOutcome::Identical)
            && self
                .ab_receipt
                .as_ref()
                .is_some_and(|r| r.comparison == ComparisonOutcome::Identical)
            && self.parity_families_passed as usize == ForgeAdversarialFamily::ALL.len();
        ForgeInspectReport {
            artifact_id: self.spec.artifact_id.clone(),
            algorithm_id: self.spec.algorithm_id.clone(),
            state: self.state,
            generation: self.spec.generation,
            total_planned_bytes: self.memory_plan.total_planned_bytes,
            parity_families_passed: self.parity_families_passed,
            parity_certified,
            grants_effect_authority: self.grants_effect_authority,
            artifact_digest: self.artifact_digest,
        }
    }

    /// Runs fail-closed integrity, source-digest, authority, qualification, basis, and anchor
    /// diagnostics on this artifact.
    #[must_use]
    pub fn doctor(
        &self,
        expected_basis_digest: ContentDigest,
        expected_anchor: &LedgerAnchor,
    ) -> ForgeDoctorReport {
        let mut findings = Vec::new();
        if self.grants_effect_authority {
            findings.push("artifact illegally claims grants_effect_authority=true".to_owned());
        }
        if let Err(err) = self.spec.validate() {
            findings.push(format!("spec invalid: {err}"));
        } else if let Ok(expected_plan) = ForgeMemoryPlan::compute(&self.spec.shape_region)
            && expected_plan != self.memory_plan
        {
            findings.push("memory_plan disagrees with shape_region".to_owned());
        }
        if self.generator_input_digest != self.spec.generator_input_digest() {
            findings.push("generator_input_digest disagrees with spec".to_owned());
        }
        match emit_specialized_rust_source(&self.spec) {
            Ok(src) => {
                if generated_source_digest(&src) != self.generated_source_digest {
                    findings.push(
                        "generated_source_digest disagrees with offline safe-Rust emission"
                            .to_owned(),
                    );
                }
            }
            Err(err) => findings.push(format!("offline source regeneration failed: {err}")),
        }
        if self.artifact_digest != self.computed_digest() {
            findings.push("artifact_digest tamper/mismatch detected".to_owned());
        }
        if self.spec.contract_basis_digest != expected_basis_digest {
            findings.push("contract_basis_digest drifted from active basis".to_owned());
        }
        if &self.spec.anchor != expected_anchor {
            findings.push("authority anchor drifted from active deployment anchor".to_owned());
        }
        if self.state == ForgeArtifactState::Quarantined {
            findings.push(format!(
                "artifact is quarantined: {}",
                self.quarantine_reason.as_deref().unwrap_or("unspecified")
            ));
        }
        let parity_ok = self.reference_oracle_digest.is_some()
            && self
                .aa_receipt
                .as_ref()
                .is_some_and(|r| r.comparison == ComparisonOutcome::Identical)
            && self
                .ab_receipt
                .as_ref()
                .is_some_and(|r| r.comparison == ComparisonOutcome::Identical)
            && self.parity_families_passed as usize == ForgeAdversarialFamily::ALL.len();
        if self.state == ForgeArtifactState::Enabled && !parity_ok {
            findings.push("enabled artifact lacks verified A/A + A/B parity receipts".to_owned());
        }
        let healthy = findings.is_empty();
        let recovery_guidance = if healthy {
            ForgeRecoveryGuidance::HealthyNoAction
        } else if findings.len() == 1
            && findings[0].contains("parity receipts")
            && self.state != ForgeArtifactState::Quarantined
        {
            ForgeRecoveryGuidance::RunOfflineQualification
        } else {
            ForgeRecoveryGuidance::RebuildFromCurrentBasis
        };
        ForgeDoctorReport {
            healthy,
            findings,
            recovery_guidance,
        }
    }

    /// Durable `FSS-109` wire format specification (`FSSFRG01` v1).
    #[must_use]
    pub fn durable_format() -> DurableFormat {
        DurableFormat::canonical(
            &FORGE_ARTIFACT_MAGIC,
            FORGE_ARTIFACT_VERSION,
            MAX_FORGE_ARTIFACT_WIRE_BYTES,
        )
    }

    /// Encodes this artifact into checksummed `FSS-109` `FSSFRG01` v1 wire bytes.
    pub fn to_wire_bytes(&self) -> Result<Vec<u8>, ForgeError> {
        if self.grants_effect_authority {
            return Err(ForgeError::AuthorityForbidden);
        }
        let mut enc = CanonicalEncoder::new();
        self.spec.encode_canonical(&mut enc);
        self.memory_plan.encode_canonical(&mut enc);
        enc.digest(self.generator_input_digest);
        enc.digest(self.generated_source_digest);
        enc.bool(self.reference_oracle_digest.is_some());
        if let Some(d) = self.reference_oracle_digest {
            enc.digest(d);
        }
        enc.u8(self.state.tag());
        encode_optional_receipt(self.aa_receipt.as_ref(), &mut enc);
        encode_optional_receipt(self.ab_receipt.as_ref(), &mut enc);
        enc.u32(self.parity_families_passed);
        enc.bool(self.quarantine_reason.is_some());
        if let Some(reason) = &self.quarantine_reason {
            enc.text(reason);
        }
        enc.bool(self.grants_effect_authority);
        enc.digest(self.artifact_digest);
        Ok(Self::durable_format().encode(&enc.finish())?)
    }

    /// Decodes and verifies an artifact from `FSSFRG01` v1 bytes fail-closed.
    pub fn from_wire_bytes(raw: &[u8]) -> Result<Self, ForgeError> {
        let frame = Self::durable_format().decode(raw)?;
        let mut dec = CanonicalDecoder::new(frame.payload());
        let spec = ForgeSpecializedKernelSpec::decode_canonical(&mut dec)?;
        let memory_plan = ForgeMemoryPlan::decode_canonical(&mut dec)?;
        let generator_input_digest = dec.digest()?;
        let generated_source_digest = dec.digest()?;
        let reference_oracle_digest = if dec.bool()? {
            Some(dec.digest()?)
        } else {
            None
        };
        let state = ForgeArtifactState::from_tag(dec.u8()?)?;
        let aa_receipt = decode_optional_receipt(&mut dec)?;
        let ab_receipt = decode_optional_receipt(&mut dec)?;
        let parity_families_passed = dec.u32()?;
        let quarantine_reason = if dec.bool()? {
            Some(dec.text()?.to_owned())
        } else {
            None
        };
        let grants_effect_authority = dec.bool()?;
        let artifact_digest = dec.digest()?;
        dec.ensure_finished()?;

        if grants_effect_authority {
            return Err(ForgeError::AuthorityForbidden);
        }
        spec.validate()?;
        if memory_plan != ForgeMemoryPlan::compute(&spec.shape_region)? {
            return Err(ForgeError::Durable(
                "decoded memory_plan disagrees with shape_region".to_owned(),
            ));
        }
        let artifact = Self {
            spec,
            memory_plan,
            generator_input_digest,
            generated_source_digest,
            reference_oracle_digest,
            state,
            aa_receipt,
            ab_receipt,
            parity_families_passed,
            quarantine_reason,
            grants_effect_authority,
            artifact_digest,
        };
        if artifact.artifact_digest != artifact.computed_digest() {
            return Err(ForgeError::Durable(
                "artifact commitment digest mismatch on decode".to_owned(),
            ));
        }
        Ok(artifact)
    }
}

fn encode_optional_receipt(receipt: Option<&ExperimentReceipt>, enc: &mut CanonicalEncoder) {
    enc.bool(receipt.is_some());
    if let Some(r) = receipt {
        enc.text(&r.experiment_id);
        r.kind.encode_canonical(enc);
        for run in &r.runs {
            run.encode_canonical(enc);
        }
    }
}

fn decode_optional_receipt(
    dec: &mut CanonicalDecoder<'_>,
) -> Result<Option<ExperimentReceipt>, ForgeError> {
    if !dec.bool()? {
        return Ok(None);
    }
    let experiment_id = dec.text()?.to_owned();
    let kind = ExperimentKind::decode_canonical(dec)?;
    let run_a = decode_experiment_run(dec)?;
    let run_b = decode_experiment_run(dec)?;
    Ok(Some(ExperimentReceipt::compare(
        experiment_id,
        kind,
        run_a,
        run_b,
    )?))
}

fn decode_experiment_run(dec: &mut CanonicalDecoder<'_>) -> Result<ExperimentRun, ContractError> {
    let run_id = dec.text()?.to_owned();
    let variant_id = if dec.bool()? {
        Some(dec.text()?.to_owned())
    } else {
        None
    };
    let binary_identity = dec.digest()?;
    let inputs_digest = dec.digest()?;
    let schedule_seed = if dec.bool()? { Some(dec.u64()?) } else { None };
    let outcome_digest = if dec.bool()? {
        Some(dec.digest()?)
    } else {
        None
    };
    Ok(ExperimentRun {
        run_id,
        variant_id,
        binary_identity,
        inputs_digest,
        schedule_seed,
        outcome_digest,
    })
}

/// Executes `ALG-BRIDGE-001` through `artifact` when eligible, or **automatically falls back to
/// the generic reference path (`analyse_bridges`)** whenever the artifact is disabled, unqualified,
/// quarantined, out of shape region, drifted, or fails `doctor`.
///
/// Capability pre-filtering (`allowed_nodes`) is ALWAYS applied BEFORE any expansion or CSR build.
pub fn execute_with_reference_fallback(
    artifact: &ForgeCompiledArtifact,
    ctx: &ForgeExecutionContext,
    graph: &UndirectedGraph,
    allowed_nodes: Option<&BTreeSet<String>>,
    root: Option<&str>,
    budget: GraphBudget,
    cancelled: &dyn Fn() -> bool,
) -> Result<ForgeExecutionResult, ForgeError> {
    if cancelled() {
        return Err(ForgeError::Graph(GraphError::Cancelled));
    }
    if artifact.grants_effect_authority {
        return Err(ForgeError::AuthorityForbidden);
    }

    // Strict capability pre-filtering BEFORE shape checking, CSR compilation, or expansion.
    let filtered = filter_graph_by_capability(graph, allowed_nodes)?;

    let fallback_reason = match artifact.state {
        ForgeArtifactState::Disabled => Some(ForgeFallbackReason::DefaultOffDisabled),
        ForgeArtifactState::Staged | ForgeArtifactState::Qualified => {
            Some(ForgeFallbackReason::NotEnabled)
        }
        ForgeArtifactState::Quarantined => Some(ForgeFallbackReason::Quarantined),
        ForgeArtifactState::Enabled => {
            if !artifact
                .spec
                .shape_region
                .allowed_projections
                .contains(&ctx.projection_id)
            {
                Some(ForgeFallbackReason::ProjectionMismatch)
            } else if ctx.expected_generation != artifact.spec.generation
                || ctx.contract_basis_digest != artifact.spec.contract_basis_digest
                || ctx.anchor != artifact.spec.anchor
            {
                Some(ForgeFallbackReason::AnchorBasisOrGenerationDrift)
            } else if !artifact.spec.shape_region.admits(
                &ctx.projection_id,
                filtered.node_count(),
                filtered.edge_count(),
                &ctx.tie_policy,
            ) {
                Some(ForgeFallbackReason::OutOfShapeRegion)
            } else if !artifact
                .doctor(ctx.contract_basis_digest, &ctx.anchor)
                .healthy
            {
                Some(ForgeFallbackReason::DoctorIntegrityFailed)
            } else {
                None
            }
        }
    };

    if let Some(reason) = fallback_reason {
        let reference = analyse_bridges(&filtered, root, budget)?;
        let witness = reference.witness(&ctx.projection_id, ctx.anchor.clone())?;
        return Ok(ForgeExecutionResult {
            execution_path: ForgeExecutionPath::FallbackReference { reason },
            output_digest: reference.output_digest,
            output: reference.output,
            witness,
            grants_effect_authority: false,
            recovery_guidance: ForgeRecoveryGuidance::FallbackToGenericReference,
        });
    }

    let (csr, _) = ForgeCsrLayout::compile_capability_filtered(
        &filtered,
        None,
        artifact.spec.shape_region.max_scratch_bytes,
    )?;
    let specialized = execute_specialized_csr_bridges(&csr, root, budget, cancelled)?;
    let witness = GraphAlgorithmWitness::new(GraphAlgorithmWitnessParams {
        algorithm_id: ALGORITHM_ID.to_owned(),
        implementation_id: FORGE_SPECIALIZED_IMPLEMENTATION_ID.to_owned(),
        projection_id: ctx.projection_id.clone(),
        anchor: ctx.anchor.clone(),
        node_count: csr.node_count() as u64,
        edge_count: csr.edge_count() as u64,
        input_digest: csr.filtered_graph_digest(),
        policy_id: POLICY_ID.to_owned(),
        dominant_operation_counts: specialized.counters.to_map(),
        peak_working_bytes: specialized.peak_working_bytes,
        budget_consumed: BTreeMap::from([
            ("operations".to_owned(), specialized.operations),
            ("output_entries".to_owned(), specialized.output_entries),
        ]),
        exactness: EXACTNESS.to_owned(),
        error_bound: None,
        stop_reason: GraphAlgorithmWitness::STOP_COMPLETED.to_owned(),
        decision_path_digest: specialized.decision_path_digest,
        output_digest: specialized.output_digest,
    })?;

    Ok(ForgeExecutionResult {
        execution_path: ForgeExecutionPath::SpecializedCsr,
        output: specialized.output,
        witness,
        output_digest: specialized.output_digest,
        grants_effect_authority: false,
        recovery_guidance: ForgeRecoveryGuidance::HealthyNoAction,
    })
}

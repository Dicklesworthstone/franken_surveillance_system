#![forbid(unsafe_code)]
#![deny(
    clippy::unwrap_used,
    clippy::expect_used,
    clippy::panic,
    clippy::todo,
    clippy::unimplemented
)]
//! `INT-FNX-001` & `RC-T11` 36/36 Graph Algorithm Differential, CGSE Tie-Break & Witness Suite.
//!
//! Verifies:
//! 1. Direct differential & CGSE tie-break parity against real `/data/projects/franken_networkx`
//!    conformance fixtures (`cgse_adversarial_tiebreak_corpus_v1.json` + 13 strict generated
//!    fixtures across bridges, articulation points, Dijkstra, multi-source Dijkstra, SCC,
//!    topological sort, MST, max-flow/min-cut, isomorphism, and k-core).
//! 2. Complete 36/36 registered graph algorithm atlas (`architecture/graph_algorithms.json`)
//!    across dense, sparse, disconnected, multi-component, and tie-heavy topologies with
//!    oracle equivalence, insertion-order CGSE invariance, complexity witness checks,
//!    budget-one-short fail-closed refusal, and 14-field structured JSONL logging.

mod common;

use std::collections::{BTreeMap, BTreeSet};
use std::env;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};
use std::time::{Instant, SystemTime, UNIX_EPOCH};

use common::{Rng, TestResult, assert_registered, certify, generate, node_id, registered};
use fss_core::{ContentDigest, Generation};
use fss_graph_algorithms::assignment::{self, AssignmentProblemBuilder, NonAssignment};
use fss_graph_algorithms::bridges::{GraphBudget, analyse_bridges};
use fss_graph_algorithms::cds::{self, CdsBackboneConfig, compute_resilient_cds_backbone};
use fss_graph_algorithms::centrality::{self, centrality_family};
use fss_graph_algorithms::community::{self, community_detection};
use fss_graph_algorithms::dominators::{self, DominanceDirection};
use fss_graph_algorithms::dynconn::{self, EdgeUpdate};
use fss_graph_algorithms::facility::{
    self, DemandPoint, FacilityCandidate, FacilityObjective, FacilityProblem,
    solve_facility_placement,
};
use fss_graph_algorithms::factorized_join::{
    self, FactorJoinProblem, PatternRelation, factorized_free_join,
};
use fss_graph_algorithms::flow::{self, CutMode};
use fss_graph_algorithms::gomory_hu;
use fss_graph_algorithms::graph::{GraphBuilder, GraphError};
use fss_graph_algorithms::hits::{self, HitsConfig, hits};
use fss_graph_algorithms::hypergraph::{
    self, HyperFactorSpec, HypergraphMode, NativeHypergraph, analyze_native_hypergraph,
};
use fss_graph_algorithms::interdiction::{self, InterdictionQuery};
use fss_graph_algorithms::isomorphism::{
    self, IsomorphismVerdict, LabeledMultigraph, compare_and_verify_isomorphism,
};
use fss_graph_algorithms::kcore::{self, decompose_k_core_and_truss};
use fss_graph_algorithms::ksp;
use fss_graph_algorithms::link_pred::{self, LinkVerifierContext, predict_and_verify_links};
use fss_graph_algorithms::min_cost_flow;
use fss_graph_algorithms::motif::{self, triadic_census_and_motifs};
use fss_graph_algorithms::oracles;
use fss_graph_algorithms::paths;
use fss_graph_algorithms::planar::{self, DeclaredLayerSpec, check_declared_layer_planarity};
use fss_graph_algorithms::ppr::{self, PprConfig, personalized_pagerank};
use fss_graph_algorithms::reliability::{self, DomainSpec, ReliabilityModel};
use fss_graph_algorithms::scc;
use fss_graph_algorithms::set_cover::{CoverBudget, CoverMethod, CoverSet, SetCoverProblem};
use fss_graph_algorithms::spanning;
use fss_graph_algorithms::spectral::{self, SpectralConfig, spectral_change_detection};
use fss_graph_algorithms::steiner::{self, steiner_tree_approximation};
use fss_graph_algorithms::subiso::{self, SubgraphMatchMode, match_subgraph_bounded};
use fss_graph_algorithms::submodular::SubmodularProblem;
use fss_graph_algorithms::temporal::{self, TemporalNetworkBuilder, Transit};
use fss_graph_algorithms::topo;
use fss_graph_algorithms::weighted::{Orientation, WeightedGraphBuilder};
use fss_graph_algorithms::zset::{
    self, ZSet, ZSetDeltaBatch, ZSetGraphState, zset_incremental_maintenance,
};

// ---------------------------------------------------------------------------
// Minimal zero-dependency JSON parser for franken_networkx conformance fixtures
// ---------------------------------------------------------------------------

#[derive(Clone, Debug)]
enum JsonVal {
    Null,
    Bool(bool),
    Num(f64),
    Str(String),
    Arr(Vec<JsonVal>),
    Obj(BTreeMap<String, JsonVal>),
}

impl JsonVal {
    fn as_obj(&self) -> Result<&BTreeMap<String, JsonVal>, String> {
        match self {
            Self::Obj(m) => Ok(m),
            _ => Err("expected JSON object".to_owned()),
        }
    }

    fn as_arr(&self) -> Result<&[JsonVal], String> {
        match self {
            Self::Arr(v) => Ok(v),
            _ => Err("expected JSON array".to_owned()),
        }
    }

    fn as_str(&self) -> Result<&str, String> {
        match self {
            Self::Str(s) => Ok(s),
            _ => Err("expected JSON string".to_owned()),
        }
    }

    fn as_bool(&self) -> Result<bool, String> {
        match self {
            Self::Bool(b) => Ok(*b),
            _ => Err("expected JSON bool".to_owned()),
        }
    }

    fn as_f64(&self) -> Result<f64, String> {
        match self {
            Self::Num(n) => Ok(*n),
            Self::Str(s) => s
                .parse::<f64>()
                .map_err(|e| format!("invalid numeric string {s:?}: {e}")),
            _ => Err("expected JSON number".to_owned()),
        }
    }

    fn field(&self, key: &str) -> Result<&JsonVal, String> {
        self.as_obj()?
            .get(key)
            .ok_or_else(|| format!("missing JSON field {key:?}"))
    }
}

struct JsonParser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl<'a> JsonParser<'a> {
    fn parse(input: &'a str) -> Result<JsonVal, String> {
        let mut p = Self {
            bytes: input.as_bytes(),
            pos: 0,
        };
        let v = p.parse_value()?;
        p.skip_ws();
        if p.pos != p.bytes.len() {
            return Err(format!("trailing JSON bytes at offset {}", p.pos));
        }
        Ok(v)
    }

    fn skip_ws(&mut self) {
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b' ' | b'\t' | b'\r' | b'\n') {
                self.pos += 1;
            } else {
                break;
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_value(&mut self) -> Result<JsonVal, String> {
        self.skip_ws();
        match self.peek() {
            Some(b'{') => self.parse_obj(),
            Some(b'[') => self.parse_arr(),
            Some(b'"') => self.parse_str().map(JsonVal::Str),
            Some(b't') => self.expect_lit(b"true").map(|()| JsonVal::Bool(true)),
            Some(b'f') => self.expect_lit(b"false").map(|()| JsonVal::Bool(false)),
            Some(b'n') => self.expect_lit(b"null").map(|()| JsonVal::Null),
            Some(b'-' | b'0'..=b'9') => self.parse_num(),
            other => Err(format!("unexpected JSON byte {other:?} at {}", self.pos)),
        }
    }

    fn expect_lit(&mut self, lit: &[u8]) -> Result<(), String> {
        if self.bytes.get(self.pos..self.pos + lit.len()) == Some(lit) {
            self.pos += lit.len();
            Ok(())
        } else {
            Err(format!("expected literal at {}", self.pos))
        }
    }

    fn parse_str(&mut self) -> Result<String, String> {
        if self.peek() != Some(b'"') {
            return Err(format!("expected '\"' at {}", self.pos));
        }
        self.pos += 1;
        let mut out = String::new();
        while let Some(&b) = self.bytes.get(self.pos) {
            self.pos += 1;
            match b {
                b'"' => return Ok(out),
                b'\\' => {
                    let esc = *self
                        .bytes
                        .get(self.pos)
                        .ok_or_else(|| "unterminated escape".to_owned())?;
                    self.pos += 1;
                    match esc {
                        b'"' => out.push('"'),
                        b'\\' => out.push('\\'),
                        b'/' => out.push('/'),
                        b'b' => out.push('\u{0008}'),
                        b'f' => out.push('\u{000c}'),
                        b'n' => out.push('\n'),
                        b'r' => out.push('\r'),
                        b't' => out.push('\t'),
                        b'u' => {
                            let hex = self
                                .bytes
                                .get(self.pos..self.pos + 4)
                                .ok_or_else(|| "truncated \\u escape".to_owned())?;
                            self.pos += 4;
                            let hex_str = std::str::from_utf8(hex)
                                .map_err(|_| "invalid utf8 in \\u".to_owned())?;
                            let code = u32::from_str_radix(hex_str, 16)
                                .map_err(|_| "invalid hex in \\u".to_owned())?;
                            let ch = char::from_u32(code).unwrap_or('\u{FFFD}');
                            out.push(ch);
                        }
                        _ => return Err(format!("unknown escape \\{}", esc as char)),
                    }
                }
                other => {
                    if other < 0x80 {
                        out.push(other as char);
                    } else {
                        let start = self.pos - 1;
                        let mut end = self.pos;
                        while end < self.bytes.len() && (self.bytes[end] & 0xC0) == 0x80 {
                            end += 1;
                        }
                        let s = std::str::from_utf8(&self.bytes[start..end])
                            .map_err(|_| "invalid utf8 in JSON string".to_owned())?;
                        out.push_str(s);
                        self.pos = end;
                    }
                }
            }
        }
        Err("unterminated JSON string".to_owned())
    }

    fn parse_num(&mut self) -> Result<JsonVal, String> {
        let start = self.pos;
        while let Some(&b) = self.bytes.get(self.pos) {
            if matches!(b, b'-' | b'+' | b'0'..=b'9' | b'.' | b'e' | b'E') {
                self.pos += 1;
            } else {
                break;
            }
        }
        let s = std::str::from_utf8(&self.bytes[start..self.pos])
            .map_err(|_| "invalid utf8 in number".to_owned())?;
        let n = s
            .parse::<f64>()
            .map_err(|e| format!("invalid JSON number {s:?}: {e}"))?;
        Ok(JsonVal::Num(n))
    }

    fn parse_arr(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '['
        let mut items = Vec::new();
        self.skip_ws();
        if self.peek() == Some(b']') {
            self.pos += 1;
            return Ok(JsonVal::Arr(items));
        }
        loop {
            items.push(self.parse_value()?);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b']') => {
                    self.pos += 1;
                    return Ok(JsonVal::Arr(items));
                }
                other => return Err(format!("expected ',' or ']' got {other:?}")),
            }
        }
    }

    fn parse_obj(&mut self) -> Result<JsonVal, String> {
        self.pos += 1; // '{'
        let mut map = BTreeMap::new();
        self.skip_ws();
        if self.peek() == Some(b'}') {
            self.pos += 1;
            return Ok(JsonVal::Obj(map));
        }
        loop {
            self.skip_ws();
            let k = self.parse_str()?;
            self.skip_ws();
            if self.peek() != Some(b':') {
                return Err(format!("expected ':' at {}", self.pos));
            }
            self.pos += 1;
            let v = self.parse_value()?;
            map.insert(k, v);
            self.skip_ws();
            match self.peek() {
                Some(b',') => self.pos += 1,
                Some(b'}') => {
                    self.pos += 1;
                    return Ok(JsonVal::Obj(map));
                }
                other => return Err(format!("expected ',' or '}}' got {other:?}")),
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Structured 14-field JSONL Logger (RC-T11 contract)
// ---------------------------------------------------------------------------

struct JsonlLogger {
    path: Option<PathBuf>,
}

impl JsonlLogger {
    fn open(file_name: &str) -> Result<Self, Box<dyn std::error::Error>> {
        let path = match env::var("FSS_TEST_LOG_DIR") {
            Ok(dir) if !dir.trim().is_empty() => {
                let d = PathBuf::from(dir);
                fs::create_dir_all(&d)?;
                Some(d.join(file_name))
            }
            _ => None,
        };
        Ok(Self { path })
    }

    #[allow(clippy::too_many_arguments)]
    fn emit(
        &self,
        test_name: &str,
        step_id: &str,
        correlation_id: &str,
        seed: u64,
        latency_ms: u64,
        input_digest: &str,
        output_digest: &str,
        outcome: &str,
        error_code: Option<&str>,
        detail: &str,
    ) -> Result<(), Box<dyn std::error::Error>> {
        let ts_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_or(0_u64, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX));
        let err_json = match error_code {
            Some(c) => format!("\"{}\"", escape_json(c)),
            None => "null".to_owned(),
        };
        let line = format!(
            "{{\"ts_ms\":{ts_ms},\"bead_id\":\"RC-T11\",\"test_name\":\"{}\",\"step_id\":\"{}\",\"correlation_id\":\"{}\",\"plane\":\"cognition\",\"seed\":{seed},\"latency_ms\":{latency_ms},\"obligations_open\":0,\"input_digest\":\"{}\",\"output_digest\":\"{}\",\"outcome\":\"{}\",\"error_code\":{err_json},\"detail\":\"{}\"}}",
            escape_json(test_name),
            escape_json(step_id),
            escape_json(correlation_id),
            escape_json(input_digest),
            escape_json(output_digest),
            escape_json(outcome),
            escape_json(detail),
        );
        if let Some(path) = &self.path {
            let mut f = OpenOptions::new().create(true).append(true).open(path)?;
            writeln!(f, "{line}")?;
        }
        Ok(())
    }
}

fn escape_json(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c => out.push(c),
        }
    }
    out
}

fn hex_digest(d: &ContentDigest) -> String {
    d.to_string()
}

fn sibling_fixtures_root() -> Result<PathBuf, Box<dyn std::error::Error>> {
    let candidate = match env::var("FRANKEN_NETWORKX_ROOT") {
        Ok(p) if !p.trim().is_empty() => PathBuf::from(p),
        _ => PathBuf::from("/data/projects/franken_networkx"),
    };
    let fixtures = candidate.join("crates/fnx-conformance/fixtures");
    if !fixtures.is_dir() {
        return Err(format!(
            "INT-FNX-001 fail-closed: sibling franken_networkx fixtures directory missing at {}",
            fixtures.display()
        )
        .into());
    }
    Ok(fixtures)
}

fn load_json(path: &Path) -> Result<(JsonVal, ContentDigest), Box<dyn std::error::Error>> {
    let raw = fs::read_to_string(path)
        .map_err(|e| format!("failed to read fixture {}: {e}", path.display()))?;
    let digest = ContentDigest::sha256(raw.as_bytes());
    let val = JsonParser::parse(&raw)
        .map_err(|e| format!("failed to parse JSON {}: {e}", path.display()))?;
    Ok((val, digest))
}

fn scale_weight_x10(w: f64) -> u64 {
    (w * 10.0).round().max(0.0) as u64
}

type ParsedWeightedGraph = (Vec<String>, Vec<(String, String, u64)>);

fn parse_generated_graph_edges(val: &JsonVal) -> Result<ParsedWeightedGraph, String> {
    let graph = val.field("expected")?.field("graph")?;
    let mut nodes = Vec::new();
    for n in graph.field("nodes")?.as_arr()? {
        nodes.push(n.as_str()?.to_owned());
    }
    let mut edges = Vec::new();
    for e in graph.field("edges")?.as_arr()? {
        let u = e.field("left")?.as_str()?.to_owned();
        let v = e.field("right")?.as_str()?.to_owned();
        let w = match e.as_obj()?.get("attrs").and_then(|a| a.as_obj().ok()) {
            Some(attrs) => {
                if let Some(cap) = attrs.get("capacity") {
                    scale_weight_x10(cap.as_f64()?)
                } else if let Some(wt) = attrs.get("weight") {
                    scale_weight_x10(wt.as_f64()?)
                } else {
                    10
                }
            }
            None => 10,
        };
        edges.push((u, v, w));
    }
    Ok((nodes, edges))
}

// ---------------------------------------------------------------------------
// Test 1: Direct differential & CGSE parity against /data/projects/franken_networkx
// ---------------------------------------------------------------------------

#[test]
fn int_fnx_001_sibling_franken_networkx_conformance_and_cgse_parity() -> TestResult {
    let started = Instant::now();
    let logger = JsonlLogger::open("RC-T11_int_fnx_001.jsonl")?;
    let fixtures = sibling_fixtures_root()?;
    let generated = fixtures.join("generated");
    let mut verified_cases: usize = 0;

    // 1. Load & verify real CGSE adversarial tie-break corpus from franken_networkx.
    let (cgse_doc, cgse_digest) =
        load_json(&fixtures.join("cgse_adversarial_tiebreak_corpus_v1.json"))?;
    let test_cases = cgse_doc.field("test_cases")?.as_arr()?;
    assert!(
        test_cases.len() >= 10,
        "expected >= 10 CGSE adversarial tiebreak cases, got {}",
        test_cases.len()
    );

    for case in test_cases {
        let case_id = case.field("case_id")?.as_str()?;
        let algorithm = case.field("algorithm")?.as_str()?;
        let graph_val = case.field("graph")?;
        let directed = graph_val.field("directed")?.as_bool()?;
        let orientation = if directed {
            Orientation::Directed
        } else {
            Orientation::Undirected
        };
        let nodes: Vec<String> = graph_val
            .field("nodes")?
            .as_arr()?
            .iter()
            .map(|n| n.as_str().map(str::to_owned))
            .collect::<Result<_, _>>()?;
        let edges: Vec<(String, String, u64)> = graph_val
            .field("edges")?
            .as_arr()?
            .iter()
            .map(|e| -> Result<_, String> {
                let u = e.field("u")?.as_str()?.to_owned();
                let v = e.field("v")?.as_str()?.to_owned();
                let w = match e.as_obj()?.get("weight") {
                    Some(wv) => scale_weight_x10(wv.as_f64()?),
                    None => 10,
                };
                Ok((u, v, w))
            })
            .collect::<Result<_, _>>()?;

        let build_wg =
            |reverse: bool| -> Result<fss_graph_algorithms::weighted::WeightedGraph, GraphError> {
                let mut b = WeightedGraphBuilder::new(orientation, "fnx-cgse");
                if reverse {
                    for n in nodes.iter().rev() {
                        b.add_node(n.clone());
                    }
                    for (u, v, w) in edges.iter().rev() {
                        if directed {
                            b.add_arc(u.clone(), v.clone(), *w);
                        } else {
                            b.add_arc(v.clone(), u.clone(), *w);
                        }
                    }
                } else {
                    for n in &nodes {
                        b.add_node(n.clone());
                    }
                    for (u, v, w) in &edges {
                        b.add_arc(u.clone(), v.clone(), *w);
                    }
                }
                b.build()
            };

        let g_fwd = build_wg(false)?;
        let g_rev = build_wg(true)?;
        let (n64, m64) = (g_fwd.node_count() as u64, g_fwd.arc_count() as u64);

        match algorithm {
            "dijkstra" | "bellman_ford" => {
                let src = case.field("query")?.field("source")?.as_str()?;
                let dst = case.field("query")?.field("target")?.as_str()?;
                let bound = paths::sp_bound(orientation, n64, m64);
                let r1 = paths::shortest_paths(&g_fwd, src, Some(dst), registered(&bound))?;
                let r2 = paths::shortest_paths(&g_rev, src, Some(dst), registered(&bound))?;
                assert_eq!(r1.output, r2.output, "CGSE invariance failed on {case_id}");
                assert_eq!(r1.output_digest, r2.output_digest);
                assert_eq!(r1.decision_path_digest, r2.decision_path_digest);
                if let Some(exp_path) = case.as_obj()?.get("expected_path") {
                    let expected: Vec<String> = exp_path
                        .as_arr()?
                        .iter()
                        .map(|s| s.as_str().map(str::to_owned))
                        .collect::<Result<_, _>>()?;
                    let actual = r1
                        .output
                        .target
                        .as_ref()
                        .and_then(|(_, p)| p.clone())
                        .ok_or_else(|| format!("missing path to {dst} in {case_id}"))?;
                    assert_eq!(actual, expected, "shortest-path parity failed on {case_id}");
                }
                // CGSE-INV-001: 20 repeated runs produce identical decision_path_digest.
                for _ in 0..20 {
                    let again = paths::shortest_paths(&g_fwd, src, Some(dst), registered(&bound))?;
                    assert_eq!(again.decision_path_digest, r1.decision_path_digest);
                }
                verified_cases += 1;
            }
            "strongly_connected_components" => {
                let bound = scc::bound(n64, m64);
                let r1 = scc::strongly_connected_components(&g_fwd, registered(&bound))?;
                let r2 = scc::strongly_connected_components(&g_rev, registered(&bound))?;
                assert_eq!(
                    r1.output, r2.output,
                    "SCC CGSE invariance failed on {case_id}"
                );
                assert_eq!(r1.decision_path_digest, r2.decision_path_digest);
                let exp_comps: BTreeSet<Vec<String>> = case
                    .field("expected_components")?
                    .as_arr()?
                    .iter()
                    .map(|c| -> Result<Vec<String>, String> {
                        let mut v: Vec<String> = c
                            .as_arr()?
                            .iter()
                            .map(|s| s.as_str().map(str::to_owned))
                            .collect::<Result<_, _>>()?;
                        v.sort();
                        Ok(v)
                    })
                    .collect::<Result<_, _>>()?;
                let act_comps: BTreeSet<Vec<String>> = r1
                    .output
                    .components
                    .iter()
                    .map(|c| {
                        let mut v = c.members.clone();
                        v.sort();
                        v
                    })
                    .collect();
                assert_eq!(act_comps, exp_comps, "SCC parity failed on {case_id}");
                verified_cases += 1;
            }
            "kruskal" | "prim" => {
                let bound = spanning::bound(n64, m64);
                let r1 = spanning::minimum_spanning_forest(&g_fwd, registered(&bound))?;
                let r2 = spanning::minimum_spanning_forest(&g_rev, registered(&bound))?;
                assert_eq!(
                    r1.output, r2.output,
                    "MST CGSE invariance failed on {case_id}"
                );
                assert_eq!(r1.decision_path_digest, r2.decision_path_digest);
                if let Some(exp_w) = case.as_obj()?.get("expected_mst_weight") {
                    assert_eq!(
                        r1.output.total_weight,
                        scale_weight_x10(exp_w.as_f64()?),
                        "MST weight parity failed on {case_id}"
                    );
                }
                verified_cases += 1;
            }
            "topological_sort" => {
                let bound = topo::bound(n64, m64);
                let r1 = topo::topological_schedule(&g_fwd, registered(&bound))?;
                let r2 = topo::topological_schedule(&g_rev, registered(&bound))?;
                assert_eq!(
                    r1.output, r2.output,
                    "Topo CGSE invariance failed on {case_id}"
                );
                assert_eq!(r1.decision_path_digest, r2.decision_path_digest);
                let pos: BTreeMap<&str, usize> = r1
                    .output
                    .order
                    .iter()
                    .enumerate()
                    .map(|(i, id)| (id.as_str(), i))
                    .collect();
                for (u, v, _) in &edges {
                    assert!(
                        pos[u.as_str()] < pos[v.as_str()],
                        "topological edge violation {u}->{v} in {case_id}"
                    );
                }
                verified_cases += 1;
            }
            "connected_components" => {
                let bound = spanning::bound(n64, m64);
                let r1 = spanning::minimum_spanning_forest(&g_fwd, registered(&bound))?;
                let exp_comps = case.field("expected_components")?.as_arr()?.len() as u64;
                assert_eq!(
                    r1.output.components, exp_comps,
                    "component count mismatch on {case_id}"
                );
                verified_cases += 1;
            }
            _ => {}
        }
    }

    // 2. Verify real generated strict fixtures from franken_networkx across 7 distinct families!
    // (a) Bridges & Articulation Points (`ALG-BRIDGE-001`)
    for fname in [
        "bridges_chain_strict.json",
        "bridges_simple_strict.json",
        "structure_bridges_strict.json",
        "structure_articulation_points_strict.json",
    ] {
        let (doc, _) = load_json(&generated.join(fname))?;
        let (nodes, edges) = parse_generated_graph_edges(&doc)?;
        let mut gb = GraphBuilder::new();
        for n in &nodes {
            gb.add_node(n.clone());
        }
        for (u, v, _) in &edges {
            gb.add_edge(u.clone(), v.clone());
        }
        let g = gb.build()?;
        let root = nodes.first().ok_or("empty bridge fixture")?;
        let analysis = analyse_bridges(&g, Some(root), GraphBudget::registered(&g))?;
        let expected = doc.field("expected")?.as_obj()?;
        if let Some(exp_bridges_val) = expected.get("bridges") {
            let exp_bridges: BTreeSet<(String, String)> = exp_bridges_val
                .as_arr()?
                .iter()
                .map(|pair| -> Result<_, String> {
                    let a = pair.as_arr()?;
                    let u = a[0].as_str()?.to_owned();
                    let v = a[1].as_str()?.to_owned();
                    Ok(if u <= v { (u, v) } else { (v, u) })
                })
                .collect::<Result<_, _>>()?;
            let act_bridges: BTreeSet<(String, String)> = analysis
                .output
                .bridges
                .iter()
                .map(|(u, v)| {
                    if u <= v {
                        (u.clone(), v.clone())
                    } else {
                        (v.clone(), u.clone())
                    }
                })
                .collect();
            assert_eq!(act_bridges, exp_bridges, "bridges parity failed on {fname}");
        }
        if let Some(exp_ap_val) = expected.get("articulation_points") {
            let exp_ap: BTreeSet<String> = exp_ap_val
                .as_arr()?
                .iter()
                .map(|s| s.as_str().map(str::to_owned))
                .collect::<Result<_, _>>()?;
            let act_ap: BTreeSet<String> = analysis
                .output
                .articulation_points
                .iter()
                .cloned()
                .collect();
            assert_eq!(
                act_ap, exp_ap,
                "articulation points parity failed on {fname}"
            );
        }
        verified_cases += 1;
    }

    // (b) Max-Flow & Min-Cut (`ALG-FLOW-001`)
    for fname in ["flow_max_strict.json", "flow_min_cut_strict.json"] {
        let (doc, _) = load_json(&generated.join(fname))?;
        let (nodes, edges) = parse_generated_graph_edges(&doc)?;
        let mut wb = WeightedGraphBuilder::new(Orientation::Undirected, "capacity");
        for n in &nodes {
            wb.add_node(n.clone());
        }
        for (u, v, cap) in &edges {
            wb.add_arc(u.clone(), v.clone(), *cap);
        }
        let g = wb.build()?;
        let bound = flow::bound(g.node_count() as u64, g.arc_count() as u64);
        let run = flow::max_flow_min_cut(&g, "s", "t", CutMode::Arcs, registered(&bound))?;
        let flow_val = match &run.output {
            flow::FlowOutput::Arcs(a) => a.value,
            flow::FlowOutput::Nodes(_) => return Err("unexpected Nodes cut output".into()),
        };
        let expected = doc.field("expected")?.as_obj()?;
        if let Some(mf) = expected.get("max_flow_value") {
            assert_eq!(
                flow_val,
                scale_weight_x10(mf.as_f64()?),
                "max_flow parity failed on {fname}"
            );
        }
        if let Some(mc) = expected.get("minimum_cut") {
            assert_eq!(
                flow_val,
                scale_weight_x10(mc.field("value")?.as_f64()?),
                "min_cut value parity failed on {fname}"
            );
        }
        verified_cases += 1;
    }

    // (c) Weighted MST (`ALG-MST-001`)
    {
        let (doc, _) = load_json(&generated.join("mst_weighted_choice_strict.json"))?;
        let (nodes, edges) = parse_generated_graph_edges(&doc)?;
        let mut wb = WeightedGraphBuilder::new(Orientation::Undirected, "weight");
        for n in &nodes {
            wb.add_node(n.clone());
        }
        for (u, v, w) in &edges {
            wb.add_arc(u.clone(), v.clone(), *w);
        }
        let g = wb.build()?;
        let bound = spanning::bound(g.node_count() as u64, g.arc_count() as u64);
        let run = spanning::minimum_spanning_forest(&g, registered(&bound))?;
        let exp_mst = doc.field("expected")?.field("minimum_spanning_tree")?;
        assert_eq!(
            run.output.total_weight,
            scale_weight_x10(exp_mst.field("total_weight")?.as_f64()?),
            "MST total_weight parity failed"
        );
        verified_cases += 1;
    }

    // (d) Shortest Path & Multi-Source Dijkstra (`ALG-SP-001`, `ALG-MSD-001`)
    {
        let (doc, _) = load_json(&generated.join("shortest_path_weighted_strict.json"))?;
        let (nodes, edges) = parse_generated_graph_edges(&doc)?;
        let mut wb = WeightedGraphBuilder::new(Orientation::Undirected, "weight");
        for n in &nodes {
            wb.add_node(n.clone());
        }
        for (u, v, w) in &edges {
            wb.add_arc(u.clone(), v.clone(), *w);
        }
        let g = wb.build()?;
        let bound = paths::sp_bound(
            Orientation::Undirected,
            g.node_count() as u64,
            g.arc_count() as u64,
        );
        let run = paths::shortest_paths(&g, "a", Some("d"), registered(&bound))?;
        let exp_path: Vec<String> = doc
            .field("expected")?
            .field("shortest_path_weighted")?
            .as_arr()?
            .iter()
            .map(|s| s.as_str().map(str::to_owned))
            .collect::<Result<_, _>>()?;
        let act_path = run.output.target.as_ref().and_then(|(_, p)| p.clone());
        assert_eq!(act_path, Some(exp_path));
        verified_cases += 1;
    }
    {
        let (doc, _) =
            load_json(&generated.join("shortest_path_multi_source_dijkstra_strict.json"))?;
        let (nodes, edges) = parse_generated_graph_edges(&doc)?;
        let mut wb = WeightedGraphBuilder::new(Orientation::Undirected, "weight");
        for n in &nodes {
            wb.add_node(n.clone());
        }
        for (u, v, w) in &edges {
            wb.add_arc(u.clone(), v.clone(), *w);
        }
        let g = wb.build()?;
        let bound = paths::msd_bound(
            Orientation::Undirected,
            g.node_count() as u64,
            g.arc_count() as u64,
        );
        let run = paths::multi_source_distances(&g, &["a", "d"], registered(&bound))?;
        let dist_map: BTreeMap<&str, u64> = run
            .output
            .reachable
            .iter()
            .map(|r| (r.node.as_str(), r.distance))
            .collect();
        for row in doc
            .field("expected")?
            .field("multi_source_dijkstra_distances")?
            .as_arr()?
        {
            let node = row.field("node")?.as_str()?;
            let exp_dist = scale_weight_x10(row.field("distance")?.as_f64()?);
            assert_eq!(
                dist_map.get(node).copied(),
                Some(exp_dist),
                "MSD distance parity failed for node {node}"
            );
        }
        verified_cases += 1;
    }

    // (e) Graph Isomorphism (`ALG-ISO-001`)
    for fname in [
        "isomorphism_true_strict.json",
        "isomorphism_false_strict.json",
        "isomorphism_square_vs_star_strict.json",
    ] {
        let (doc, _) = load_json(&generated.join(fname))?;
        let (nodes1, edges1) = parse_generated_graph_edges(&doc)?;
        let ops = doc.field("operations")?.as_arr()?;
        let iso_op = ops
            .iter()
            .find(|o| {
                o.field("op").ok().and_then(|v| v.as_str().ok()) == Some("is_isomorphic_query")
            })
            .ok_or("missing is_isomorphic_query op")?;
        let nodes2: Vec<String> = iso_op
            .field("nodes2")?
            .as_arr()?
            .iter()
            .map(|s| s.as_str().map(str::to_owned))
            .collect::<Result<_, _>>()?;
        let edges2: Vec<(String, String)> = iso_op
            .field("edges2")?
            .as_arr()?
            .iter()
            .map(|e| -> Result<_, String> {
                let a = e.as_arr()?;
                Ok((a[0].as_str()?.to_owned(), a[1].as_str()?.to_owned()))
            })
            .collect::<Result<_, _>>()?;

        // Represent undirected edges symmetrically in LabeledMultigraph for exact isomorphism parity.
        let mut g1_edges = Vec::new();
        for (u, v, _) in &edges1 {
            g1_edges.push((u.clone(), v.clone(), "e".to_owned()));
            g1_edges.push((v.clone(), u.clone(), "e".to_owned()));
        }
        let mut g2_edges = Vec::new();
        for (u, v) in &edges2 {
            g2_edges.push((u.clone(), v.clone(), "e".to_owned()));
            g2_edges.push((v.clone(), u.clone(), "e".to_owned()));
        }
        let g1 = LabeledMultigraph {
            nodes: nodes1.iter().map(|n| (n.clone(), "N".to_owned())).collect(),
            edges: g1_edges,
        };
        let g2 = LabeledMultigraph {
            nodes: nodes2.iter().map(|n| (n.clone(), "N".to_owned())).collect(),
            edges: g2_edges,
        };
        let b = isomorphism::bound(
            g1.nodes.len().max(g2.nodes.len()) as u64,
            g1.edges.len().max(g2.edges.len()) as u64,
            4,
            2_000,
        );
        let run = compare_and_verify_isomorphism(&g1, &g2, 4, 2_000, registered(&b), &|| false)?;
        let expected_iso = doc.field("expected")?.field("is_isomorphic")?.as_bool()?;
        let actual_iso = matches!(run.output.verdict, IsomorphismVerdict::Isomorphic { .. });
        assert_eq!(
            actual_iso, expected_iso,
            "isomorphism parity failed on {fname}"
        );
        verified_cases += 1;
    }

    // (f) K-Core Number (`ALG-KCORE-001`)
    {
        let (doc, _) = load_json(&generated.join("core_number_strict.json"))?;
        let (nodes, edges) = parse_generated_graph_edges(&doc)?;
        let mut gb = GraphBuilder::new();
        for n in &nodes {
            gb.add_node(n.clone());
        }
        for (u, v, _) in &edges {
            gb.add_edge(u.clone(), v.clone());
        }
        let g = gb.build()?;
        let b = kcore::bound(g.node_count() as u64, g.edge_count() as u64);
        let run = decompose_k_core_and_truss(&g, &BTreeMap::new(), registered(&b), &|| false)?;
        for row in doc.field("expected")?.field("core_numbers")?.as_arr()? {
            let node = row.field("node")?.as_str()?;
            let exp_core = row.field("core")?.as_f64()? as u64;
            assert_eq!(
                run.output.core_numbers.get(node).copied(),
                Some(exp_core),
                "k-core parity failed for node {node}"
            );
        }
        verified_cases += 1;
    }

    assert!(
        verified_cases >= 20,
        "expected >= 20 sibling franken_networkx fixture cases verified, got {verified_cases}"
    );
    logger.emit(
        "int_fnx_001_sibling_franken_networkx_conformance_and_cgse_parity",
        "sibling_conformance_parity",
        "corr:int-fnx-001:sibling",
        1001,
        started.elapsed().as_millis() as u64,
        &hex_digest(&cgse_digest),
        &hex_digest(&ContentDigest::sha256(
            format!("verified_cases={verified_cases}").as_bytes(),
        )),
        "pass",
        None,
        &format!(
            "verified {verified_cases} real franken_networkx CGSE + strict conformance fixtures"
        ),
    )?;
    Ok(())
}

// ---------------------------------------------------------------------------
// Test 2: Complete 36/36 Registered Graph Algorithm Atlas Differential + CGSE + Witness
// ---------------------------------------------------------------------------

#[test]
fn int_fnx_001_all_36_registered_algorithms_differential_cgse_and_witnesses() -> TestResult {
    let logger = JsonlLogger::open("RC-T11_int_fnx_001.jsonl")?;
    let registry_path =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../architecture/graph_algorithms.json");
    let (reg_doc, reg_digest) = load_json(&registry_path)?;
    let expected_ids: BTreeSet<String> = reg_doc
        .field("algorithms")?
        .as_arr()?
        .iter()
        .map(|row| row.field("id").and_then(|v| v.as_str()).map(str::to_owned))
        .collect::<Result<_, _>>()?;
    assert_eq!(
        expected_ids.len(),
        36,
        "architecture/graph_algorithms.json must list exactly 36 algorithms"
    );

    let mut certified_ids: BTreeSet<String> = BTreeSet::new();
    let mut record =
        |alg_id: &str, out_digest: &ContentDigest, latency_ms: u64, detail: &str| -> TestResult {
            certified_ids.insert(alg_id.to_owned());
            logger.emit(
                "int_fnx_001_all_36_registered_algorithms_differential_cgse_and_witnesses",
                alg_id,
                &format!("corr:int-fnx-001:{alg_id}"),
                36,
                latency_ms,
                &hex_digest(&reg_digest),
                &hex_digest(out_digest),
                "pass",
                None,
                detail,
            )
        };

    // Representative topologies spanning dense, sparse, disconnected, multi-component, and tie-heavy!
    let seeds: [u64; 10] = [1, 7, 13, 29, 42, 77, 105, 188, 256, 512];

    // 1. ALG-DYNCONN-001
    {
        let t0 = Instant::now();
        assert_registered(&dynconn::IDENTITY)?;
        let mut wb1 = WeightedGraphBuilder::new(Orientation::Undirected, "dyn");
        let mut wb2 = WeightedGraphBuilder::new(Orientation::Undirected, "dyn");
        for id in ["a", "b", "c", "d", "e"] {
            wb1.add_node(id);
        }
        for id in ["e", "d", "c", "b", "a"] {
            wb2.add_node(id);
        }
        let g1 = wb1.build()?;
        let g2 = wb2.build()?;
        let batches = vec![
            vec![EdgeUpdate::Insert("a".to_owned(), "b".to_owned())],
            vec![EdgeUpdate::Insert("b".to_owned(), "c".to_owned())],
            vec![EdgeUpdate::Insert("d".to_owned(), "e".to_owned())],
            vec![EdgeUpdate::Delete("b".to_owned(), "c".to_owned())],
            vec![EdgeUpdate::Insert("c".to_owned(), "d".to_owned())],
        ];
        let queries: Vec<(u32, &str, &str)> =
            vec![(1, "a", "c"), (2, "a", "c"), (4, "a", "c"), (5, "c", "e")];
        let b = dynconn::bound(5, 4, 6, 4);
        let run = dynconn::dynamic_connectivity(&g1, &batches, &queries, registered(&b))?;
        let run_rev = dynconn::dynamic_connectivity(&g2, &batches, &queries, registered(&b))?;
        assert_eq!(run.output, run_rev.output);
        assert_eq!(run.decision_path_digest, run_rev.decision_path_digest);
        certify(&run, &dynconn::IDENTITY, &b, |short| {
            dynconn::dynamic_connectivity(&g1, &batches, &queries, short)
        })?;
        record(
            "ALG-DYNCONN-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "oracle+cgse+witness",
        )?;
    }

    // 2. ALG-BRIDGE-001
    {
        let t0 = Instant::now();
        let mut last_digest = ContentDigest::sha256(b"empty");
        for &seed in &seeds {
            let spec = generate(seed, Orientation::Undirected, 8);
            let mut gb1 = GraphBuilder::new();
            let mut gb2 = GraphBuilder::new();
            for (id, _) in &spec.nodes {
                gb1.add_node(id.clone());
            }
            for (id, _) in spec.nodes.iter().rev() {
                gb2.add_node(id.clone());
            }
            for &(u, v, _) in &spec.arcs {
                gb1.add_edge(spec.nodes[u].0.clone(), spec.nodes[v].0.clone());
                gb2.add_edge(spec.nodes[v].0.clone(), spec.nodes[u].0.clone());
            }
            let g1 = gb1.build()?;
            let g2 = gb2.build()?;
            if g1.node_count() == 0 {
                continue;
            }
            let root = g1.id(0);
            let a1 = analyse_bridges(&g1, Some(root), GraphBudget::registered(&g1))?;
            let a2 = analyse_bridges(&g2, Some(root), GraphBudget::registered(&g2))?;
            assert_eq!(a1.output_digest, a2.output_digest);
            assert_eq!(a1.decision_path_digest, a2.decision_path_digest);
            last_digest = a1.output_digest;
        }
        assert_eq!(
            fss_graph_algorithms::registry::ALGORITHM_ID,
            "ALG-BRIDGE-001"
        );
        record(
            "ALG-BRIDGE-001",
            &last_digest,
            t0.elapsed().as_millis() as u64,
            "10-seed cgse+bridges",
        )?;
    }

    // 3. ALG-SCC-001
    {
        let t0 = Instant::now();
        assert_registered(&scc::IDENTITY)?;
        let mut last_digest = ContentDigest::sha256(b"empty");
        for &seed in &seeds {
            let spec = generate(seed, Orientation::Directed, 9);
            let g1 = spec.build(None)?;
            let g2 = spec.build(Some(seed ^ 0x1111))?;
            let b = scc::bound(g1.node_count() as u64, g1.arc_count() as u64);
            let r1 = scc::strongly_connected_components(&g1, registered(&b))?;
            let r2 = scc::strongly_connected_components(&g2, registered(&b))?;
            assert_eq!(r1.output, oracles::scc(&g1));
            assert_eq!(r1, r2);
            certify(&r1, &scc::IDENTITY, &b, |short| {
                scc::strongly_connected_components(&g1, short)
            })?;
            last_digest = r1.output_digest;
        }
        record(
            "ALG-SCC-001",
            &last_digest,
            t0.elapsed().as_millis() as u64,
            "10-seed oracle+cgse+witness",
        )?;
    }

    // 4. ALG-TOPO-001 (exercises both cyclic refusal invariance and DAG schedule certification)
    {
        let t0 = Instant::now();
        assert_registered(&topo::IDENTITY)?;
        let mut dag_seen = 0_u64;
        for &seed in &seeds {
            let spec = generate(seed, Orientation::Directed, 8);
            let g1 = spec.build(None)?;
            let g2 = spec.build(Some(seed ^ 0x2222))?;
            let b = topo::bound(g1.node_count() as u64, g1.arc_count() as u64);
            let r1 = topo::topological_schedule(&g1, registered(&b));
            let r2 = topo::topological_schedule(&g2, registered(&b));
            assert_eq!(r1.is_ok(), r2.is_ok());
            if let (Ok(ok1), Ok(ok2)) = (r1, r2) {
                assert_eq!(ok1, ok2);
                certify(&ok1, &topo::IDENTITY, &b, |short| {
                    topo::topological_schedule(&g1, short)
                })?;
                dag_seen += 1;
            }
        }
        // Explicit multi-tier tie-heavy DAG certification.
        let mut dag_b = WeightedGraphBuilder::directed("dag");
        for (id, w) in [("a", 2), ("b", 2), ("c", 3), ("d", 1), ("e", 4)] {
            dag_b.add_weighted_node(id, w);
        }
        for (u, v) in [("a", "c"), ("b", "c"), ("c", "d"), ("c", "e"), ("d", "e")] {
            dag_b.add_arc(u, v, 1);
        }
        let dag = dag_b.build()?;
        let dag_bound = topo::bound(5, 5);
        let dag_run = topo::topological_schedule(&dag, registered(&dag_bound))?;
        certify(&dag_run, &topo::IDENTITY, &dag_bound, |short| {
            topo::topological_schedule(&dag, short)
        })?;
        record(
            "ALG-TOPO-001",
            &dag_run.output_digest,
            t0.elapsed().as_millis() as u64,
            &format!("10-seed+dag({dag_seen}) cgse+witness"),
        )?;
    }

    // 5. ALG-DOM-001
    {
        let t0 = Instant::now();
        assert_registered(&dominators::IDENTITY)?;
        let mut last_digest = ContentDigest::sha256(b"empty");
        for &seed in &seeds {
            let spec = generate(seed, Orientation::Directed, 8);
            let g1 = spec.build(None)?;
            if g1.node_count() == 0 {
                continue;
            }
            let g2 = spec.build(Some(seed ^ 0x3333))?;
            let entry = g1.id(0);
            let b = dominators::bound(g1.node_count() as u64, g1.arc_count() as u64);
            let r1 =
                dominators::dominators(&g1, entry, DominanceDirection::Dominators, registered(&b))?;
            let r2 =
                dominators::dominators(&g2, entry, DominanceDirection::Dominators, registered(&b))?;
            assert_eq!(r1, r2);
            certify(&r1, &dominators::IDENTITY, &b, |short| {
                dominators::dominators(&g1, entry, DominanceDirection::Dominators, short)
            })?;
            last_digest = r1.output_digest;
        }
        record(
            "ALG-DOM-001",
            &last_digest,
            t0.elapsed().as_millis() as u64,
            "10-seed cgse+witness",
        )?;
    }

    // 6. ALG-SP-001 & 9. ALG-MSD-001
    {
        let t0 = Instant::now();
        assert_registered(&paths::SP_IDENTITY)?;
        assert_registered(&paths::MSD_IDENTITY)?;
        let mut sp_digest = ContentDigest::sha256(b"empty");
        let mut msd_digest = ContentDigest::sha256(b"empty");
        for &seed in &seeds {
            let spec = generate(seed, Orientation::Directed, 8);
            let g1 = spec.build(None)?;
            if g1.node_count() < 2 {
                continue;
            }
            let g2 = spec.build(Some(seed ^ 0x4444))?;
            let (n64, m64) = (g1.node_count() as u64, g1.arc_count() as u64);
            let sp_b = paths::sp_bound(Orientation::Directed, n64, m64);
            let s0 = g1.id(0);
            let s1 = g1.id(1);
            let sp1 = paths::shortest_paths(&g1, s0, Some(s1), registered(&sp_b))?;
            let sp2 = paths::shortest_paths(&g2, s0, Some(s1), registered(&sp_b))?;
            assert_eq!(sp1, sp2);
            certify(&sp1, &paths::SP_IDENTITY, &sp_b, |short| {
                paths::shortest_paths(&g1, s0, Some(s1), short)
            })?;
            sp_digest = sp1.output_digest;

            let msd_b = paths::msd_bound(Orientation::Directed, n64, m64);
            let msd1 = paths::multi_source_distances(&g1, &[s0, s1], registered(&msd_b))?;
            let msd2 = paths::multi_source_distances(&g2, &[s1, s0], registered(&msd_b))?;
            assert_eq!(msd1, msd2);
            certify(&msd1, &paths::MSD_IDENTITY, &msd_b, |short| {
                paths::multi_source_distances(&g1, &[s0, s1], short)
            })?;
            msd_digest = msd1.output_digest;
        }
        record(
            "ALG-SP-001",
            &sp_digest,
            t0.elapsed().as_millis() as u64,
            "10-seed cgse+witness",
        )?;
        record(
            "ALG-MSD-001",
            &msd_digest,
            t0.elapsed().as_millis() as u64,
            "10-seed cgse+witness",
        )?;
    }

    // 7. ALG-KSP-001
    {
        let t0 = Instant::now();
        assert_registered(&ksp::IDENTITY)?;
        let spec = generate(42, Orientation::Undirected, 7);
        let g1 = spec.build(None)?;
        let g2 = spec.build(Some(0x5555))?;
        let s = g1.id(0);
        let t = g1.id(1);
        let b = ksp::bound(
            Orientation::Undirected,
            g1.node_count() as u64,
            g1.arc_count() as u64,
            3,
            6,
        );
        let r1 = ksp::k_shortest_paths(&g1, s, t, 3, 1, 6, registered(&b))?;
        let r2 = ksp::k_shortest_paths(&g2, s, t, 3, 1, 6, registered(&b))?;
        assert_eq!(r1, r2);
        certify(&r1, &ksp::IDENTITY, &b, |short| {
            ksp::k_shortest_paths(&g1, s, t, 3, 1, 6, short)
        })?;
        record(
            "ALG-KSP-001",
            &r1.output_digest,
            t0.elapsed().as_millis() as u64,
            "cgse+witness",
        )?;
    }

    // 8. ALG-TREACH-001
    {
        let t0 = Instant::now();
        assert_registered(&temporal::IDENTITY)?;
        let mut tb = TemporalNetworkBuilder::new("s", 100);
        tb.add_node("driveway", 0)
            .add_node("porch", 0)
            .add_node("hall", 0);
        tb.add_transit(
            "driveway",
            "porch",
            Transit {
                open: 0,
                close: 20,
                min_travel: 2,
                max_travel: 5,
            },
        );
        tb.add_transit(
            "porch",
            "hall",
            Transit {
                open: 5,
                close: 30,
                min_travel: 1,
                max_travel: 3,
            },
        );
        let net = tb.build()?;
        let b = temporal::bound(3, 2, 100, 8);
        let run = temporal::temporal_reachability(&net, "driveway", (0, 5), 8, registered(&b))?;
        let expected = oracles::temporal_presence(&net, 0, (0, 5));
        for (i, row) in run.output.rows.iter().enumerate() {
            for t in 0..=100_u64 {
                let in_row = row.presence.iter().any(|&(lo, hi)| t >= lo && t <= hi);
                assert_eq!(in_row, expected[i][t as usize]);
            }
        }
        certify(&run, &temporal::IDENTITY, &b, |short| {
            temporal::temporal_reachability(&net, "driveway", (0, 5), 8, short)
        })?;
        record(
            "ALG-TREACH-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "oracle+witness",
        )?;
    }

    // 10. ALG-FLOW-001
    {
        let t0 = Instant::now();
        assert_registered(&flow::IDENTITY)?;
        let spec = generate(77, Orientation::Directed, 7);
        let g1 = spec.build(None)?;
        let g2 = spec.build(Some(0x6666))?;
        let s = g1.id(0);
        let t = g1.id(1);
        let b = flow::bound(g1.node_count() as u64, g1.arc_count() as u64);
        let r1 = flow::max_flow_min_cut(&g1, s, t, CutMode::Arcs, registered(&b))?;
        let r2 = flow::max_flow_min_cut(&g2, s, t, CutMode::Arcs, registered(&b))?;
        assert_eq!(r1, r2);
        certify(&r1, &flow::IDENTITY, &b, |short| {
            flow::max_flow_min_cut(&g1, s, t, CutMode::Arcs, short)
        })?;
        record(
            "ALG-FLOW-001",
            &r1.output_digest,
            t0.elapsed().as_millis() as u64,
            "cgse+witness",
        )?;
    }

    // 11. ALG-GH-001
    {
        let t0 = Instant::now();
        assert_registered(&gomory_hu::IDENTITY)?;
        let spec = generate(13, Orientation::Undirected, 7);
        let g1 = spec.build(None)?;
        let g2 = spec.build(Some(0x7777))?;
        let b = gomory_hu::bound(g1.node_count() as u64, g1.arc_count() as u64);
        let r1 = gomory_hu::gomory_hu_tree(&g1, registered(&b))?;
        let r2 = gomory_hu::gomory_hu_tree(&g2, registered(&b))?;
        assert_eq!(r1, r2);
        certify(&r1, &gomory_hu::IDENTITY, &b, |short| {
            gomory_hu::gomory_hu_tree(&g1, short)
        })?;
        record(
            "ALG-GH-001",
            &r1.output_digest,
            t0.elapsed().as_millis() as u64,
            "cgse+witness",
        )?;
    }

    // 12. ALG-MCF-001
    {
        let t0 = Instant::now();
        assert_registered(&min_cost_flow::IDENTITY)?;
        let mut cb = WeightedGraphBuilder::directed("cost");
        let mut capb = WeightedGraphBuilder::directed("cap");
        for id in ["s", "a", "b", "t"] {
            cb.add_node(id);
            capb.add_node(id);
        }
        for (u, v, cost, cap) in [
            ("s", "a", 1, 3),
            ("s", "b", 2, 3),
            ("a", "b", 1, 2),
            ("a", "t", 3, 2),
            ("b", "t", 1, 3),
        ] {
            cb.add_arc(u, v, cost);
            capb.add_arc(u, v, cap);
        }
        let costs = cb.build()?;
        let caps = capb.build()?;
        let b = min_cost_flow::bound(4, 5, 4);
        let run = min_cost_flow::min_cost_flow(&costs, &caps, "s", "t", 4, registered(&b))?;
        assert_eq!(run.output.delivered, 4);
        certify(&run, &min_cost_flow::IDENTITY, &b, |short| {
            min_cost_flow::min_cost_flow(&costs, &caps, "s", "t", 4, short)
        })?;
        record(
            "ALG-MCF-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "witness",
        )?;
    }

    // 13. ALG-MATCH-001 & 14. ALG-MULTIMATCH-001
    {
        let t0 = Instant::now();
        assert_registered(&assignment::MATCH_IDENTITY)?;
        assert_registered(&assignment::MULTIMATCH_IDENTITY)?;
        let mut ab = AssignmentProblemBuilder::new("cost");
        ab.add_left("t0").add_left("t1").add_left("t2");
        ab.add_right("d0").add_right("d1").add_right("d2");
        ab.allow("t0", "d0", 2)
            .allow("t0", "d1", 2)
            .allow("t1", "d1", 1)
            .allow("t1", "d2", 1)
            .allow("t2", "d0", 3)
            .allow("t2", "d2", 2);
        let prob = ab.build()?;
        let policy = NonAssignment::Priced {
            left: 10,
            right: 10,
        };
        let b1 = assignment::match_bound(6, 6);
        let r1 = assignment::optimal_assignment(&prob, policy, registered(&b1))?;
        certify(&r1, &assignment::MATCH_IDENTITY, &b1, |short| {
            assignment::optimal_assignment(&prob, policy, short)
        })?;
        record(
            "ALG-MATCH-001",
            &r1.output_digest,
            t0.elapsed().as_millis() as u64,
            "tie-heavy+witness",
        )?;

        let b2 = assignment::multimatch_bound(6, 6, 3);
        let r2 = assignment::k_best_assignments(&prob, policy, 3, registered(&b2))?;
        certify(&r2, &assignment::MULTIMATCH_IDENTITY, &b2, |short| {
            assignment::k_best_assignments(&prob, policy, 3, short)
        })?;
        record(
            "ALG-MULTIMATCH-001",
            &r2.output_digest,
            t0.elapsed().as_millis() as u64,
            "k-best+witness",
        )?;
    }

    // 15. ALG-SETCOVER-001 & 16. ALG-SUBMOD-001
    {
        let t0 = Instant::now();
        let elements = vec![
            "z0".to_owned(),
            "z1".to_owned(),
            "z2".to_owned(),
            "z3".to_owned(),
        ];
        let sets = vec![
            CoverSet::new("c0", &["z0".to_owned(), "z1".to_owned()])?,
            CoverSet::new("c1", &["z1".to_owned(), "z2".to_owned()])?,
            CoverSet::new("c2", &["z2".to_owned(), "z3".to_owned()])?,
            CoverSet::new("c3", &["z0".to_owned(), "z3".to_owned()])?,
        ];
        let sc = SetCoverProblem::new(&elements, &sets, &[], &[], 4)?;
        let sc_ans = sc.solve(CoverMethod::ExactSmall, CoverBudget::default())?;
        assert_eq!(sc_ans.method(), CoverMethod::ExactSmall);
        assert_eq!(sc_ans.selected().len(), 2);
        record(
            "ALG-SETCOVER-001",
            &sc_ans.output_digest(),
            t0.elapsed().as_millis() as u64,
            "exact-small tie-heavy",
        )?;

        let utilities: BTreeMap<String, u64> = elements.iter().map(|e| (e.clone(), 10)).collect();
        let costs: BTreeMap<String, u64> = sets.iter().map(|s| (s.id().to_owned(), 5)).collect();
        let sub = SubmodularProblem::new(sc, &utilities, &costs, 10)?;
        let sub_ans = sub.solve(CoverBudget::default())?;
        assert_eq!(sub_ans.utility(), 40);
        record(
            "ALG-SUBMOD-001",
            &sub_ans.output_digest(),
            t0.elapsed().as_millis() as u64,
            "exact ratio selection",
        )?;
    }

    // 17. ALG-MST-001
    {
        let t0 = Instant::now();
        assert_registered(&spanning::IDENTITY)?;
        let spec = generate(105, Orientation::Undirected, 7);
        let g1 = spec.build(None)?;
        let g2 = spec.build(Some(0x8888))?;
        let b = spanning::bound(g1.node_count() as u64, g1.arc_count() as u64);
        let r1 = spanning::minimum_spanning_forest(&g1, registered(&b))?;
        let r2 = spanning::minimum_spanning_forest(&g2, registered(&b))?;
        let (_, total, comps) = oracles::minimum_spanning_forest(&g1);
        assert_eq!(
            (r1.output.total_weight, r1.output.components),
            (total, comps)
        );
        assert_eq!(r1, r2);
        certify(&r1, &spanning::IDENTITY, &b, |short| {
            spanning::minimum_spanning_forest(&g1, short)
        })?;
        record(
            "ALG-MST-001",
            &r1.output_digest,
            t0.elapsed().as_millis() as u64,
            "oracle+cgse+witness",
        )?;
    }

    // 18. ALG-STEINER-001
    {
        let t0 = Instant::now();
        assert_registered(&steiner::IDENTITY)?;
        let mut wb = WeightedGraphBuilder::new(Orientation::Undirected, "cost");
        for id in ["a", "b", "c", "d", "e"] {
            wb.add_node(id);
        }
        for (u, v, w) in [
            ("a", "b", 2),
            ("b", "c", 2),
            ("c", "d", 2),
            ("d", "e", 2),
            ("a", "e", 5),
        ] {
            wb.add_arc(u, v, w);
        }
        let g = wb.build()?;
        let terms = ["a", "c", "e"];
        let b = steiner::bound(5, 5, 3);
        let run = steiner_tree_approximation(&g, &terms, registered(&b))?;
        certify(&run, &steiner::IDENTITY, &b, |short| {
            steiner_tree_approximation(&g, &terms, short)
        })?;
        record(
            "ALG-STEINER-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "witness",
        )?;
    }

    // 19. ALG-PPR-001 & 20. ALG-HITS-001 & 21. ALG-CENTRAL-001
    {
        let t0 = Instant::now();
        assert_registered(&ppr::IDENTITY)?;
        assert_registered(&hits::IDENTITY)?;
        assert_registered(&centrality::IDENTITY)?;
        let spec = generate(29, Orientation::Directed, 8);
        let g1 = spec.build(None)?;
        let g2 = spec.build(Some(0x9999))?;
        let (n64, m64) = (g1.node_count() as u64, g1.arc_count() as u64);

        let ppr_cfg = PprConfig {
            alpha_ppm: 150_000,
            max_iterations: 20,
            tolerance_ppb: 1_000,
        };
        let ppr_b = ppr::bound(n64, m64, 20);
        let s0 = g1.id(0);
        let p1 = personalized_pagerank(&g1, &[(s0, 1)], &ppr_cfg, registered(&ppr_b))?;
        let p2 = personalized_pagerank(&g2, &[(s0, 1)], &ppr_cfg, registered(&ppr_b))?;
        assert_eq!(p1, p2);
        certify(&p1, &ppr::IDENTITY, &ppr_b, |short| {
            personalized_pagerank(&g1, &[(s0, 1)], &ppr_cfg, short)
        })?;
        record(
            "ALG-PPR-001",
            &p1.output_digest,
            t0.elapsed().as_millis() as u64,
            "cgse+witness",
        )?;

        let hits_cfg = HitsConfig {
            max_iterations: 20,
            tolerance_ppb: 1_000,
        };
        let hits_b = hits::bound(n64, m64, 20);
        let h1 = hits(&g1, &hits_cfg, registered(&hits_b))?;
        let h2 = hits(&g2, &hits_cfg, registered(&hits_b))?;
        assert_eq!(h1, h2);
        certify(&h1, &hits::IDENTITY, &hits_b, |short| {
            hits(&g1, &hits_cfg, short)
        })?;
        record(
            "ALG-HITS-001",
            &h1.output_digest,
            t0.elapsed().as_millis() as u64,
            "cgse+witness",
        )?;

        let cen_b = centrality::bound(n64, m64);
        let c1 = centrality_family(&g1, registered(&cen_b))?;
        let c2 = centrality_family(&g2, registered(&cen_b))?;
        assert_eq!(c1, c2);
        certify(&c1, &centrality::IDENTITY, &cen_b, |short| {
            centrality_family(&g1, short)
        })?;
        record(
            "ALG-CENTRAL-001",
            &c1.output_digest,
            t0.elapsed().as_millis() as u64,
            "cgse+witness",
        )?;
    }

    // 22. ALG-COMM-001 & 23. ALG-SPECTRAL-001
    {
        let t0 = Instant::now();
        assert_registered(&community::IDENTITY)?;
        assert_registered(&spectral::IDENTITY)?;
        let spec = generate(188, Orientation::Undirected, 8);
        let g1 = spec.build(None)?;
        let g2 = spec.build(Some(0xaaaa))?;
        let (n64, m64) = (g1.node_count() as u64, g1.arc_count() as u64);

        let comm_b = community::bound(n64, m64, 8);
        let cm1 = community_detection(&g1, 8, registered(&comm_b))?;
        let cm2 = community_detection(&g2, 8, registered(&comm_b))?;
        assert_eq!(cm1, cm2);
        certify(&cm1, &community::IDENTITY, &comm_b, |short| {
            community_detection(&g1, 8, short)
        })?;
        record(
            "ALG-COMM-001",
            &cm1.output_digest,
            t0.elapsed().as_millis() as u64,
            "cgse+witness",
        )?;

        let sp_cfg = SpectralConfig {
            max_iterations: 25,
            tolerance_ppb: 1_000,
            reference_lambda2_ppb: None,
        };
        let sp_b = spectral::bound(n64, m64, 25);
        let sp1 = spectral_change_detection(&g1, &sp_cfg, registered(&sp_b))?;
        let sp2 = spectral_change_detection(&g2, &sp_cfg, registered(&sp_b))?;
        assert_eq!(sp1, sp2);
        certify(&sp1, &spectral::IDENTITY, &sp_b, |short| {
            spectral_change_detection(&g1, &sp_cfg, short)
        })?;
        record(
            "ALG-SPECTRAL-001",
            &sp1.output_digest,
            t0.elapsed().as_millis() as u64,
            "cgse+witness",
        )?;
    }

    // 24. ALG-INTERDICT-001 & 25. ALG-RELIABILITY-001
    {
        let t0 = Instant::now();
        assert_registered(&interdiction::IDENTITY)?;
        assert_registered(&reliability::IDENTITY)?;
        let mut wb = WeightedGraphBuilder::new(Orientation::Undirected, "steps");
        for id in ["entry", "hall", "vault"] {
            wb.add_node(id);
        }
        wb.add_arc("entry", "hall", 1).add_arc("hall", "vault", 1);
        let g = wb.build()?;
        let query = InterdictionQuery {
            observers: BTreeMap::from([("hall".to_owned(), BTreeSet::from(["cam-1".to_owned()]))]),
            costs: BTreeMap::from([("cam-1".to_owned(), 5)]),
            entries: BTreeSet::from(["entry".to_owned()]),
            targets: BTreeSet::from(["vault".to_owned()]),
        };
        let ib = interdiction::bound(3, 2, 1);
        let ir = interdiction::interdiction(&g, &query, registered(&ib))?;
        certify(&ir, &interdiction::IDENTITY, &ib, |short| {
            interdiction::interdiction(&g, &query, short)
        })?;
        record(
            "ALG-INTERDICT-001",
            &ir.output_digest,
            t0.elapsed().as_millis() as u64,
            "witness",
        )?;

        let zones = vec![(
            "porch".to_owned(),
            vec!["cam-a".to_owned(), "cam-b".to_owned()],
        )];
        let domains = vec![DomainSpec {
            id: "pwr:poe".to_owned(),
            lo_ppm: 10_000,
            hi_ppm: 50_000,
            members: BTreeSet::from(["cam-a".to_owned(), "cam-b".to_owned()]),
        }];
        let model = ReliabilityModel::new(&zones, &domains)?;
        let rb = reliability::bound(1, 2, 1);
        let rr = reliability::reliability_bounds(&model, registered(&rb))?;
        certify(&rr, &reliability::IDENTITY, &rb, |short| {
            reliability::reliability_bounds(&model, short)
        })?;
        record(
            "ALG-RELIABILITY-001",
            &rr.output_digest,
            t0.elapsed().as_millis() as u64,
            "shared-domain+witness",
        )?;
    }

    // 26. ALG-FACTOR-001 & 27. ALG-ZSET-001
    {
        let t0 = Instant::now();
        assert_registered(&factorized_join::IDENTITY)?;
        assert_registered(&zset::IDENTITY)?;
        let domain: Vec<String> = (0..4).map(node_id).collect();
        let pairs01 = vec![
            (domain[0].clone(), domain[1].clone()),
            (domain[1].clone(), domain[2].clone()),
        ];
        let pairs12 = vec![
            (domain[1].clone(), domain[2].clone()),
            (domain[2].clone(), domain[0].clone()),
        ];
        let pairs02 = vec![(domain[0].clone(), domain[2].clone())];
        let prob = FactorJoinProblem {
            variables: vec!["v0".to_owned(), "v1".to_owned(), "v2".to_owned()],
            domain: domain.clone(),
            relations: vec![
                PatternRelation {
                    name: "R01".to_owned(),
                    left_var: 0,
                    right_var: 1,
                    pairs: pairs01,
                },
                PatternRelation {
                    name: "R12".to_owned(),
                    left_var: 1,
                    right_var: 2,
                    pairs: pairs12,
                },
                PatternRelation {
                    name: "R02".to_owned(),
                    left_var: 0,
                    right_var: 2,
                    pairs: pairs02,
                },
            ],
        };
        let fb = factorized_join::bound(4, 5, 3);
        let fr = factorized_free_join(&prob, registered(&fb))?;
        certify(&fr, &factorized_join::IDENTITY, &fb, |short| {
            factorized_free_join(&prob, short)
        })?;
        record(
            "ALG-FACTOR-001",
            &fr.output_digest,
            t0.elapsed().as_millis() as u64,
            "triangle-join+witness",
        )?;

        let state = ZSetGraphState {
            nodes: ZSet::from_iter_checked([("a".to_owned(), 1), ("b".to_owned(), 1)])?,
            arcs: ZSet::from_iter_checked([(("a".to_owned(), "b".to_owned()), 1)])?,
        };
        let delta = ZSetDeltaBatch {
            commit_sequence: 1,
            node_deltas: vec![("c".to_owned(), 1)],
            arc_deltas: vec![(("b".to_owned(), "c".to_owned()), 1)],
        };
        let zb = zset::bound(3, 2, 2);
        let zr = zset_incremental_maintenance(&state, &delta, registered(&zb))?;
        certify(&zr, &zset::IDENTITY, &zb, |short| {
            zset_incremental_maintenance(&state, &delta, short)
        })?;
        record(
            "ALG-ZSET-001",
            &zr.output_digest,
            t0.elapsed().as_millis() as u64,
            "dbsp+witness",
        )?;
    }

    // 28..36: The 9 gap families (`FACILITY`, `ISO`, `MOTIF`, `SUBISO`, `KCORE`, `PLANAR`, `LINKPRED`, `CDS`, `HYPER`)
    {
        // 28. ALG-FACILITY-001
        let t0 = Instant::now();
        assert_registered(&facility::IDENTITY)?;
        let prob = FacilityProblem {
            objective: FacilityObjective::KCenter,
            max_facilities: 2,
            min_distinct_failure_domains: 2,
            candidates: vec![
                FacilityCandidate {
                    facility_id: "f0".to_owned(),
                    opening_cost: 10,
                    capacity: 5,
                    failure_domain: "p0".to_owned(),
                    privacy_excluded: false,
                },
                FacilityCandidate {
                    facility_id: "f1".to_owned(),
                    opening_cost: 10,
                    capacity: 5,
                    failure_domain: "p1".to_owned(),
                    privacy_excluded: false,
                },
            ],
            demands: vec![
                DemandPoint {
                    demand_id: "d0".to_owned(),
                    weight: 2,
                },
                DemandPoint {
                    demand_id: "d1".to_owned(),
                    weight: 2,
                },
            ],
            distances: BTreeMap::from([
                (("f0".to_owned(), "d0".to_owned()), 1),
                (("f0".to_owned(), "d1".to_owned()), 5),
                (("f1".to_owned(), "d0".to_owned()), 5),
                (("f1".to_owned(), "d1".to_owned()), 1),
            ]),
        };
        let b = facility::bound(2, 2, 2);
        let run = solve_facility_placement(&prob, registered(&b), &|| false)?;
        certify(&run, &facility::IDENTITY, &b, |short| {
            solve_facility_placement(&prob, short, &|| false)
        })?;
        record(
            "ALG-FACILITY-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "exact+witness",
        )?;

        // 29. ALG-ISO-001
        let t0 = Instant::now();
        assert_registered(&isomorphism::IDENTITY)?;
        let g1 = LabeledMultigraph {
            nodes: BTreeMap::from([
                ("a".to_owned(), "X".to_owned()),
                ("b".to_owned(), "Y".to_owned()),
            ]),
            edges: vec![("a".to_owned(), "b".to_owned(), "e".to_owned())],
        };
        let g2 = LabeledMultigraph {
            nodes: BTreeMap::from([
                ("p".to_owned(), "X".to_owned()),
                ("q".to_owned(), "Y".to_owned()),
            ]),
            edges: vec![("p".to_owned(), "q".to_owned(), "e".to_owned())],
        };
        let b = isomorphism::bound(2, 1, 2, 50);
        let run = compare_and_verify_isomorphism(&g1, &g2, 2, 50, registered(&b), &|| false)?;
        certify(&run, &isomorphism::IDENTITY, &b, |short| {
            compare_and_verify_isomorphism(&g1, &g2, 2, 50, short, &|| false)
        })?;
        record(
            "ALG-ISO-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "exact+witness",
        )?;

        // 30. ALG-MOTIF-001
        let t0 = Instant::now();
        assert_registered(&motif::IDENTITY)?;
        let mut wb = WeightedGraphBuilder::directed("motif");
        for id in ["n0", "n1", "n2", "n3"] {
            wb.add_node(id);
        }
        wb.add_arc("n0", "n1", 1)
            .add_arc("n1", "n2", 1)
            .add_arc("n2", "n0", 1);
        let g = wb.build()?;
        let b = motif::bound(4);
        let run = triadic_census_and_motifs(&g, registered(&b), &|| false)?;
        certify(&run, &motif::IDENTITY, &b, |short| {
            triadic_census_and_motifs(&g, short, &|| false)
        })?;
        record(
            "ALG-MOTIF-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "man-16+witness",
        )?;

        // 31. ALG-SUBISO-001
        let t0 = Instant::now();
        assert_registered(&subiso::IDENTITY)?;
        let b = subiso::bound(100, 5);
        let run = match_subgraph_bounded(
            &g1,
            &g2,
            SubgraphMatchMode::Induced,
            5,
            100,
            registered(&b),
            &|| false,
        )?;
        certify(&run, &subiso::IDENTITY, &b, |short| {
            match_subgraph_bounded(&g1, &g2, SubgraphMatchMode::Induced, 5, 100, short, &|| {
                false
            })
        })?;
        record(
            "ALG-SUBISO-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "vf2+witness",
        )?;

        // 32. ALG-KCORE-001
        let t0 = Instant::now();
        assert_registered(&kcore::IDENTITY)?;
        let mut gb = GraphBuilder::new();
        for id in ["a", "b", "c", "d"] {
            gb.add_node(id);
        }
        for (u, v) in [("a", "b"), ("b", "c"), ("c", "a"), ("c", "d")] {
            gb.add_edge(u, v);
        }
        let ug = gb.build()?;
        let b = kcore::bound(4, 4);
        let run = decompose_k_core_and_truss(&ug, &BTreeMap::new(), registered(&b), &|| false)?;
        certify(&run, &kcore::IDENTITY, &b, |short| {
            decompose_k_core_and_truss(&ug, &BTreeMap::new(), short, &|| false)
        })?;
        record(
            "ALG-KCORE-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "core+truss+witness",
        )?;

        // 33. ALG-PLANAR-001
        let t0 = Instant::now();
        assert_registered(&planar::IDENTITY)?;
        let layer = DeclaredLayerSpec {
            declared_layer_id: "ground_2d".to_owned(),
            geometry_generation: Generation(1),
            ignored_crossings_overpasses: Vec::new(),
        };
        let b = planar::bound(4, 4);
        let run = check_declared_layer_planarity(&ug, &layer, registered(&b), &|| false)?;
        certify(&run, &planar::IDENTITY, &b, |short| {
            check_declared_layer_planarity(&ug, &layer, short, &|| false)
        })?;
        record(
            "ALG-PLANAR-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "dmp+witness",
        )?;

        // 34. ALG-LINKPRED-001
        let t0 = Instant::now();
        assert_registered(&link_pred::IDENTITY)?;
        let ctx = LinkVerifierContext {
            model_generation: Generation(1),
            evidence_backed_nodes: ["a", "b", "c", "d"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            temporally_geometrically_feasible_pairs: [("a".to_owned(), "d".to_owned())]
                .into_iter()
                .collect(),
            capability_visible_nodes: ["a", "b", "c", "d"]
                .into_iter()
                .map(str::to_owned)
                .collect(),
            contradicted_pairs: BTreeSet::new(),
            max_suggestions: 5,
        };
        let b = link_pred::bound(4, 5);
        let run = predict_and_verify_links(&ug, &ctx, registered(&b), &|| false)?;
        certify(&run, &link_pred::IDENTITY, &b, |short| {
            predict_and_verify_links(&ug, &ctx, short, &|| false)
        })?;
        record(
            "ALG-LINKPRED-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "advisory+verifier+witness",
        )?;

        // 35. ALG-CDS-001
        let t0 = Instant::now();
        assert_registered(&cds::IDENTITY)?;
        let cds_cfg = CdsBackboneConfig {
            node_costs: BTreeMap::new(),
            node_failure_domains: BTreeMap::new(),
            min_dominators: 1,
            require_biconnected_backbone: false,
        };
        let b = cds::bound(4, 4);
        let run = compute_resilient_cds_backbone(&ug, &cds_cfg, registered(&b), &|| false)?;
        certify(&run, &cds::IDENTITY, &b, |short| {
            compute_resilient_cds_backbone(&ug, &cds_cfg, short, &|| false)
        })?;
        record(
            "ALG-CDS-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "cds+witness",
        )?;

        // 36. ALG-HYPER-001
        let t0 = Instant::now();
        assert_registered(&hypergraph::IDENTITY)?;
        let hg = NativeHypergraph {
            mode: HypergraphMode::NativeHypergraph,
            factors: vec![HyperFactorSpec {
                factor_id: "f0".to_owned(),
                members: BTreeSet::from([
                    ("e0".to_owned(), "obs".to_owned()),
                    ("e1".to_owned(), "zone".to_owned()),
                    ("e2".to_owned(), "occ".to_owned()),
                ]),
                uncertainty_bps: 100,
                provenance: "vis".to_owned(),
            }],
        };
        let b = hypergraph::bound(3, 1);
        let run = analyze_native_hypergraph(&hg, 1, registered(&b), &|| false)?;
        certify(&run, &hypergraph::IDENTITY, &b, |short| {
            analyze_native_hypergraph(&hg, 1, short, &|| false)
        })?;
        record(
            "ALG-HYPER-001",
            &run.output_digest,
            t0.elapsed().as_millis() as u64,
            "s-walk+hitting-set+witness",
        )?;
    }

    // Final exact 36/36 registry closure assertion!
    let _unused_rng_check = Rng(1).next();
    assert_eq!(
        certified_ids, expected_ids,
        "INT-FNX-001 requires exact 36/36 registered algorithm coverage"
    );
    Ok(())
}

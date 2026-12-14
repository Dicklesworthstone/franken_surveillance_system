#![forbid(unsafe_code)]
//! Small bounded exact cases. All node and answer text is constructed locally.
//! Foreign output is compared byte for byte and never used as a graph input.
use super::Result;
use fss_core::{ContentDigest, GraphAlgorithmWitness, LedgerAnchor, Plane};
use fss_graph_algorithms::{
    GraphBudget, GraphError, bridges,
    certified::{self, Budget, CertifiedRun},
    oracles, paths,
    projection::{
        AbsenceBoundary, GraphUniverse, ImmutableGraphProjection, ProjectionAuthorityScope,
        ProjectionEdgeSpec, ProjectionNodeSpec, ProjectionOrientation,
    },
    projection_runner::{self as runner, AuthorizedRunError, AuthorizedRunReceipt},
    reference, scc,
    snapshot_view::{GraphSnapshotCatalog, GraphSnapshotView},
    weighted::Orientation,
};

const FAMILIES: &[&str] = &[
    "empty",
    "singleton",
    "isolates",
    "disconnected",
    "path",
    "cycle",
    "star",
    "clique",
    "bipartite",
    "grid",
    "tree",
    "layers",
    "condensation",
    "barbell",
    "lollipop",
    "wheel",
    "ladder",
    "hubs",
    "zero_ties",
    "private_shortcut",
];
const HIDDEN: &str = "private-relay";
const UNIT: &str = "cost";

struct Case {
    family: &'static str,
    seed: u32,
    n: u32,
    universe: GraphUniverse,
}

fn name(i: u32) -> String {
    format!("n{i:02}")
}

fn node(id: String) -> ProjectionNodeSpec {
    ProjectionNodeSpec {
        payload_digest: ContentDigest::sha256(id.as_bytes()),
        node_id: id,
        plane: Plane::Cognition,
    }
}

fn edge(a: String, b: String, weight: u64) -> ProjectionEdgeSpec {
    ProjectionEdgeSpec {
        source_id: a,
        target_id: b,
        relation: "link".into(),
        weight,
    }
}

impl Case {
    fn linked(&self, a: u32, b: u32) -> bool {
        match self.family {
            "disconnected" => a / 4 == b / 4 && b == a + 1,
            "path" | "private_shortcut" => b == a + 1,
            "cycle" => b == (a + 1) % self.n,
            "star" => a == 0,
            "clique" => true,
            "bipartite" => (a < 6) != (b < 6),
            "grid" => b == a + 4 || (b == a + 1 && a / 4 == b / 4),
            "tree" => b > 0 && (b - 1) / 2 == a,
            "layers" | "zero_ties" => b / 3 == a / 3 + 1,
            "condensation" => a / 3 == b / 3 || b == a + 1,
            "barbell" => (a < 5 && b < 5) || (a >= 7 && b >= 7) || b == a + 1,
            "lollipop" => (a < 6 && b < 6) || b == a + 1,
            "wheel" => a == 0 || b == a + 1 || (a == 11 && b == 1),
            "ladder" => b == a + 2 || (a % 2 == 0 && b == a + 1),
            "hubs" => a < 3 || b < 3,
            "empty" | "singleton" | "isolates" => false,
            unknown => unreachable!("unspecified family {unknown}"),
        }
    }

    fn universe(&self) -> GraphUniverse {
        self.universe
    }

    fn scope(&self) -> ProjectionAuthorityScope {
        let mut auth = ProjectionAuthorityScope::active_for(self.universe(), 7, 3);
        auth.allowed_planes = [Plane::Cognition].into();
        auth.redacted_node_ids.insert(HIDDEN.to_owned());
        auth
    }

    fn projection(&self, reverse: bool) -> Result<ImmutableGraphProjection> {
        let mut nodes = (0..self.n).map(|i| node(name(i))).collect::<Vec<_>>();
        let mut edges = Vec::new();
        // Permute labels using units modulo 12, varying both ties and reachable components.
        let label = |v| name((v * [1, 5, 7][self.seed as usize] + self.seed) % self.n);
        for a in 0..self.n {
            for b in 0..self.n {
                let include = if self.universe != GraphUniverse::GSensor {
                    a != b && self.linked(a, b)
                } else {
                    a < b && (self.linked(a, b) || self.linked(b, a))
                };
                if include {
                    let cost = match self.family {
                        "zero_ties" => 0,
                        "layers" => 1,
                        _ => u64::from((3 * a + 7 * b + self.seed) % 5),
                    };
                    edges.push(edge(label(a), label(b), cost));
                }
            }
        }
        if self.family == "private_shortcut" {
            nodes.push(node(HIDDEN.into()));
            edges.push(edge(name(0), HIDDEN.into(), 0));
            edges.push(edge(HIDDEN.into(), name(self.n - 1), 0));
        }
        if reverse {
            nodes.reverse();
            edges.reverse();
        }
        let mut anchor = LedgerAnchor::genesis("lab:graph");
        anchor.commit_sequence = 1;
        let recipe = format!(
            "fss-166:v1:{}:{}:{}",
            self.family,
            self.seed,
            self.universe.as_str()
        );
        anchor.state_root = ContentDigest::sha256(recipe.as_bytes());
        let projection = ImmutableGraphProjection::build(
            self.universe(),
            if self.universe == GraphUniverse::GSensor {
                ProjectionOrientation::Undirected
            } else {
                ProjectionOrientation::Directed
            },
            anchor,
            ContentDigest::sha256(format!("history:{recipe}").as_bytes()),
            &self.scope(),
            nodes,
            edges,
            AbsenceBoundary::UncertifiedOrRedacted {
                redacted_node_count: 0,
                suppressed_edge_count: 0,
                reason: "partial_projection".into(),
            },
            false,
        )?;
        Ok(projection)
    }

    fn open(&self) -> Result<(GraphSnapshotCatalog, GraphSnapshotView)> {
        let bytes = self.projection(false)?.to_canonical_bytes()?;
        assert_eq!(bytes, self.projection(true)?.to_canonical_bytes()?);
        let restored = ImmutableGraphProjection::from_canonical_bytes(&bytes)?;
        assert_eq!(restored.node_count(), self.n as usize);
        assert!(restored.handle_for_node_id(HIDDEN).is_none());
        assert!(!restored.absence_boundary().certifies_absence());
        let mut catalog = GraphSnapshotCatalog::new();
        let receipt = catalog.publish(restored, &self.scope(), false)?;
        let view = catalog.acquire_view(self.universe(), &self.scope(), false)?;
        assert_eq!(
            view.generation().projection_digest,
            receipt.projection_digest
        );
        Ok((catalog, view))
    }
}

pub(super) struct Row {
    pub request: String,
    key: String,
    answer: String,
    witness: GraphAlgorithmWitness,
    work: u64,
    entries: u64,
    limits: (u64, u64),
}

impl Row {
    fn new(
        view: &GraphSnapshotView,
        case: &Case,
        witness: GraphAlgorithmWitness,
        answer: String,
        work: u64,
        entries: u64,
        limits: (u64, u64),
    ) -> Result<Self> {
        assert_eq!(witness.anchor(), view.anchor());
        assert!(work <= limits.0 && entries <= limits.1);
        let graph = view.projection().to_weighted_graph(UNIT, None)?;
        let key = format!("{}|{}|{}", case.family, case.seed, witness.algorithm_id());
        assert_eq!(graph.ids(), (0..case.n).map(name).collect::<Vec<_>>());
        let edges = graph
            .arcs()
            .iter()
            .map(|e| format!("{},{},{}", e.tail, e.head, e.weight))
            .collect::<Vec<_>>()
            .join(";");
        let request = format!("v1|{key}|{}|{edges}", case.n);
        Ok(Self {
            request,
            key,
            answer,
            witness,
            work,
            entries,
            limits,
        })
    }

    pub(super) fn compare(&self, line: &str) -> Result {
        let expected = format!("{}|{}", self.key, self.answer);
        let w = &self.witness;
        let verdict = if expected == line {
            "agreement"
        } else {
            "divergence"
        };
        // No untrusted string reaches the transcript. For a divergence retain the
        // reproducing recipe, the trusted output and the foreign output digest.
        println!(
            "FSS166\t{verdict}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
            self.request,
            self.answer,
            ContentDigest::sha256(line.as_bytes()),
            w.anchor().state_root,
            w.projection_id(),
            w.input_digest(),
            w.output_digest(),
            w.decision_path_digest(),
            w.digest(),
            self.work,
            self.entries,
            self.limits.0,
            self.limits.1,
            w.peak_working_bytes()
        );
        if expected != line {
            return Err(format!("differential mismatch in {}", self.key).into());
        }
        Ok(())
    }
}

fn check<T>(view: &GraphSnapshotView, run: &AuthorizedRunReceipt<T>) {
    assert_eq!(run.projection_generation, view.generation());
    assert_eq!(run.anchor, *view.anchor());
    assert_eq!(run.absence_boundary, *view.absence_boundary());
    assert!(!run.grants_effect_authority);
}

fn certified_row<T: certified::CertifiedOutput>(
    case: &Case,
    view: &GraphSnapshotView,
    run: &CertifiedRun<T>,
    bounds: &[(&'static str, u64)],
    answer: String,
) -> Result<Row> {
    let w = run.witness(
        &view.generation().projection_digest.to_text(),
        view.anchor().clone(),
    )?;
    certified::check_witness(&w, run.identity, bounds)?;
    let limit = Budget::registered(bounds);
    Row::new(
        view,
        case,
        w,
        answer,
        run.operations,
        run.output_entries,
        (limit.max_operations, limit.max_output_entries),
    )
}

fn exercise(case: &Case, rows: &mut Vec<Row>) -> Result {
    let (catalog, view) = case.open()?;
    let auth = case.scope();
    if case.universe == GraphUniverse::GSensor {
        let g = view.projection().to_undirected_simple_graph()?;
        let b = GraphBudget::registered(&g);
        let result = runner::run_bridges_on_snapshot(&view, &catalog, &auth, None, b, &|| false)?;
        check(&view, &result);
        let run = &result.result;
        let out = &run.output;
        assert_eq!(out, &reference::reference_bridges(&g, None)?);
        let w = run.witness(
            &view.generation().projection_digest.to_text(),
            view.anchor().clone(),
        )?;
        bridges::check_witness_bound(&w)?;
        let links = out
            .bridges
            .iter()
            .map(|(a, b)| format!("{a}-{b}"))
            .collect::<Vec<_>>()
            .join(",");
        rows.push(Row::new(
            &view,
            case,
            w,
            format!("{}|{links}", out.articulation_points.join(",")),
            run.operations,
            run.output_entries,
            (b.max_operations, b.max_output_entries),
        )?);
        return Ok(());
    }
    let g = view.projection().to_weighted_graph(UNIT, None)?;
    let (n, m) = (g.node_count() as u64, g.arc_count() as u64);
    if case.universe == GraphUniverse::GEvidence {
        let bound = scc::bound(n, m);
        let run = runner::run_scc_on_snapshot(
            &view,
            &catalog,
            &auth,
            UNIT,
            None,
            Budget::registered(&bound),
            &|| false,
        )?;
        check(&view, &run);
        let out = &run.result.output;
        assert_eq!(out, &oracles::scc(&g));
        let components = out
            .components
            .iter()
            .enumerate()
            .map(|(i, c)| {
                assert_eq!(c.label as usize, i);
                assert_eq!(c.cyclic, c.members.len() > 1);
                c.members.join(",")
            })
            .collect::<Vec<_>>()
            .join(";");
        let arcs = out
            .condensation_arcs
            .iter()
            .map(|(a, b)| format!("{a}-{b}"))
            .collect::<Vec<_>>()
            .join(",");
        rows.push(certified_row(
            case,
            &view,
            &run.result,
            &bound,
            format!("{components}|{arcs}"),
        )?);
        return Ok(());
    }
    if n == 0 {
        return Ok(());
    }
    let last = case.n - 1;
    let bound = paths::sp_bound(Orientation::Directed, n, m);
    let run = runner::run_shortest_paths_on_snapshot(
        &view,
        &catalog,
        &auth,
        UNIT,
        None,
        &name(0),
        Some(&name(last)),
        Budget::registered(&bound),
        &|| false,
    )?;
    check(&view, &run);
    let out = &run.result.output;
    assert_eq!(out, &oracles::shortest_paths(&g, 0, Some(last)));
    let reach = out
        .reachable
        .iter()
        .map(|r| {
            format!(
                "{},{},{},{}",
                r.node,
                r.distance,
                r.hops,
                r.parent.as_deref().unwrap_or("-")
            )
        })
        .collect::<Vec<_>>()
        .join(";");
    let path = out
        .target
        .as_ref()
        .and_then(|(_, p)| p.as_ref())
        .map(|p| p.join(","))
        .unwrap_or_default();
    rows.push(certified_row(
        case,
        &view,
        &run.result,
        &bound,
        format!("{reach}|{}|{path}", out.unreachable.join(",")),
    )?);

    let bound = paths::msd_bound(Orientation::Directed, n, m);
    let sources = if last == 0 { vec![0] } else { vec![0, last] };
    let names = sources.iter().copied().map(name).collect::<Vec<_>>();
    let ids = names.iter().rev().map(String::as_str).collect::<Vec<_>>();
    let run = runner::run_multi_source_distances_on_snapshot(
        &view,
        &catalog,
        &auth,
        UNIT,
        None,
        &ids,
        Budget::registered(&bound),
        &|| false,
    )?;
    check(&view, &run);
    let out = &run.result.output;
    assert_eq!(out, &oracles::multi_source(&g, &sources));
    let reach = out
        .reachable
        .iter()
        .map(|r| format!("{},{},{},{}", r.node, r.source, r.distance, r.hops))
        .collect::<Vec<_>>()
        .join(";");
    rows.push(certified_row(
        case,
        &view,
        &run.result,
        &bound,
        format!("{reach}|{}", out.unreachable.join(",")),
    )?);
    Ok(())
}

pub(super) fn generate() -> Result<Vec<Row>> {
    let mut rows = Vec::new();
    for &family in FAMILIES {
        let n = match family {
            "empty" => 0,
            "singleton" => 1,
            _ => 12,
        };
        for seed in 0..3 {
            for universe in [
                GraphUniverse::GSensor,
                GraphUniverse::GEvidence,
                GraphUniverse::GObject,
            ] {
                exercise(
                    &Case {
                        family,
                        seed,
                        n,
                        universe,
                    },
                    &mut rows,
                )?;
            }
        }
    }
    assert_eq!(rows.len(), 234);
    if let Ok(key) = std::env::var("FSS_GRAPH_CASE") {
        rows.retain(|row| row.key == key);
        assert_eq!(rows.len(), 1, "unknown replay case");
    }
    Ok(rows)
}

pub(super) fn faults() -> Result {
    let case = Case {
        family: "private_shortcut",
        seed: 0,
        n: 12,
        universe: GraphUniverse::GObject,
    };
    let (mut catalog, view) = case.open()?;
    let auth = case.scope();
    let bytes = view.projection().to_canonical_bytes()?;
    assert!(ImmutableGraphProjection::from_canonical_bytes(&bytes[..bytes.len() - 1]).is_err());
    let limit = Budget::registered(&paths::sp_bound(Orientation::Directed, 12, 11));
    let attempt =
        |cat: &GraphSnapshotCatalog, scope: &ProjectionAuthorityScope, b, cancel: bool| {
            runner::run_shortest_paths_on_snapshot(
                &view,
                cat,
                scope,
                UNIT,
                None,
                "n00",
                Some("n11"),
                b,
                &|| cancel,
            )
        };
    let run = attempt(&catalog, &auth, limit, false)?;
    assert_eq!(run.result.output.distance("n11"), Some(22));
    let (_, public) = Case {
        family: "path",
        ..case
    }
    .open()?;
    assert_eq!(
        view.projection().to_weighted_graph(UNIT, None)?.digest(),
        public.projection().to_weighted_graph(UNIT, None)?.digest()
    );
    assert!(matches!(
        case.projection(false)?.absence_boundary(),
        AbsenceBoundary::UncertifiedOrRedacted {
            redacted_node_count: 1,
            suppressed_edge_count: 2,
            ..
        }
    ));
    assert!(matches!(
        view.absence_boundary(),
        AbsenceBoundary::ScopeLimited {
            coverage_uncertain: true
        }
    ));
    assert!(matches!(
        attempt(&catalog, &auth, Budget::new(limit.max_operations, 0), false),
        Err(AuthorizedRunError::Algorithm(
            GraphError::BudgetExhausted { .. }
        ))
    ));
    assert!(matches!(
        attempt(&catalog, &auth, limit, true),
        Err(AuthorizedRunError::Cancelled)
    ));
    assert!(matches!(
        attempt(&catalog, &auth, Budget::new(0, 0), false),
        Err(AuthorizedRunError::Algorithm(
            GraphError::BudgetExhausted { .. }
        ))
    ));
    for change in 0..5 {
        let mut stale = auth.clone();
        match change {
            0 => stale.privacy_active = false,
            1 => stale.capability_active = false,
            2 => stale.privacy_epoch += 1,
            3 => stale.authority_generation += 1,
            _ => {
                stale.allowed_planes.clear();
            }
        }
        assert!(matches!(
            attempt(&catalog, &stale, limit, false),
            Err(AuthorizedRunError::Snapshot(_))
        ));
    }
    catalog.publish(case.projection(false)?, &auth, false)?;
    assert!(matches!(
        attempt(&catalog, &auth, limit, false),
        Err(AuthorizedRunError::StaleSnapshot(_))
    ));
    Ok(())
}

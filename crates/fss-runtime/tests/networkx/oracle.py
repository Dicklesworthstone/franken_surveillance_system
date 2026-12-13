"""FSS-166. Read only public synthetic recipes inside a disposable lab session."""
import hashlib
from pathlib import Path
import re
import sys

PIN = "92d53ce23f148b59a40d9b8c3681b22b50c106507bee7f0afba0330933317d92"
package = Path("/p/networkx")
sources = hashlib.sha256()
for path in sorted(package.rglob("*.py")):
    sources.update(str(path.relative_to(package)).encode() + b"\0")
    sources.update(hashlib.sha256(path.read_bytes()).digest())
if sources.hexdigest() != PIN or any(package.rglob("*.so")):
    raise SystemExit(2)
sys.path.append("/p")
import networkx as nx

if nx.__version__ != "3.6.1":
    raise SystemExit(2)


def node(i):
    return f"n{i:02}"


def bridges(g):
    cuts = sorted(nx.articulation_points(g))
    links = sorted(tuple(sorted(edge)) for edge in nx.bridges(g))
    return ",".join(cuts) + "|" + ",".join(f"{a}-{b}" for a, b in links)


def components(g):
    dag = nx.condensation(g)
    members = {c: sorted(dag.nodes[c]["members"]) for c in dag}
    order = list(nx.lexicographical_topological_sort(dag, key=lambda c: members[c][0]))
    label = {c: i for i, c in enumerate(order)}
    arcs = sorted((label[a], label[b]) for a, b in dag.edges)
    return ";".join(",".join(members[c]) for c in order) + "|" + ",".join(
        f"{a}-{b}" for a, b in arcs
    )


def paths(g, multiple):
    # A simple path has < n hops. The scalar therefore orders by cost then
    # hops even when zero-weight arcs form a cycle. For multiple sources,
    # source identity precedes hops, so evaluate the sources independently.
    scale = len(g) + 1
    sources = sorted({min(g), max(g)}) if multiple else [min(g)]
    best = {}
    for source in sources:
        lengths = nx.single_source_dijkstra_path_length(
            g, source, weight=lambda u, v, data: data["weight"] * scale + 1
        )
        for v, length in lengths.items():
            cost, hops = divmod(length, scale)
            candidate = cost, source, hops
            if v not in best or candidate < best[v]:
                best[v] = candidate
    rows = []
    parent = {}
    for v in sorted(best):
        cost, source, hops = best[v]
        if multiple:
            rows.append(f"{v},{source},{cost},{hops}")
        else:
            # In the directed canonical graph, incoming arcs to v order by tail.
            parent[v] = "-" if v == source else min(
                u for u in g.predecessors(v)
                if u in best and best[u][0] + g[u][v]["weight"] == cost and best[u][2] + 1 == hops
            )
            rows.append(f"{v},{cost},{hops},{parent[v]}")
    answer = ";".join(rows) + "|" + ",".join(sorted(set(g) - best.keys()))
    if multiple:
        return answer
    path = []
    v = max(g)
    while v in parent:
        path.append(v)
        v = parent[v]
    return answer + "|" + ",".join(reversed(path))


def evaluate(line):
    version, family, seed, algorithm, count, edges = line.split("|")
    if version != "v1" or not re.fullmatch(r"[a-z_]{1,32}", family):
        raise ValueError("format")
    n = int(count)
    if not 0 <= n <= 16 or not 0 <= int(seed) <= 65535:
        raise ValueError("bounds")
    g = nx.Graph() if algorithm == "ALG-BRIDGE-001" else nx.DiGraph()
    g.add_nodes_from(map(node, range(n)))
    for triple in edges.split(";") if edges else []:
        a, b, w = map(int, triple.split(","))
        if not (0 <= a < n and 0 <= b < n and a != b and 0 <= w <= 2**64 - 1):
            raise ValueError("invalid edge")
        if g.has_edge(node(a), node(b)):
            raise ValueError("duplicate")
        g.add_edge(node(a), node(b), weight=w)
    compare = {
        "ALG-BRIDGE-001": bridges,
        "ALG-SCC-001": components,
        "ALG-SP-001": lambda g: paths(g, False),
        "ALG-MSD-001": lambda g: paths(g, True),
    }
    return f"{family}|{seed}|{algorithm}", compare[algorithm](nx.freeze(g))


def main(text):
    lines = text.splitlines()
    if not 1 <= len(lines) <= 256:
        raise ValueError("corpus size")
    answers = {}
    for line in lines:
        key, value = evaluate(line)
        if key in answers:
            raise ValueError("duplicate case")
        answers[key] = value
    for key, value in answers.items():
        print(f"{key}|{value}")


main(sys.argv[1])

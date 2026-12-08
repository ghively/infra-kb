"""The knowledge graph: entities are nodes, edge facts (depends_on, runs_on,
owned_by, documented_by) are links. Conflicting links are kept and marked."""

from __future__ import annotations

from dataclasses import dataclass

from infra_kb.checks import Resolution

EDGE_ORDER = ("depends_on", "runs_on", "owned_by", "documented_by")


@dataclass
class Edge:
    source: str
    predicate: str
    target: str
    resolution: Resolution
    kept: bool = True  # False for a value set aside in a conflict


def edges_from(kb, name: str) -> list[Edge]:
    out = []
    for predicate in EDGE_ORDER:
        for res in kb.resolve(kb.facts_for(name, predicate)):
            out.append(Edge(name, predicate, res.value, res))
            for value, _group in res.dissent:
                out.append(Edge(name, predicate, value, res, kept=False))
    return out


def neighborhood(kb, start: str, depth: int = 2) -> list[Edge]:
    """Breadth-first walk over outgoing edges, up to depth hops from start."""
    seen_nodes, frontier, result = {start}, [start], []
    for _ in range(depth):
        nxt = []
        for node in frontier:
            for edge in edges_from(kb, node):
                result.append(edge)
                if edge.kept and edge.target not in seen_nodes:
                    seen_nodes.add(edge.target)
                    nxt.append(edge.target)
        frontier = nxt
    return result


def to_mermaid(kb, edges: list[Edge]) -> str:
    """Render edges as a Mermaid flowchart (GitHub draws these in Markdown)."""
    def node_id(name: str) -> str:
        return name.replace("-", "_").replace(".", "_")

    lines = ["flowchart LR"]
    nodes = []
    for e in edges:
        for n in (e.source, e.target):
            if n not in nodes:
                nodes.append(n)
    for n in nodes:
        lines.append(f'    {node_id(n)}["{n}<br/><i>{kb.kind(n)}</i>"]')
    for e in edges:
        label = e.predicate.replace("_", " ")
        if not e.kept:
            lines.append(f'    {node_id(e.source)} -.->|"{label} (conflict, set aside)"| {node_id(e.target)}')
        elif e.resolution.stale:
            lines.append(f'    {node_id(e.source)} -.->|"{label} (stale)"| {node_id(e.target)}')
        else:
            lines.append(f'    {node_id(e.source)} -->|"{label}"| {node_id(e.target)}')
    return "\n".join(lines)


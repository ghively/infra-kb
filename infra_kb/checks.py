"""Stale and conflict detection.

A fact is stale when its source last confirmed it longer ago than that source is
trusted for (max_age_days in data/sources.toml).

A conflict is two or more sources giving different values for a property that can
only have one value (an IP address, an OS, an owner). The resolver keeps the value
backed by the most current sources, then the most recent one, and always reports
what it set aside so a person can check.
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date

from infra_kb.model import SINGLE_VALUED, Fact, Source


def normalize(predicate: str, value: str) -> str:
    """Compare values the way a person would: case-insensitive, OS by name and major.minor."""
    v = value.strip().lower()
    if predicate == "os":
        match = re.search(r"([a-z]+)\D*?(\d+\.\d+)", v)
        if match:
            return f"{match.group(1)} {match.group(2)}"
    return v


def age_days(fact_date: date, as_of: date) -> int:
    return (as_of - fact_date).days


def is_stale(fact: Fact, sources: dict[str, Source], as_of: date) -> bool:
    return age_days(fact.observed_at, as_of) > sources[fact.source_id].max_age_days


@dataclass
class Resolution:
    """What the knowledge base believes about one (subject, predicate, value)."""

    subject: str
    predicate: str
    value: str
    support: list[Fact]
    stale: bool  # every supporting fact is stale
    dissent: list[tuple[str, list[Fact]]] = field(default_factory=list)  # (value, facts) set aside
    tie: bool = False  # the kept value did not have more current support than the dissent

    @property
    def conflict(self) -> bool:
        return bool(self.dissent)


def _group(facts: list[Fact]) -> dict[str, list[Fact]]:
    groups: dict[str, list[Fact]] = {}
    for f in facts:
        groups.setdefault(normalize(f.predicate, f.value), []).append(f)
    return groups


def resolve(facts: list[Fact], sources: dict[str, Source], as_of: date,
            single_valued: set[str] | frozenset[str] = SINGLE_VALUED) -> list[Resolution]:
    """Resolve all facts for one (subject, predicate). Returns one Resolution per kept value."""
    if not facts:
        return []
    subject, predicate = facts[0].subject, facts[0].predicate
    groups = _group(facts)

    def current_sources(group: list[Fact]) -> int:
        return len({f.source_id for f in group if not is_stale(f, sources, as_of)})

    def newest(group: list[Fact]) -> date:
        return max(f.observed_at for f in group)

    def make(group: list[Fact]) -> Resolution:
        best = max(group, key=lambda f: f.observed_at)
        return Resolution(subject, predicate, best.value, group,
                          stale=all(is_stale(f, sources, as_of) for f in group))

    if predicate not in single_valued or len(groups) == 1:
        return [make(g) for g in groups.values()]

    ranked = sorted(groups.values(), key=lambda g: (current_sources(g), newest(g)), reverse=True)
    winner = make(ranked[0])
    winner.dissent = [(max(g, key=lambda f: f.observed_at).value, g) for g in ranked[1:]]
    winner.tie = current_sources(ranked[0]) <= current_sources(ranked[1])
    return [winner]


def all_findings(kb) -> tuple[list[Resolution], list[Resolution]]:
    """Every conflict in the store, and every stale value that no current source backs up.

    A stale fact that a current source agrees with is not reported: the value is still confirmed.
    Runbook mentions are left out; the runbook's own last_reviewed date already carries its age.
    """
    conflicts, stale = [], []
    for facts in kb.fact_groups():
        if facts[0].predicate == "mentions":
            continue
        for res in kb.resolve(facts):
            if res.conflict:
                conflicts.append(res)
            elif res.stale:
                stale.append(res)
    return conflicts, stale


@dataclass
class LinkProblem:
    """A name that could not be tied to a known system, or that points at the wrong one."""

    kind: str  # retired (a runbook names a retired host), unknown (names something no source lists),
    #            unmatched (a row about a name that matches no known host),
    #            ambiguous (a host that may be the same as another one)
    text: str
    facts: list[Fact]


def mention_problems(kb, doc: str) -> list[LinkProblem]:
    """Problems with the systems one runbook mentions."""
    problems = []
    for mention in kb.facts_for(doc, "mentions"):
        target = mention.value
        if kb.kind(target) == "unknown":
            problems.append(LinkProblem("unknown", f"{doc} mentions {target}, which no other source lists", [mention]))
            continue
        for res in kb.resolve(kb.facts_for(target, "status")):
            if res.value.lower() == "retired":
                problems.append(LinkProblem(
                    "retired", f"{doc} mentions {target}, which {res.support[0].source_id} says is retired",
                    [mention, *res.support]))
    return problems


def link_problems(kb) -> list[LinkProblem]:
    """Every runbook mention problem, and every row whose name matched no known host."""
    problems = []
    for name in sorted(n for n, e in kb.entities.items() if e.kind == "runbook"):
        problems.extend(mention_problems(kb, name))
    for link in kb.links:
        if link.role == "subject" and link.entity is None:
            facts = [f for f in kb.facts if f.path == link.path and f.line == link.line]
            if link.method == "ambiguous":
                problems.append(LinkProblem(
                    "ambiguous", f'{link.source_id} lists "{link.raw}", which may be the same host as {link.label}; '
                    "they are kept apart", facts))
                continue
            problems.append(LinkProblem(
                "unmatched", f'{link.source_id} lists "{link.raw}", which matches no known host', facts))
    return problems

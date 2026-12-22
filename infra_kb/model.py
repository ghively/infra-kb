"""Plain data types shared by every module."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import date

# Predicates whose value names another entity. These become edges in the graph.
EDGE_PREDICATES = {"depends_on", "runs_on", "owned_by", "documented_by"}

# Predicates that can only have one true value per entity. Two sources that
# disagree on one of these is a conflict. Everything else may have many values.
SINGLE_VALUED = {
    "ip_address", "os", "environment", "location", "status", "owned_by",
    "tier", "engine", "cpus", "memory_mb", "display_name", "chat_channel",
    "pager_rotation", "last_backup",
}


@dataclass(frozen=True)
class Source:
    """One entry from data/sources.toml."""

    id: str
    path: str  # relative to the data directory
    collector: str
    collected_at: date
    max_age_days: int
    description: str
    # Collector settings from the [source.options] table, such as a column mapping.
    options: dict = field(default_factory=dict, compare=False, hash=False)


@dataclass(frozen=True)
class Entity:
    name: str
    kind: str  # host, service, database, cache, team, runbook, unknown
    aliases: tuple[str, ...] = ()


@dataclass(frozen=True)
class Fact:
    """One claim made by one source, with the exact place it was read from."""

    subject: str  # entity name
    predicate: str
    value: str  # text as written in the source (an entity name for edges)
    source_id: str
    path: str  # file relative to the data directory
    line: int  # 1-based line the value was read from
    observed_at: date  # when the source last confirmed this claim
    how: str = ""  # set when the subject or value was matched rather than read verbatim

    @property
    def is_edge(self) -> bool:
        return self.predicate in EDGE_PREDICATES


@dataclass(frozen=True)
class Passage:
    """A section of a document (a runbook), indexed for full-text search."""

    doc: str  # runbook entity name
    heading: str
    body: str
    source_id: str
    path: str
    line: int
    observed_at: date
    guard: float | None = None  # ML injection guard score (0-1), None when not checked


@dataclass(frozen=True)
class Finding:
    """Something in a source that should not be passed on as written."""

    kind: str  # secret, personal data, injection, skipped
    rule: str  # which rule or model label found it
    path: str
    line: int
    score: float | None = None
    detail: str = ""


@dataclass(frozen=True)
class NameLink:
    """How a name written in one source was tied to a known system (or not)."""

    raw: str  # the name exactly as the source wrote it
    entity: str | None  # the system it was matched to, None if nothing matched
    method: str  # exact, short name, spelling, model, none, ambiguous
    score: float | None
    source_id: str
    path: str
    line: int
    role: str  # "subject" (a row about this name) or "mention" (named inside a runbook)
    label: str = ""  # what a model said the name was, such as "host" or "team"; for an ambiguous
    #                  name, the other hosts it could be


@dataclass
class Collected:
    entities: dict[str, Entity] = field(default_factory=dict)
    facts: list[Fact] = field(default_factory=list)
    passages: list[Passage] = field(default_factory=list)
    links: list[NameLink] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    # The text each file was read as, after masking (and, for documents, conversion):
    # {path: (source id, sha256 of the original bytes, text)}
    texts: dict[str, tuple[str, str, str]] = field(default_factory=dict)

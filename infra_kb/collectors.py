"""Collectors turn each raw source file into entities, facts and passages.

Every fact records the file and line it came from, so any answer built from it
can point a reader at the exact place to check.
"""

from __future__ import annotations

import csv
import io
import json
import re
import tomllib
from datetime import date, datetime
from pathlib import Path

from infra_kb.model import EDGE_PREDICATES, Collected, Entity, Fact, Finding, Passage, Source


class CollectorError(Exception):
    pass


class Sink:
    """Collects output for one file of one source."""

    def __init__(self, out: Collected, source: Source, path: str):
        self.out, self.source, self.path = out, source, path

    def entity(self, name: str, kind: str | None, aliases: tuple[str, ...] = ()) -> None:
        """Register an entity. kind=None means "mentioned here but defined elsewhere"."""
        known = self.out.entities.get(name)
        if known is None:
            self.out.entities[name] = Entity(name, kind or "unknown", tuple(aliases))
        elif kind and known.kind == "unknown":
            self.out.entities[name] = Entity(name, kind, known.aliases + tuple(aliases))
        elif aliases:
            self.out.entities[name] = Entity(known.name, known.kind, known.aliases + tuple(aliases))

    def fact(self, subject: str, predicate: str, value, line: int, observed_at: date | None = None) -> None:
        self.out.facts.append(Fact(
            subject=subject, predicate=predicate, value=str(value),
            source_id=self.source.id, path=self.path, line=line,
            observed_at=observed_at or self.source.collected_at,
        ))

    def edge(self, subject: str, predicate: str, target: str, line: int, observed_at: date | None = None) -> None:
        self.entity(target, None)
        self.fact(subject, predicate, target, line, observed_at)


def find_line(lines: list[str], needle: str, start: int = 0) -> int:
    """Return the 0-based index of the first line at or after start containing needle."""
    for i in range(start, len(lines)):
        if needle in lines[i]:
            return i
    raise CollectorError(f"could not find {needle!r}")


# --- one function per source format -------------------------------------------------


def parse_date(sink: Sink, value: str) -> date:
    """Read a date as YYYY-MM-DD, or in the source's own date_format option (such as %m/%d/%Y)."""
    value = value.strip()
    fmt = sink.source.options.get("date_format")
    if fmt:
        try:
            return datetime.strptime(value, fmt).date()
        except ValueError:
            pass
    try:
        return date.fromisoformat(value)
    except ValueError:
        raise CollectorError(f"{value!r} is not a date" + (f" in the format {fmt}" if fmt else
                             '; set date_format in [source.options], such as "%m/%d/%Y"')) from None


def csv_rows(sink: Sink, text: str, required: tuple[str, ...] = ()):
    """Yield (line, row) for each CSV row, with columns renamed to the names this collector expects.

    A source can map its own header names in sources.toml:
        [source.options.columns]
        hostname = "Server Name"   # the collector's name = the name in your file
    """
    mapping = sink.source.options.get("columns", {})
    reader = csv.DictReader(io.StringIO(text))
    header = reader.fieldnames or []
    missing = [mapping.get(c, c) for c in required if mapping.get(c, c) not in header]
    if missing:
        raise CollectorError(
            f"missing column {', '.join(repr(m) for m in missing)} (the file has {', '.join(header)}). "
            "Map your column names in [source.options.columns]; see README, \"Use your own data\"")
    back = {theirs: ours for ours, theirs in mapping.items()}
    for row in reader:
        yield reader.line_num, {back.get(k, k): (v or "").strip() for k, v in row.items() if k is not None}


def cmdb_csv(sink: Sink, text: str) -> None:
    columns = ("ip_address", "os", "environment", "location", "status")
    for line_no, row in csv_rows(sink, text, ("hostname", "owner_team", "last_verified", *columns)):
        host = row["hostname"]
        verified = parse_date(sink, row["last_verified"])
        sink.entity(host, "host")
        for column in columns:
            if row[column]:
                sink.fact(host, column, row[column], line_no, verified)
        if row["owner_team"]:
            sink.edge(host, "owned_by", row["owner_team"], line_no, verified)


def teams_csv(sink: Sink, text: str) -> None:
    columns = ("display_name", "chat_channel", "pager_rotation")
    for line_no, row in csv_rows(sink, text, ("team", *columns)):
        team = row["team"]
        sink.entity(team, "team", (row["display_name"],) if row["display_name"] else ())
        for column in columns:
            if row[column]:
                sink.fact(team, column, row[column], line_no)


def _slug(column: str) -> str:
    return re.sub(r"[^a-z0-9]+", "_", column.lower()).strip("_")


def table_csv(sink: Sink, text: str) -> None:
    """Any CSV where each row describes one thing. Every setting is in [source.options]:

    subject         column holding the thing's name (required)
    kind            what each row is: host, service, database, team... (default "item")
    fields          {column = "property"} to keep; default is every other column, named after it
    edges           {column = "owned_by"} for columns that name another thing: owned_by,
                    depends_on, runs_on or documented_by. These become links in the graph.
    date_column     column with the date each row was last confirmed (default: collected_at)
    aliases_column  column with other names for the thing, separated by |
    match_subjects  true when rows name things another source defines (like a backup report):
                    names are matched to known hosts instead of being defined here
    """
    o = sink.source.options
    if "subject" not in o:
        raise CollectorError('table_csv needs subject = "<name column>" in [source.options]')
    edges = o.get("edges", {})
    bad = sorted(set(edges.values()) - EDGE_PREDICATES)
    if bad:
        raise CollectorError(f"edge {', '.join(bad)} is not one of {', '.join(sorted(EDGE_PREDICATES))}")
    special = {o["subject"], o.get("date_column"), o.get("aliases_column"), *edges}
    required = tuple(c for c in special if c) + tuple(o.get("fields", {}))
    for line_no, row in csv_rows(sink, text, required):
        name = row[o["subject"]]
        if not name:
            continue
        seen = parse_date(sink, row[o["date_column"]]) if o.get("date_column") else None
        if not o.get("match_subjects"):
            aliases = tuple(a.strip() for a in row.get(o.get("aliases_column") or "", "").split("|") if a.strip())
            sink.entity(name, o.get("kind", "item"), aliases)
        fields = o.get("fields") or {c: _slug(c) for c in row if c not in special}
        for column, predicate in fields.items():
            if row[column]:
                sink.fact(name, predicate, row[column], line_no, seen)
        for column, predicate in edges.items():
            for target in (t.strip() for t in row[column].split("|")):
                if target:
                    sink.edge(name, predicate, target, line_no, seen)


# A TTL is plain seconds (300) or BIND units: 1H, 2D, 1W, 30M, 45S, and combined forms like 1H30M.
DNS_TTL = r"(?:\d+|(?:\d+[SMHDWsmhdw])+)"
A_RECORD = re.compile(rf"^(?P<name>[A-Za-z0-9-]+)\s+(?:{DNS_TTL}\s+)?IN\s+A\s+(?P<ip>\d+\.\d+\.\d+\.\d+)\s*$")


def dns_zone(sink: Sink, text: str) -> None:
    for line_no, line in enumerate(text.splitlines(), start=1):
        match = A_RECORD.match(line.strip())
        if match:
            sink.entity(match["name"], "host")
            sink.fact(match["name"], "ip_address", match["ip"], line_no)


def terraform_state(sink: Sink, text: str) -> None:
    lines = text.splitlines()
    state = json.loads(text)
    for resource in state.get("resources", []):
        if resource.get("type") != "vsphere_virtual_machine":
            continue
        for instance in resource.get("instances", []):
            attrs = instance["attributes"]
            name = attrs["name"]
            anchor = find_line(lines, f'"name": "{name}"')
            sink.entity(name, "host")
            for key, predicate in (("num_cpus", "cpus"), ("memory", "memory_mb"), ("default_ip_address", "ip_address")):
                if key in attrs:
                    sink.fact(name, predicate, attrs[key], find_line(lines, f'"{key}"', anchor) + 1)


def monitoring_agents(sink: Sink, text: str) -> None:
    lines = text.splitlines()
    for agent in json.loads(text)["agents"]:
        host = agent["hostname"]
        anchor = find_line(lines, f'"hostname": "{host}"')
        seen = date.fromisoformat(agent["last_seen"])
        sink.entity(host, "host")
        sink.fact(host, "os", agent["os"], find_line(lines, '"os"', anchor) + 1, seen)


def service_catalog(sink: Sink, text: str) -> None:
    lines = text.splitlines()
    catalog = tomllib.loads(text)
    entries = [("service", e) for e in catalog.get("service", [])]
    entries += [(e["type"], e) for e in catalog.get("datastore", [])]
    for kind, entry in entries:
        name = entry["name"]
        anchor = find_line(lines, f'name = "{name}"')

        def line_of(key: str) -> int:
            return find_line(lines, f"{key} =", anchor) + 1

        sink.entity(name, kind, tuple(entry.get("aliases", [])))
        for key in ("tier", "engine"):
            if key in entry:
                sink.fact(name, key, entry[key], line_of(key))
        sink.edge(name, "owned_by", entry["owner_team"], line_of("owner_team"))
        for key in ("depends_on", "runs_on"):
            for target in entry.get(key, []):
                sink.edge(name, key, target, line_of(key))


def _front_matter(lines: list[str]) -> tuple[dict[str, tuple[str, int]], int]:
    """Parse simple `key: value` front matter. Returns {key: (value, line)} and the body start."""
    if not lines or lines[0].strip() != "---":
        return {}, 0
    meta = {}
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            return meta, i + 1
        key, _, value = lines[i].partition(":")
        meta[key.strip()] = (value.strip(), i + 1)
    raise CollectorError("front matter is not closed with ---")


def runbook(sink: Sink, text: str) -> None:
    """A Markdown document, split into one passage per heading.

    Front matter is optional. title, applies_to (the system it is about), system_owner and
    last_reviewed are read when present; without last_reviewed the source's collected_at is used.
    """
    lines = text.splitlines()
    meta, body_start = _front_matter(lines)
    doc = Path(sink.path).stem
    first_heading = next((ln.lstrip("#").strip() for ln in lines[body_start:] if ln.startswith("# ")), doc)
    title = meta.get("title", (first_heading, 0))[0]
    sink.entity(doc, "runbook", (title,) if title != doc else ())
    if "last_reviewed" in meta:
        reviewed = parse_date(sink, meta["last_reviewed"][0])
        sink.fact(doc, "last_reviewed", reviewed.isoformat(), meta["last_reviewed"][1], reviewed)
    else:  # no date in the file: its age is the source's collected_at, and no fact is claimed
        reviewed = sink.source.collected_at
    if "applies_to" in meta:
        target, target_line = meta["applies_to"]
        sink.entity(target, None)
        sink.edge(target, "documented_by", doc, target_line, reviewed)
        if "system_owner" in meta:
            owner, owner_line = meta["system_owner"]
            sink.edge(target, "owned_by", owner, owner_line, reviewed)

    # Split the body into passages at each heading.
    heading, heading_line, body = title, body_start + 1, []
    for i in range(body_start, len(lines)):
        line = lines[i]
        if line.startswith("#"):
            if any(b.strip() for b in body):
                sink.out.passages.append(Passage(doc, heading, "\n".join(body).strip(), sink.source.id, sink.path, heading_line, reviewed))
            heading, heading_line, body = line.lstrip("#").strip(), i + 1, []
        else:
            body.append(line)
    if any(b.strip() for b in body):
        sink.out.passages.append(Passage(doc, heading, "\n".join(body).strip(), sink.source.id, sink.path, heading_line, reviewed))


def backup_csv(sink: Sink, text: str) -> None:
    """Backup reports name hosts however the backup tool spells them. The rows are
    recorded under the name as written; infra_kb.link ties them to known hosts later."""
    for line_no, row in csv_rows(sink, text, ("host", "last_success")):
        last = parse_date(sink, row["last_success"])
        sink.fact(row["host"], "last_backup", last.isoformat(), line_no, last)


FILE_COLLECTORS = {
    "cmdb_csv": cmdb_csv,
    "teams_csv": teams_csv,
    "dns_zone": dns_zone,
    "terraform_state": terraform_state,
    "monitoring_agents": monitoring_agents,
    "service_catalog": service_catalog,
    "backup_csv": backup_csv,
    "table_csv": table_csv,
}


DOCUMENT_EXTENSIONS = (".pdf", ".docx", ".pptx", ".html", ".htm")  # read with --ml docs


def source_files(data_dir: Path, source: Source, must_exist: bool = True) -> list[Path]:
    """The files a source reads. A folder source reads its Markdown files and documents."""
    path = data_dir / source.path
    if path.is_dir():
        return sorted(p for p in path.iterdir() if p.suffix.lower() in (".md", *DOCUMENT_EXTENSIONS))
    if not path.exists():
        if must_exist:
            raise CollectorError(f"source {source.id!r}: {path} not found")
        return []
    return [path]


def read_source(file: Path, rel: str, out: Collected, ml=None, document: bool = False) -> str | None:
    """Read one file the way the store will keep it: converted if it is a document, with
    secrets masked, and with personal data masked when the ML scrub is on. Records findings.
    Returns None for a document that cannot be read without --ml docs."""
    from infra_kb import secrets

    if file.suffix.lower() in DOCUMENT_EXTENSIONS:
        if ml is None or not ml.has("docs"):
            out.findings.append(Finding("skipped", "docs", rel, 0, None,
                                        "a document: read it with --ml docs, or convert it with python -m infra_kb import"))
            return None
        text = ml.model("docs").convert(file)
    else:
        text = file.read_text(encoding="utf-8")
    text, found = secrets.scan(text, tabular=file.suffix.lower() in (".csv", ".tsv"))
    for f in found:
        out.findings.append(Finding("secret", f.rule, rel, f.line, None, f"starts {f.preview}" if f.preview else ""))
    if document and ml is not None and ml.has("pii"):
        from infra_kb.ml.pii import scrub

        text, found = scrub(text, ml.model("pii"))
        for label, line, score in found:
            out.findings.append(Finding("personal data", label, rel, line, score))
    return text


def collect_all(data_dir: Path, sources: list[Source], ml=None) -> Collected:
    import hashlib

    out = Collected()
    for source in sources:
        for file in source_files(data_dir, source):
            rel = file.relative_to(data_dir).as_posix()
            text = read_source(file, rel, out, ml, document=source.collector == "runbooks_md")
            if text is None:
                continue
            out.texts[rel] = (source.id, hashlib.sha256(file.read_bytes()).hexdigest(), text)
            sink = Sink(out, source, rel)
            try:
                if source.collector == "runbooks_md":
                    runbook(sink, text)
                elif source.collector in FILE_COLLECTORS:
                    FILE_COLLECTORS[source.collector](sink, text)
                else:
                    raise CollectorError(f"unknown collector {source.collector!r}")
            except (CollectorError, KeyError, ValueError) as exc:
                raise CollectorError(f"{rel}: {exc}") from exc
    return out

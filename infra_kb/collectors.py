"""Collectors turn each raw source file into entities, facts and passages.

Every fact records the file and line it came from, so any answer built from it
can point a reader at the exact place to check.
"""

from __future__ import annotations

import csv
import io
import ipaddress
import json
import re
import tomllib
from bisect import bisect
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

    def skipped(self, detail: str) -> None:
        """Say that part of this file was not read. `check` lists it under "Not read"."""
        self.out.findings.append(Finding("skipped", self.source.collector, self.path, 0, None, detail))


class Located(dict):
    """A JSON object that also knows which line (1-based) each key's value starts on."""

    def __init__(self):
        super().__init__()
        self.lines: dict[str, int] = {}


def load_json(text: str) -> Located:
    """Parse a JSON object, keeping line numbers, so a fact cites the line its own value is on
    whatever order the keys come in."""
    if not isinstance(json.loads(text), dict):  # json.loads also reports broken JSON clearly
        raise CollectorError("expected a JSON object at the top level")
    decoder = json.JSONDecoder()
    newlines = [i for i, c in enumerate(text) if c == "\n"]
    space = re.compile(r"[ \t\n\r]*")

    def skip(i: int) -> int:
        return space.match(text, i).end()

    def value(i: int):  # the text is known to be valid JSON, so only its structure is followed here
        if text[i] == "{":
            obj, i = Located(), skip(i + 1)
            while text[i] != "}":
                key, i = decoder.raw_decode(text, i)
                i = skip(skip(i) + 1)  # past the colon
                obj.lines[key] = bisect(newlines, i) + 1
                obj[key], i = value(i)
                i = skip(i)
                if text[i] == ",":
                    i = skip(i + 1)
            return obj, i + 1
        if text[i] == "[":
            items, i = [], skip(i + 1)
            while text[i] != "]":
                item, i = value(i)
                items.append(item)
                i = skip(i)
                if text[i] == ",":
                    i = skip(i + 1)
            return items, i + 1
        return decoder.raw_decode(text, i)

    return value(skip(0))[0]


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
    line is the row's first line, also when a quoted cell runs over several lines.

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
    lines = text.split("\n")
    start = reader.line_num  # 0-based index of the first line after the header
    for row in reader:
        while not lines[start]:  # the csv module skips blank lines
            start += 1
        line_no, start = start + 1, reader.line_num
        yield line_no, {back.get(k, k): (v or "").strip() for k, v in row.items() if k is not None}


def cmdb_csv(sink: Sink, text: str) -> None:
    columns = ("ip_address", "os", "environment", "location", "status")
    for line_no, row in csv_rows(sink, text, ("hostname", "owner_team", "last_verified", *columns)):
        host = row["hostname"]
        if not host:
            continue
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
        if not team:
            continue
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
DNS_TTL = re.compile(r"(?:\d+|(?:\d+[SMHDWsmhdw])+)")
DNS_LABEL = re.compile(r"[A-Za-z0-9_-]+")
DOTTED_QUAD = re.compile(r"\d+\.\d+\.\d+\.\d+")


def _is_ipv4(text: str) -> bool:
    try:
        ipaddress.IPv4Address(text)
        return True
    except ValueError:
        return False


def dns_zone(sink: Sink, text: str) -> None:
    """A records whose name is a single label. A line that starts with a space belongs to the
    name above it. A records that cannot be read are counted and reported, not dropped quietly."""
    owner, depth, skipped = "", 0, []
    for line_no, raw in enumerate(text.split("\n"), start=1):
        line = re.sub(r'"[^"]*"', '""', raw).split(";", 1)[0]  # without quoted text and comments
        inside, depth = depth > 0, max(0, depth + line.count("(") - line.count(")"))
        if inside or not line.strip() or line.startswith("$"):
            continue  # the rest of a (...) record, a blank line, or a $ORIGIN style directive
        words = line.split()
        if not line[0].isspace():
            owner = words.pop(0)
        ttl_seen = class_seen = False
        while words:  # an optional TTL and class, in either order
            if not ttl_seen and DNS_TTL.fullmatch(words[0]):
                ttl_seen = True
            elif not class_seen and words[0].upper() == "IN":
                class_seen = True
            else:
                break
            words.pop(0)
        if len(words) == 2 and words[0].upper() == "A" and _is_ipv4(words[1]) and DNS_LABEL.fullmatch(owner):
            sink.entity(owner, "host")
            sink.fact(owner, "ip_address", words[1], line_no)
        elif any(a.upper() == "A" and DOTTED_QUAD.match(b) for a, b in zip(words, words[1:])):
            skipped.append(line_no)
    if skipped:
        shown = ", ".join(map(str, skipped[:10])) + (", ..." if len(skipped) > 10 else "")
        sink.skipped(f"{len(skipped)} A record{'s' if len(skipped) != 1 else ''} not read (line {shown}): "
                     "the name is not a single label, or the TTL or address is not valid")


def terraform_state(sink: Sink, text: str) -> None:
    for resource in load_json(text).get("resources", []):
        if resource.get("type") != "vsphere_virtual_machine":
            continue
        for instance in resource.get("instances", []):
            attrs = instance["attributes"]
            name = attrs["name"]
            sink.entity(name, "host")
            for key, predicate in (("num_cpus", "cpus"), ("memory", "memory_mb"), ("default_ip_address", "ip_address")):
                if attrs.get(key) not in (None, ""):  # a VM that is off has no address
                    sink.fact(name, predicate, attrs[key], attrs.lines[key])


def monitoring_agents(sink: Sink, text: str) -> None:
    for agent in load_json(text)["agents"]:
        host = agent["hostname"]
        seen = date.fromisoformat(agent["last_seen"])
        sink.entity(host, "host")
        sink.fact(host, "os", agent["os"], agent.lines["os"], seen)


TOML_TABLE = re.compile(r"\s*\[\[\s*([\w.-]+)\s*\]\]\s*(?:#.*)?$")


def service_catalog(sink: Sink, text: str) -> None:
    lines = text.split("\n")
    catalog = tomllib.loads(text)
    headers = [(i, m[1]) for i, line in enumerate(lines) if (m := TOML_TABLE.match(line))]
    ends = [i for i, _table in headers[1:]] + [len(lines)]
    for table in ("service", "datastore"):
        entries = catalog.get(table, [])
        blocks = [(start, end) for (start, found), end in zip(headers, ends) if found == table]
        if len(entries) != len(blocks):
            raise CollectorError(f"write each {table} as its own [[{table}]] table, so its lines can be cited")
        for entry, (start, end) in zip(entries, blocks):
            name = entry["name"]

            def line_of(key: str, target: str | None = None) -> int:
                """The line of a key in this entry's own block, or of one item of its array."""
                at = next((i for i in range(start, end) if re.match(rf"\s*[\"']?{key}[\"']?\s*=", lines[i])), None)
                if at is None:
                    raise CollectorError(f"could not find the line that sets {key} for {name!r}")
                if target is not None:
                    quoted = (f'"{target}"', f"'{target}'")
                    at = next((i for i in range(at, end) if any(q in lines[i] for q in quoted)), at)
                return at + 1

            sink.entity(name, "service" if table == "service" else entry["type"], tuple(entry.get("aliases", [])))
            for key in ("tier", "engine"):
                if key in entry:
                    sink.fact(name, key, entry[key], line_of(key))
            sink.edge(name, "owned_by", entry["owner_team"], line_of("owner_team"))
            for key in ("depends_on", "runs_on"):
                for target in entry.get(key, []):
                    sink.edge(name, key, target, line_of(key, target))


def _scalar(value: str) -> str:
    """A front matter value without its quotes or a trailing comment."""
    value = value.strip()
    quoted = re.fullmatch(r"""(["'])(.*?)\1\s*(?:#.*)?""", value)
    return quoted[2] if quoted else re.split(r"(?:^|\s)#", value, maxsplit=1)[0].strip()


def _front_matter(lines: list[str]) -> tuple[dict[str, tuple[str, int]], int]:
    """Parse simple `key: value` front matter. Returns {key: (value, line)} and the body start."""
    if not lines or lines[0].strip() != "---":
        return {}, 0
    meta = {}
    for i in range(1, len(lines)):
        if lines[i].strip() == "---":
            return meta, i + 1
        key, _, value = lines[i].partition(":")
        meta[key.strip()] = (_scalar(value), i + 1)
    return {}, 0  # never closed: the first line is a horizontal rule, and all of it is text


def headings(lines: list[str], start: int = 0) -> dict[int, tuple[int, str]]:
    """{line index: (level, text)} for each Markdown heading. A # inside a fenced code block
    is a comment in a command or script, not a heading."""
    found, fence = {}, ""
    for i in range(start, len(lines)):
        mark = re.match(r"\s*(`{3,}|~{3,})(.*)", lines[i])
        if fence:
            if mark and mark[1].startswith(fence) and not mark[2].strip():
                fence = ""
        elif mark:
            fence = mark[1]
        elif m := re.match(r"(#{1,6})(?:\s+(.*)|$)", lines[i]):
            found[i] = (len(m[1]), (m[2] or "").strip())
    return found


def first_heading(lines: list[str], start: int = 0) -> str | None:
    """The text of the first top-level heading, if there is one."""
    return next((text for level, text in headings(lines, start).values() if level == 1), None)


def runbook(sink: Sink, text: str) -> None:
    """A Markdown document, split into one passage per heading.

    Front matter is optional. title, applies_to (the system it is about), system_owner and
    last_reviewed are read when present; without last_reviewed the source's collected_at is used.
    """
    lines = text.split("\n")
    meta, body_start = _front_matter(lines)
    doc = Path(sink.path).stem
    title = meta.get("title", ("", 0))[0] or first_heading(lines, body_start) or doc
    sink.entity(doc, "runbook", (title,) if title != doc else ())
    meta = {key: found for key, found in meta.items() if found[0]}  # an empty value says nothing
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
    sections = headings(lines, body_start)
    heading, heading_line, body = title, body_start + 1, []
    for i in range(body_start, len(lines)):
        line = lines[i]
        if i in sections:
            if any(b.strip() for b in body):
                sink.out.passages.append(Passage(doc, heading, "\n".join(body).strip(), sink.source.id, sink.path, heading_line, reviewed))
            heading, heading_line, body = sections[i][1], i + 1, []
        else:
            body.append(line)
    if any(b.strip() for b in body):
        sink.out.passages.append(Passage(doc, heading, "\n".join(body).strip(), sink.source.id, sink.path, heading_line, reviewed))


def backup_csv(sink: Sink, text: str) -> None:
    """Backup reports name hosts however the backup tool spells them. The rows are
    recorded under the name as written; infra_kb.link ties them to known hosts later."""
    for line_no, row in csv_rows(sink, text, ("host", "last_success")):
        if not row["host"]:
            continue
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


MARKDOWN_EXTENSIONS = (".md", ".markdown")
DOCUMENT_EXTENSIONS = (".pdf", ".docx", ".pptx", ".html", ".htm")  # read with --ml docs


def _is_read(path: Path) -> bool:
    return path.is_file() and path.suffix.lower() in (*MARKDOWN_EXTENSIONS, *DOCUMENT_EXTENSIONS)


def source_files(data_dir: Path, source: Source, must_exist: bool = True) -> list[Path]:
    """The files a source reads. A folder source reads its Markdown files and documents."""
    path = data_dir / source.path
    if path.is_dir():
        if source.collector != "runbooks_md" and must_exist:
            raise CollectorError(f"source {source.id!r}: {path} is a folder, but {source.collector} reads one file")
        return sorted(p for p in path.iterdir() if _is_read(p))
    if not path.exists():
        if must_exist:
            raise CollectorError(f"source {source.id!r}: {path} not found")
        return []
    return [path]


def unread_files(data_dir: Path, source: Source) -> list[tuple[Path, str]]:
    """What a folder source holds but does not read, and why. Hidden files are left out."""
    path = data_dir / source.path
    if not path.is_dir():
        return []
    return [(p, "a subfolder: only files directly in the folder are read" if p.is_dir()
             else "not a Markdown file or a document") for p in sorted(path.iterdir())
            if not _is_read(p) and not p.name.startswith(".")]


def read_source(file: Path, rel: str, out: Collected, ml=None, document: bool = False,
                table: bool = False) -> str | None:
    """Read one file the way the store will keep it: converted if it is a document, with
    secrets masked, and with personal data masked when the ML scrub is on. Records findings.
    table says that a CSV collector will read it, whatever the file is called.
    Returns None for a document that cannot be read without --ml docs."""
    from infra_kb import secrets

    if file.suffix.lower() in DOCUMENT_EXTENSIONS:
        if ml is None or not ml.has("docs"):
            out.findings.append(Finding("skipped", "docs", rel, 0, None,
                                        "a document: read it with --ml docs, or convert it with python -m infra_kb import"))
            return None
        try:
            text = ml.model("docs").convert(file)
        except Exception as exc:  # each file format has its own converter, with its own errors
            why = " ".join(str(exc).split())[:200] or type(exc).__name__
            out.findings.append(Finding("skipped", "docs", rel, 0, None, f"could not be converted: {why}"))
            return None
    else:
        try:
            text = file.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            raise CollectorError("the file is not UTF-8 text; save it as UTF-8 "
                                 '(in Excel: "CSV UTF-8 (Comma delimited)")') from None
    # A table is masked with the delimiter it is read with, so both agree on where each cell is.
    text, found = secrets.scan(text, tabular=table or file.suffix.lower() in (".csv", ".tsv"),
                               delimiter="," if table else None)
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
        for path, why in unread_files(data_dir, source):
            out.findings.append(Finding("skipped", source.collector, path.relative_to(data_dir).as_posix(), 0, None, why))
        for file in source_files(data_dir, source):
            rel = file.relative_to(data_dir).as_posix()
            try:
                text = read_source(file, rel, out, ml, document=source.collector == "runbooks_md",
                                   table=source.collector.endswith("_csv"))
                if text is None:
                    continue
                out.texts[rel] = (source.id, hashlib.sha256(file.read_bytes()).hexdigest(), text)
                sink = Sink(out, source, rel)
                if source.collector == "runbooks_md":
                    runbook(sink, text)
                elif source.collector in FILE_COLLECTORS:
                    FILE_COLLECTORS[source.collector](sink, text)
                else:
                    raise CollectorError(f"unknown collector {source.collector!r}")
            except KeyError as exc:
                raise CollectorError(f"{rel}: an entry has no {exc}") from exc
            except (AttributeError, TypeError) as exc:
                raise CollectorError(f"{rel}: not laid out the way {source.collector} expects ({exc})") from exc
            except (CollectorError, ValueError, OSError, csv.Error) as exc:
                raise CollectorError(f"{rel}: {exc}") from exc
    return out

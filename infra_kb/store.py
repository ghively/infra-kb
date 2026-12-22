"""The searchable store: one SQLite file holding sources, entities, facts and passages.

Full-text search uses SQLite's built-in FTS5 index when it is available and falls
back to a plain LIKE scan when it is not, so nothing needs to be installed.
"""

from __future__ import annotations

import hashlib
import os
import re
import sqlite3
import tomllib
from collections import defaultdict
from dataclasses import dataclass
from datetime import date, datetime
from pathlib import Path

from infra_kb.collectors import collect_all, source_files, unread_files
from infra_kb.link import find_mentions, merge_hosts, resolve_subjects
from infra_kb.model import SINGLE_VALUED, Collected, Entity, Fact, Finding, NameLink, Passage, Source

REPO_ROOT = Path(__file__).resolve().parent.parent
DEFAULT_DATA = REPO_ROOT / "data"
DEFAULT_DB = REPO_ROOT / ".kb" / "kb.sqlite"

SCHEMA = """
CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT);
CREATE TABLE sources (id TEXT PRIMARY KEY, path TEXT, collector TEXT, collected_at TEXT,
                      max_age_days INTEGER, description TEXT);
CREATE TABLE files (path TEXT PRIMARY KEY, source_id TEXT, sha256 TEXT, content TEXT);
CREATE TABLE entities (name TEXT PRIMARY KEY, kind TEXT, aliases TEXT);
CREATE TABLE facts (id INTEGER PRIMARY KEY, subject TEXT, predicate TEXT, value TEXT,
                    source_id TEXT, path TEXT, line INTEGER, observed_at TEXT, how TEXT);
CREATE TABLE passages (id INTEGER PRIMARY KEY, doc TEXT, heading TEXT, body TEXT,
                       source_id TEXT, path TEXT, line INTEGER, observed_at TEXT, guard REAL);
CREATE TABLE findings (kind TEXT, rule TEXT, path TEXT, line INTEGER, score REAL, detail TEXT);
CREATE TABLE name_links (raw TEXT, entity TEXT, method TEXT, score REAL, source_id TEXT, path TEXT,
                         line INTEGER, role TEXT, label TEXT);
CREATE TABLE vectors (kind TEXT, ref INTEGER, vec BLOB);
CREATE INDEX facts_subject ON facts (subject, predicate);
"""

STOPWORDS = set(
    "a an and are be by do does for from how i if in is it its of on or the this to what "
    "when where which who why with goes go my me we our".split()
)


PACKAGE = Path(__file__).resolve().parent


class ManifestError(Exception):
    pass


class StoreError(Exception):
    pass


@dataclass
class Manifest:
    as_of: date | None  # None: judge staleness against today
    sources: list[Source]
    single_valued: frozenset[str]  # extra properties that can only have one true value


def _manifest_date(path: Path, key: str, value) -> date:
    """A date from sources.toml, written as 2026-01-31, "2026-01-31" or with a time."""
    if isinstance(value, datetime):
        return value.date()
    if isinstance(value, date):
        return value
    try:
        return date.fromisoformat(value)
    except (TypeError, ValueError):
        raise ManifestError(f"{path}: {key} = {value!r} is not a date; write it as 2026-01-31") from None


def load_manifest(data_dir: Path) -> Manifest:
    """Read sources.toml. Only id, path and collector are required for each source."""
    path = data_dir / "sources.toml"
    if not path.exists():
        raise ManifestError(f"{path} not found. Start a data folder with: python -m infra_kb init <folder>")
    try:
        manifest = tomllib.loads(path.read_text(encoding="utf-8"))
    except (tomllib.TOMLDecodeError, UnicodeDecodeError) as exc:
        raise ManifestError(f"{path}: {exc}") from None
    entries = manifest.get("source", [])
    if not isinstance(entries, list) or not all(isinstance(s, dict) for s in entries):
        raise ManifestError(f"{path}: write each source as its own [[source]] table")
    as_of = _manifest_date(path, "as_of", manifest["as_of"]) if "as_of" in manifest else None
    today = date.today()
    sources, seen = [], set()
    for i, s in enumerate(entries, start=1):
        missing = [k for k in ("id", "path", "collector") if not isinstance(s.get(k), str)]
        if missing:
            raise ManifestError(f"{path}: source {i} is missing {', '.join(missing)}")
        if s["id"] in seen:
            raise ManifestError(f"{path}: two sources have the id {s['id']!r}")
        seen.add(s["id"])
        if Path(s["path"]).anchor:
            raise ManifestError(f"{path}: source {s['id']!r}: path must be relative to the data folder, not {s['path']}")
        collected = _manifest_date(path, f"source {s['id']!r}: collected_at", s.get("collected_at", as_of or today))
        max_age = s.get("max_age_days", 365)
        if type(max_age) is not int:
            raise ManifestError(f"{path}: source {s['id']!r}: max_age_days = {max_age!r} is not a whole number")
        sources.append(Source(s["id"], s["path"], s["collector"], collected, max_age,
                              s.get("description", s["id"]), dict(s.get("options", {}))))
    if not sources:
        raise ManifestError(f"{path} lists no [[source]] entries")
    return Manifest(as_of, sources, frozenset(manifest.get("single_valued", [])))


def fingerprint(data_dir: Path) -> str:
    """A hash of everything a build reads: the folder, sources.toml, every source file, and
    infra-kb's own code.

    The CLI compares it with the stored one and rebuilds when anything changed, so pointing
    --data at another folder, editing a file or updating infra-kb never answers from an old store.
    """
    h = hashlib.sha256(f"{data_dir.resolve()}\0".encode())
    for code in sorted(PACKAGE.rglob("*.py")):
        h.update(code.read_bytes())
    manifest = data_dir / "sources.toml"
    if not manifest.exists():
        return ""
    h.update(manifest.read_bytes())
    try:
        sources = load_manifest(data_dir).sources
    except ManifestError:
        return h.hexdigest()
    for s in sources:
        for f in source_files(data_dir, s, must_exist=False):
            h.update(f"\0{f.relative_to(data_dir).as_posix()}\0".encode())
            h.update(f.read_bytes())
        for f, _why in unread_files(data_dir, s):  # listed by `check`, so a new one matters too
            h.update(f"\0unread {f.name}\0".encode())
    return h.hexdigest()


def stored_meta(db_path: Path) -> dict[str, str]:
    """The meta table of an existing store, or {} if it cannot be read."""
    try:
        conn = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            return dict(conn.execute("SELECT key, value FROM meta"))
        finally:
            conn.close()
    except sqlite3.Error:
        return {}


def _refuse_other_files(db_path: Path) -> None:
    """Building replaces the store file, so never do that to a file that is not a store."""
    if db_path.exists() and not (db_path.is_file() and (db_path.stat().st_size == 0 or "fts5" in stored_meta(db_path))):
        raise StoreError(f"{db_path} exists and is not an infra-kb store, so it was left alone. "
                         "Choose another --db, or remove it yourself.")


def _has_fts5(conn: sqlite3.Connection) -> bool:
    try:
        conn.execute("CREATE VIRTUAL TABLE temp.fts_probe USING fts5(x)")
        conn.execute("DROP TABLE temp.fts_probe")
        return True
    except sqlite3.OperationalError:
        return False


def build(data_dir: Path = DEFAULT_DATA, db_path: Path = DEFAULT_DB, ml=None) -> dict[str, int]:
    """Collect every source and write a fresh store. Returns counts for display.

    ml (an infra_kb.ml.ML) switches on the optional ML steps; None means standard library only.
    """
    _refuse_other_files(db_path)
    manifest = load_manifest(data_dir)
    sources = manifest.sources
    built_from = fingerprint(data_dir)  # taken first: a file edited during the build means a rebuild next time
    collected = collect_all(data_dir, sources, ml)
    merge_hosts(collected)
    resolve_subjects(collected, ml)
    find_mentions(collected, data_dir, sources, ml)

    db_path.parent.mkdir(parents=True, exist_ok=True)
    # Written beside the old store and swapped in when finished, so nobody opens half a store.
    new_path = db_path.with_name(f"{db_path.name}.{os.getpid()}.new")
    new_path.unlink(missing_ok=True)
    conn = sqlite3.connect(new_path)
    try:
        _write(conn, data_dir, manifest, collected, built_from, ml)
        conn.close()
        os.replace(new_path, db_path)
    finally:
        conn.close()
        new_path.unlink(missing_ok=True)
    return {"sources": len(sources), "entities": len(collected.entities),
            "facts": len(collected.facts), "passages": len(collected.passages)}


def _write(conn: sqlite3.Connection, data_dir: Path, manifest: Manifest, collected: Collected, built_from: str,
           ml) -> None:
    sources = manifest.sources
    with conn:
        conn.executescript(SCHEMA)
        fts = _has_fts5(conn)
        if fts:
            conn.execute("CREATE VIRTUAL TABLE search USING fts5(body, kind UNINDEXED, ref UNINDEXED)")
        else:
            conn.execute("CREATE TABLE search (body TEXT, kind TEXT, ref INTEGER)")
        conn.executemany("INSERT INTO meta VALUES (?, ?)", [
            ("as_of", manifest.as_of.isoformat() if manifest.as_of else ""), ("fts5", str(int(fts))),
            ("ml", ml.label if ml else ""), ("fingerprint", built_from),
            ("data_dir", str(data_dir.resolve())), ("single_valued", "|".join(sorted(manifest.single_valued)))])
        for s in sources:
            conn.execute("INSERT INTO sources VALUES (?, ?, ?, ?, ?, ?)",
                         (s.id, s.path, s.collector, s.collected_at.isoformat(), s.max_age_days, s.description))
        for path, (source_id, sha, text) in collected.texts.items():
            conn.execute("INSERT INTO files VALUES (?, ?, ?, ?)", (path, source_id, sha, text))
        for e in collected.entities.values():
            conn.execute("INSERT INTO entities VALUES (?, ?, ?)", (e.name, e.kind, "|".join(e.aliases)))
        rows = []  # (kind, ref, text) for every searchable row
        for f in collected.facts:
            cur = conn.execute("INSERT INTO facts VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?)",
                               (f.subject, f.predicate, f.value, f.source_id, f.path, f.line,
                                f.observed_at.isoformat(), f.how))
            if f.predicate != "mentions":  # which systems a runbook names is for checks, not for search
                rows.append(("fact", cur.lastrowid, f"{f.subject} {f.predicate.replace('_', ' ')} {f.value}"))
        guard_scores = [None] * len(collected.passages)
        if ml is not None and ml.has("guard"):
            from infra_kb.ml.guard import THRESHOLD as GUARD

            guard_scores = ml.model("guard").score([f"{p.heading}\n{p.body}" for p in collected.passages])
            for p, score in zip(collected.passages, guard_scores):
                if score >= GUARD:
                    collected.findings.append(Finding("injection", "guard", p.path, p.line, round(score, 2),
                                                      f'section "{p.heading}" of {p.doc}'))
        for p, score in zip(collected.passages, guard_scores):
            cur = conn.execute("INSERT INTO passages VALUES (NULL, ?, ?, ?, ?, ?, ?, ?, ?)",
                               (p.doc, p.heading, p.body, p.source_id, p.path, p.line, p.observed_at.isoformat(),
                                None if score is None else round(score, 2)))
            rows.append(("passage", cur.lastrowid, f"{p.doc}: {p.heading}\n{p.body}"))
        conn.executemany("INSERT INTO search VALUES (?, ?, ?)", [(text, kind, ref) for kind, ref, text in rows])
        conn.executemany("INSERT INTO findings VALUES (?, ?, ?, ?, ?, ?)",
                         [(f.kind, f.rule, f.path, f.line, f.score, f.detail) for f in collected.findings])
        for link in collected.links:
            conn.execute("INSERT INTO name_links VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
                         (link.raw, link.entity, link.method, link.score, link.source_id, link.path, link.line,
                          link.role, link.label))
        if ml is not None and ml.has("search"):
            from infra_kb.ml.embed import pack

            vectors = ml.model("search").encode([text for _kind, _ref, text in rows])
            conn.executemany("INSERT INTO vectors VALUES (?, ?, ?)",
                             [(kind, ref, pack(v)) for (kind, ref, _text), v in zip(rows, vectors)])


@dataclass
class Hit:
    kind: str  # fact or passage
    item: Fact | Passage
    score: float
    found_by: str = "keyword"  # keyword, meaning, or both
    rerank: float | None = None  # ML reranker score, None when not reranked


def _hit_text(hit: Hit) -> str:
    item = hit.item
    if hit.kind == "passage":
        return f"{item.doc}: {item.heading}\n{item.body}"
    return f"{item.subject} {item.predicate.replace('_', ' ')} {item.value}"


class KnowledgeBase:
    """Read-only view of a built store. Small enough to hold facts in memory."""

    def __init__(self, db_path: Path = DEFAULT_DB, ml=None):
        if not db_path.exists():
            raise FileNotFoundError(f"{db_path} does not exist. Run `python -m infra_kb build` first.")
        # check_same_thread=False lets the MCP server answer from a worker thread; access is read-only.
        self.conn = sqlite3.connect(db_path, check_same_thread=False)
        meta = dict(self.conn.execute("SELECT key, value FROM meta"))
        self.opened_on = date.today()
        self.as_of = date.fromisoformat(meta["as_of"]) if meta["as_of"] else self.opened_on
        self.fingerprint = meta.get("fingerprint", "")
        self.data_dir = Path(meta["data_dir"]) if meta.get("data_dir") else DEFAULT_DATA
        self.single_valued = SINGLE_VALUED | {p for p in meta.get("single_valued", "").split("|") if p}
        self.fts = meta["fts5"] == "1"
        self.ml_built = meta.get("ml", "")
        self.ml = ml
        self.sources = {
            r[0]: Source(r[0], r[1], r[2], date.fromisoformat(r[3]), r[4], r[5])
            for r in self.conn.execute("SELECT * FROM sources")
        }
        self.file_hashes = dict(self.conn.execute("SELECT path, sha256 FROM files"))
        self._file_lines = {p: c.split("\n") for p, c in self.conn.execute("SELECT path, content FROM files")}
        self.links = [NameLink(*r) for r in self.conn.execute("SELECT * FROM name_links")]
        self._vectors = None  # loaded on the first meaning search
        self.entities = {
            r[0]: Entity(r[0], r[1], tuple(a for a in r[2].split("|") if a))
            for r in self.conn.execute("SELECT * FROM entities")
        }
        self._facts_by_id = {r[0]: self._fact(r) for r in self.conn.execute("SELECT * FROM facts")}
        self.facts = list(self._facts_by_id.values())
        self._index: dict[tuple[str, str], list[Fact]] = defaultdict(list)
        for f in self.facts:
            self._index[(f.subject, f.predicate)].append(f)
        self._passages_by_id = {r[0]: self._passage(r) for r in self.conn.execute("SELECT * FROM passages")}
        self.passages = list(self._passages_by_id.values())
        self.findings = [Finding(*r) for r in self.conn.execute("SELECT * FROM findings")]

    def close(self) -> None:
        self.conn.close()

    def where(self, path: str) -> str:
        """A source file as a reader would type it: data/raw/x.csv for the demo, else relative to here."""
        full = self.data_dir / path
        try:
            return full.relative_to(Path.cwd()).as_posix()
        except ValueError:
            return full.as_posix()

    def resolve(self, facts: list[Fact]):
        """Resolve one (subject, predicate) group with this store's sources, date and single-valued set."""
        from infra_kb.checks import resolve

        return resolve(facts, self.sources, self.as_of, self.single_valued)

    def __enter__(self) -> "KnowledgeBase":
        return self

    def __exit__(self, *exc) -> None:
        self.close()

    @staticmethod
    def _fact(r) -> Fact:
        return Fact(r[1], r[2], r[3], r[4], r[5], r[6], date.fromisoformat(r[7]), r[8] or "")

    def line_text(self, path: str, line: int) -> str:
        lines = self._file_lines.get(path, [])
        return lines[line - 1] if 0 < line <= len(lines) else ""

    @property
    def meaning_search(self) -> bool:
        return self.ml is not None and self.ml.has("search") and "search" in self.ml_built.split(",")

    @staticmethod
    def _passage(r) -> Passage:
        return Passage(r[1], r[2], r[3], r[4], r[5], r[6], date.fromisoformat(r[7]), r[8])

    def kind(self, name: str) -> str:
        entity = self.entities.get(name)
        return entity.kind if entity else "unknown"

    def facts_for(self, subject: str, predicate: str | None = None) -> list[Fact]:
        if predicate is not None:
            return list(self._index.get((subject, predicate), []))
        return [f for f in self.facts if f.subject == subject]

    def linked_from(self, predicate: str, target: str) -> list[str]:
        """The systems with a link of this kind to target, in the order they were read."""
        return list(dict.fromkeys(f.subject for f in self.facts if f.predicate == predicate and f.value == target))

    def fact_groups(self) -> list[list[Fact]]:
        """All facts grouped by (subject, predicate), in a stable order."""
        return [self._index[key] for key in sorted(self._index)]

    def predicates_for(self, subject: str) -> list[str]:
        seen: list[str] = []
        for f in self.facts:
            if f.subject == subject and f.predicate not in seen:
                seen.append(f.predicate)
        return seen

    def search(self, text: str, limit: int = 5, kind: str | None = None, doc: str | None = None) -> list[Hit]:
        """Keyword search; with ML meaning search on, blended with a ranking by meaning."""
        keyword = self._keyword_ranking(text)
        found_by: dict[tuple[str, int], str] = {}
        if self.meaning_search:
            from infra_kb.ml.embed import DEPTH, rrf

            meaning = self._meaning_ranking(text)
            by_keyword = {key for key, _score in keyword[:DEPTH]}
            by_meaning = set(meaning[:DEPTH])
            for key in by_keyword | by_meaning:
                found_by[key] = "both" if key in by_keyword and key in by_meaning else (
                    "keyword" if key in by_keyword else "meaning")
            ranked = rrf([[key for key, _score in keyword], meaning])
        else:
            ranked = keyword
        reranking = self.ml is not None and self.ml.has("rerank")
        if reranking:
            from infra_kb.ml.rerank import DEPTH as RERANK_DEPTH, FLOOR
        hits = []
        for (k, ref), score in ranked:
            item = self._facts_by_id[ref] if k == "fact" else self._passages_by_id[ref]
            if kind and k != kind:
                continue
            if doc and (k != "passage" or item.doc != doc):
                continue
            hits.append(Hit(k, item, score, found_by.get((k, ref), "keyword")))
            if len(hits) >= (max(limit, RERANK_DEPTH) if reranking else limit):
                break
        if reranking and hits:
            scores = self.ml.model("rerank").score(text, [_hit_text(h) for h in hits])
            for hit, s in zip(hits, scores):
                hit.rerank = round(s, 2)
            # Results the reranker judges relevant go first, best first; the rest keep the blended order.
            place = {id(h): i for i, h in enumerate(hits)}
            hits.sort(key=lambda h: (0, -h.rerank) if h.rerank >= FLOOR else (1, place[id(h)]))
        return hits[:limit]

    def _keyword_ranking(self, text: str) -> list[tuple[tuple[str, int], float]]:
        terms = [t for t in re.findall(r"[a-z0-9]+", text.lower()) if t not in STOPWORDS and len(t) > 1]
        if not terms:
            return []
        if self.fts:
            query = " OR ".join(f'"{t}"' for t in terms)
            rows = self.conn.execute(
                "SELECT kind, ref, bm25(search) FROM search WHERE search MATCH ? ORDER BY bm25(search)", (query,)
            ).fetchall()
            return [((k, ref), -score) for k, ref, score in rows]
        scored = []
        for body, k, ref in self.conn.execute("SELECT body, kind, ref FROM search"):
            low = body.lower()
            score = sum(low.count(t) for t in terms)
            if score:
                scored.append(((k, ref), float(score)))
        scored.sort(key=lambda s: -s[1])
        return scored

    def _meaning_ranking(self, text: str) -> list[tuple[str, int]]:
        from infra_kb.ml.embed import cosine, unpack

        if self._vectors is None:
            self._vectors = [((k, ref), unpack(blob)) for k, ref, blob in self.conn.execute("SELECT * FROM vectors")]
        query = self.ml.model("search").encode([text])[0]
        scored = sorted(((cosine(query, vec), key) for key, vec in self._vectors), key=lambda s: -s[0])
        return [key for _score, key in scored]

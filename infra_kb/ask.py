"""Answer a plain-language question from the knowledge graph.

There is no language model here. The question is matched to entities and to a
few intents (dependencies, where it runs, who owns it, runbooks), the graph is
walked from there, and every line of the answer is built from facts that carry
their own file and line. That is what makes every sentence traceable.
"""

from __future__ import annotations

import csv
import re
from dataclasses import dataclass, field

from infra_kb.checks import Resolution, age_days, is_stale, mention_problems
from infra_kb.model import Fact, Passage

INTENT_WORDS = {
    "depends": ("depend", "dependency", "dependencies", "dependent", "upstream", "rely", "relies"),
    "location": ("where", "run", "host", "hostname", "server", "ip", "address", "os", "located", "live"),
    "owner": ("who", "whom", "whose", "own", "ownership", "page", "pager", "call", "escalat", "escalate",
              "escalation", "team", "contact", "on-call", "oncall"),
    "runbook": ("runbook", "how do", "how to", "fail", "failure", "failover", "down", "downtime", "outage", "restart",
                "recover", "recovery", "broken", "fix"),
    "backup": ("backup", "backed up", "back up"),
}
KIND_WORDS = {
    "database": ("database", "db", "postgres", "postgresql"),
    "cache": ("cache", "redis"),
}
HOST_DETAILS = ("ip_address", "os", "status")
DETAIL_WORDS = {"ip_address": ("ip", "address"), "os": ("os", "operating system", "ubuntu")}
TEAM_DETAILS = ("pager_rotation", "chat_channel")
CHECK_THRESHOLD = 0.5  # same as infra_kb.ml.grounding.THRESHOLD, kept here so the core never imports ML code
GUARD_THRESHOLD = 0.5  # same as infra_kb.ml.guard.THRESHOLD
LABELS = {
    "ip_address": "IP address", "os": "OS", "memory_mb": "memory (MB)", "cpus": "CPUs",
    "pager_rotation": "pager rotation", "chat_channel": "chat channel", "display_name": "name",
    "last_reviewed": "last reviewed", "last_backup": "last successful backup",
}
FLAG_NAMES = {
    "conflict": ("conflict", "conflicts"),
    "injection": ("section reads like instructions to an AI", "sections read like instructions to an AI"),
    "needs-review": ("needs review", "need review"),
    "retired-mention": ("runbook names a retired host", "runbooks name retired hosts"),
    "stale": ("stale item", "stale items"),
    "unknown-mention": ("runbook names an unlisted system", "runbooks name unlisted systems"),
}


@dataclass
class Line:
    text: str
    cites: list[int]
    notes: list[str] = field(default_factory=list)
    flags: list[str] = field(default_factory=list)  # keys of FLAG_NAMES
    claim: bool = True  # False for a pointer to a document section, which states nothing to check
    evidence: list[str] = field(default_factory=list)  # the cited source lines, for the ML answer check
    check: float | None = None  # ML answer check score (0-1), None when not checked

    def to_dict(self) -> dict:
        out = {"text": self.text, "cites": self.cites, "notes": self.notes, "flags": self.flags}
        if self.check is not None:
            out["check"] = self.check
        return out


@dataclass
class Answer:
    question: str
    matched: list[str]
    lines: list[Line]
    citations: list[dict]

    @property
    def flag_counts(self) -> dict[str, int]:
        counts: dict[str, int] = {}
        for line in self.lines:
            for flag in line.flags:
                counts[flag] = counts.get(flag, 0) + 1
        return counts

    def to_dict(self) -> dict:
        return {
            "question": self.question,
            "matched": self.matched,
            "lines": [line.to_dict() for line in self.lines],
            "citations": self.citations,
            "flags": self.flag_counts,
        }


def _has_word(text: str, word: str) -> bool:
    """Whether text has this whole word, with or without an ordinary ending: run, runs, running."""
    return re.search(rf"(?<![\w-]){re.escape(word)}(?:s|es|d|ed|er|ers|ing|ning)?(?![\w-])", text) is not None


def link_entities(kb, question: str) -> list[str]:
    """Find entities named in the question, by name or alias, longest names first."""
    q = question.lower()
    candidates = []
    for entity in kb.entities.values():
        if entity.kind in ("runbook", "unknown"):
            continue
        for label in (entity.name, *entity.aliases):
            label = label.lower()
            pattern = r"(?<![\w-])" + re.escape(label) + r"(?![\w-])"
            match = re.search(pattern, q)
            if match:
                candidates.append((match.start(), -len(label), entity.name, match.end()))
    found, taken = [], []
    for start, _neg_len, name, end in sorted(candidates):
        if name in found or any(s <= start < e for s, e in taken):
            continue
        found.append(name)
        taken.append((start, end))
    return found


_THE = r"(?:(?:the|our|a|host|server|service|system|database|cache|team)\s+)*"
REVERSE_WORDS = {  # what comes before a name when the question is about the systems that point at it
    "depends_on": r"(?:depend(?:s|ing|ent)?|rely|relies|relying)\s+(?:up)?on|(?:use|need)s?|"
                  r"(?:downstream|dependents?|blast\s+radius)\s+(?:of|from|for)",
    "runs_on": r"(?:run|runs|running|live|lives|hosted|deployed)\s+on",
    "owned_by": r"(?:owned|run|managed)\s+by",
}


def reverse_lookup(kb, question: str, starts: list[str]) -> tuple[str | None, list[str], str]:
    """Read "what depends on X?", "what runs on X?" and "what does X own?", which ask for the
    systems that point at X. Returns the link they follow, the names, and the rest of the question.
    "Does Y depend on X?" is about Y, so it is not one of these."""
    q = question.lower()
    if not starts:
        return None, [], q

    def label(name: str) -> str:
        names = (name, *kb.entities[name].aliases)
        return "(?:" + "|".join(re.escape(n.lower()) for n in sorted(names, key=len, reverse=True)) + r")(?![\w-])"

    lead = r"(?:\b(?:who|what|which)(?:\s+(?:else|all|\w+s))?\s+)?(?:\b(?:is|are|would|will)\s+)?"
    first = _THE + label(starts[0])
    patterns = [(predicate, rf"{lead}\b(?:{words})\s+{first}") for predicate, words in REVERSE_WORDS.items()]
    patterns.append(("owned_by", rf"{lead}\b(?:do|does)\s+{first}(?:\s+team)?\s+(?:own|manage)\b"))
    for predicate, pattern in patterns:
        match = re.search(pattern, q)
        if not match:
            continue
        names, end = [starts[0]], match.end()
        for name in starts[1:]:  # "what depends on X and Y"
            more = re.compile(rf"\s*(?:,|and|or)+\s*{_THE}{label(name)}").match(q, end)
            if not more:
                break
            names.append(name)
            end = more.end()
        return predicate, names, q[:match.start()] + " " + q[end:]
    if _has_word(q, "downstream"):
        return "depends_on", starts, q.replace("downstream", " ")
    return None, [], q


def detect(question: str) -> tuple[set[str], str | None, tuple[str, ...]]:
    """Return the intents, an optional kind filter, and which host details to show."""
    q = question.lower()
    intents = {intent for intent, words in INTENT_WORDS.items() if any(_has_word(q, w) for w in words)}
    kind = next((k for k, words in KIND_WORDS.items() if any(_has_word(q, w) for w in words)), None)
    details = tuple(p for p, words in DETAIL_WORDS.items() if any(_has_word(q, w) for w in words))
    return intents, kind, details or HOST_DETAILS


class _Builder:
    def __init__(self, kb):
        self.kb = kb
        self.lines: list[Line] = []
        self.citations: list[dict] = []
        self._cite_index: dict[tuple[str, int], int] = {}
        self._said: set[tuple] = set()

    def cite(self, item: Fact | Passage) -> int:
        key = (item.path, item.line)
        if key not in self._cite_index:
            source = self.kb.sources[item.source_id]
            self.citations.append({
                "n": len(self.citations) + 1,
                "file": self.kb.where(item.path),
                "line": item.line,
                "source": source.description,
                "observed_at": item.observed_at.isoformat(),
                "sha256": self.kb.file_hashes.get(item.path, "")[:12],
            })
            self._cite_index[key] = len(self.citations)
        return self._cite_index[key]

    def cites(self, items) -> list[int]:
        return sorted({self.cite(i) for i in items})

    def source_name(self, fact: Fact) -> str:
        source = self.kb.sources[fact.source_id]
        if fact.path != source.path:  # a file inside a folder source, such as one runbook
            return f"{fact.source_id} ({fact.path.rsplit('/', 1)[-1]})"
        return fact.source_id

    def evidence(self, fact: Fact) -> str:
        """The cited source line in a form a reader (or the ML answer check) can follow."""
        kb = self.kb
        raw = kb.line_text(fact.path, fact.line).strip()
        if fact.path.endswith(".csv"):
            header = next(csv.reader([kb.line_text(fact.path, 1)]))
            raw = ", ".join(f"{h}: {c}" for h, c in zip(header, next(csv.reader([raw]))))
        else:
            raw = raw.rstrip(",").replace('"', "").replace(" = ", ": ")
        source = kb.sources[fact.source_id].description
        if fact.predicate == "documented_by":
            return f"{source}: the runbook {fact.value} says {raw}"
        return f"{source}, record for {fact.subject}: {raw}"

    def notes_for(self, res: Resolution) -> tuple[list[str], list[str]]:
        kb, notes, flags = self.kb, [], []
        for how in dict.fromkeys(f.how for f in res.support if f.how):
            notes.append(f"MATCHED: {how}.")
        for value, group in res.dissent:
            names = ", ".join(sorted({self.source_name(f) for f in group}))
            refs = "".join(f"[{n}]" for n in self.cites(group))
            note = f"CONFLICT: {names} says {value} {refs}"
            if all(is_stale(f, kb.sources, kb.as_of) for f in group):
                note += f" but that is stale (last confirmed {max(f.observed_at for f in group)})"
            if res.predicate in ("owned_by", "depends_on", "runs_on") and kb.kind(value) == "unknown":
                note += f"; {value} does not exist in any other source"
            notes.append(note + ".")
        if res.dissent:
            flags.append("conflict")
            current = len({f.source_id for f in res.support if not is_stale(f, kb.sources, kb.as_of)})
            if res.tie:
                newer = max(f.observed_at for f in res.support) > max(
                    f.observed_at for _value, group in res.dissent for f in group)
                why = "it is the most recent" if newer else "it was read first; the other value is just as recent"
                sides = "both sides are current" if current else "neither side is current"
                notes.append(f"Kept {res.value} because {why}, but {sides}. A person should confirm which is right.")
                flags.append("needs-review")
            else:
                plural = "source backs" if current == 1 else "sources back"
                notes.append(f"Kept {res.value}: {current} current {plural} it.")
        if res.stale:
            newest = max(res.support, key=lambda f: f.observed_at)
            source = kb.sources[newest.source_id]
            notes.append(
                f"STALE: last confirmed {newest.observed_at}, {age_days(newest.observed_at, kb.as_of)} days before "
                f"{kb.as_of}; {self.source_name(newest)} is trusted for {source.max_age_days} days."
            )
            flags.append("stale")
        return notes, flags

    def say(self, subject: str, predicate: str, only: set[str] | None = None) -> list[Resolution]:
        """Add one line per resolved value of subject.predicate. Returns the resolutions."""
        kb = self.kb
        resolutions = kb.resolve(kb.facts_for(subject, predicate))
        if only is not None:
            resolutions = [r for r in resolutions if r.value in only]
        for res in resolutions:
            key = (subject, predicate, res.value)
            if key in self._said:
                continue
            self._said.add(key)
            cites = self.cites(res.support)  # number the kept value's sources first
            notes, flags = self.notes_for(res)
            if predicate == "documented_by":
                for problem in mention_problems(kb, res.value):
                    refs = "".join(f"[{n}]" for n in self.cites(problem.facts))
                    notes.append(f"{problem.kind.upper()}: {problem.text} {refs}.")
                    flags.append(f"{problem.kind}-mention")
            evidence = [self.evidence(f) for f in res.support]
            self.lines.append(Line(sentence(kb, subject, predicate, res.value), cites, notes, flags,
                                   evidence=evidence))
        return resolutions

    def passage(self, item: Passage) -> None:
        notes, flags, heading = [], [], f'"{item.heading}"'
        if item.guard is not None and item.guard >= GUARD_THRESHOLD:
            heading = "heading withheld"  # it is part of the flagged text, and agents read answers
            notes.append(f"UNSAFE: this section reads like instructions to an AI agent (guard {item.guard:.2f}). "
                         "Read it yourself before acting on it.")
            flags.append("injection")
        self.lines.append(Line(f'Most relevant section of {item.doc}: {heading}.', [self.cite(item)],
                               notes, flags, claim=False))


def sentence(kb, subject: str, predicate: str, value: str) -> str:
    if predicate == "depends_on":
        return f"{subject} depends on {value} ({kb.kind(value)})."
    if predicate == "runs_on":
        return f"{subject} runs on {value} ({kb.kind(value)})."
    if predicate == "owned_by":
        return f"{subject} is owned by team {value}."
    if predicate == "documented_by":
        return f"{subject} has a runbook: {value}."
    return f"{subject} {LABELS.get(predicate, predicate.replace('_', ' '))}: {value}."


def answer(kb, question: str) -> Answer:
    b = _Builder(kb)
    starts = link_entities(kb, question)
    predicate, targets, q = reverse_lookup(kb, question, starts)
    intents, kind, details = detect(q)

    if not starts:
        hits = kb.search(question, limit=3)
        for hit in sorted(hits, key=lambda h: h.kind != "passage"):  # document sections first
            if hit.kind == "passage":
                b.passage(hit.item)
            else:
                b.say(hit.item.subject, hit.item.predicate, only={hit.item.value})
        return Answer(question, [], b.lines, b.citations)

    if predicate:
        for target in targets:
            # What runs on a host needs it just as much as what depends on it.
            for link in ("depends_on", "runs_on") if predicate == "depends_on" else (predicate,):
                for name in kb.linked_from(link, target):
                    b.say(name, link, only={target})
        if not intents:
            return Answer(question, starts, b.lines, b.citations)

    # Focus: what the question is really about. "the payments-api database" means
    # the database that payments-api depends on, not payments-api itself.
    focus: list[str] = []
    for start in starts:
        if kind and kb.kind(start) != kind:
            wanted = [r.value for r in kb.resolve(kb.facts_for(start, "depends_on"))
                      if kb.kind(r.value) == kind]
            if wanted:
                b.say(start, "depends_on", only=set(wanted))
                focus.extend(wanted)
                continue
        focus.append(start)
    matched = list(dict.fromkeys(starts + focus))

    def named(name: str) -> list[str]:
        """Properties of name that the question names, such as "rack" or "firmware version"."""
        return [p for p in kb.predicates_for(name) if p not in ("mentions", "last_reviewed")
                and (_has_word(q, p.replace("_", " ")) or _has_word(q, LABELS.get(p, p).lower()))]

    if not intents:
        for name in focus:
            for prop in named(name) or kb.predicates_for(name):
                b.say(name, prop)
        return Answer(question, matched, b.lines, b.citations)

    for name in focus:
        for prop in named(name):
            b.say(name, prop)
        if "depends" in intents:
            b.say(name, "depends_on")
        if "location" in intents:
            if kb.kind(name) == "host":
                for prop in details:
                    b.say(name, prop)
            for res in b.say(name, "runs_on"):
                for prop in details:
                    b.say(res.value, prop)
        if "owner" in intents:
            for res in b.say(name, "owned_by"):
                for prop in TEAM_DETAILS:
                    b.say(res.value, prop)
        if "backup" in intents:
            hosts = [name] if kb.kind(name) == "host" else [
                r.value for r in kb.resolve(kb.facts_for(name, "runs_on"))]
            for host in hosts:
                b.say(host, "last_backup")
        if "runbook" in intents:
            for res in b.say(name, "documented_by"):
                hits = kb.search(question, limit=1, doc=res.value)
                if hits:
                    b.passage(hits[0].item)
    return Answer(question, matched, b.lines, b.citations)


def render(ans: Answer, as_of) -> str:
    out = [f"Question: {ans.question}"]
    if ans.matched:
        out.append(f"Matched:  {', '.join(ans.matched)}")
    else:
        out.append("Matched:  no known system; showing the closest search results.")
    out.append(f"As of:    {as_of}")
    out.append("")
    if not ans.lines:
        out.append("No facts found for this question.")
    for i, line in enumerate(ans.lines, start=1):
        refs = "".join(f"[{n}]" for n in line.cites)
        out.append(f"{i:>3}. {line.text} {refs}")
        for note in line.notes:
            out.append(f"       {note}")
        if line.check is not None:
            verdict = "its sources support it" if line.check >= CHECK_THRESHOLD else "its sources do NOT clearly support it"
            out.append(f"       CHECK: {line.check:.2f}, {verdict}.")
    out.append("")
    out.append("Sources")
    for c in ans.citations:
        out.append(f"  [{c['n']}] {c['file']}:{c['line']}  ({c['source']}, confirmed {c['observed_at']}, "
                   f"sha256 {c['sha256']})")
    counts = ans.flag_counts
    if counts:
        out.append("")
        out.append("Flags: " + ", ".join(f"{v} {FLAG_NAMES[k][v != 1]}" for k, v in sorted(counts.items())))
    checked = [line.check for line in ans.lines if line.check is not None]
    if checked:
        passed = sum(score >= CHECK_THRESHOLD for score in checked)
        out.append(f"Answer check (HHEM-2.1-Open): {passed} of {len(checked)} lines supported by their sources.")
    return "\n".join(out)

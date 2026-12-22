"""Command line: build, ask, search, check, graph, demo."""

from __future__ import annotations

import argparse
import json
import sys
from datetime import date
from pathlib import Path

from infra_kb import store
from infra_kb.ask import answer, render
from infra_kb.checks import age_days, all_findings, link_problems
from infra_kb.collectors import CollectorError, first_heading

EXAMPLE_QUESTION = "Where does the payments-api database run, and who do I page if it goes down?"


def _stale_store(args) -> str | None:
    """Why the store must be rebuilt before use, or None if it is up to date."""
    if args.rebuild:
        return None if not args.db.exists() else "asked"
    if not args.db.exists():
        return "new"
    meta = store.stored_meta(args.db)
    if meta.get("fingerprint") != store.fingerprint(args.data):
        return "changed"
    if args.ml is not None and meta.get("ml") != args.ml.label:  # built with other ML features
        return "ml"
    return None


def _open(args) -> store.KnowledgeBase:
    reason = _stale_store(args)
    if reason or args.rebuild:
        if reason == "changed":
            print(f"infra_kb: {args.data} or infra-kb changed since the last build; rebuilding", file=sys.stderr)
        store.build(args.data, args.db, args.ml)
    kb = store.KnowledgeBase(args.db, args.ml)
    if args.as_of:
        kb.as_of = date.today() if args.as_of == "today" else args.as_of
    return kb


def _refresh(args, kb: store.KnowledgeBase) -> store.KnowledgeBase:
    """For a long-running server: the same store while nothing changed, else a newly opened one."""
    if kb.fingerprint == store.fingerprint(args.data) and kb.opened_on == date.today():
        return kb
    kb.close()  # first, because Windows cannot replace an open file; opening it again is always safe
    kb.fingerprint = ""  # if the new data cannot be read, try again on the next call
    args.rebuild = False
    return _open(args)


def _as_of(text: str):
    if text == "today":  # kept as a word, so a server left running moves on to the next day
        return text
    try:
        return date.fromisoformat(text)
    except ValueError:
        raise argparse.ArgumentTypeError(f"{text!r} is not a date: use YYYY-MM-DD or 'today'") from None


def ask(kb, question: str):
    """Answer, then run the ML answer check when it is switched on."""
    ans = answer(kb, question)
    if kb.ml is not None and kb.ml.has("check"):
        from infra_kb.ml.grounding import check_answer

        check_answer(ans, kb.ml.model("check"))
    return ans


def cmd_build(args) -> int:
    counts = store.build(args.data, args.db, args.ml)
    print(f"Built {args.db}: " + ", ".join(f"{v} {k}" for k, v in counts.items()))
    return 0


def cmd_ask(args, kb) -> int:
    ans = ask(kb, args.question)
    print(json.dumps(ans.to_dict(), indent=2) if args.json else render(ans, kb.as_of))
    return 0


def cmd_search(args, kb) -> int:
    hits = kb.search(args.terms, limit=args.limit)
    if not hits:
        print("No matches.")
    for hit in hits:
        item = hit.item
        tags = ([hit.found_by] if kb.meaning_search else []) + (
            [f"rerank {hit.rerank:.1f}"] if hit.rerank is not None else [])
        tag = f"[{', '.join(tags)}] " if tags else ""
        if hit.kind == "passage":
            first = item.body.splitlines()[0]
            print(f"{tag}{kb.where(item.path)}:{item.line}  [{item.doc}] {item.heading}: {first}")
            if unsafe(item):
                print(f"    {unsafe_note(item)}")
        else:
            print(f"{tag}{kb.where(item.path)}:{item.line}  {item.subject} {item.predicate} = {item.value}")
    return 0


def unsafe(passage) -> bool:
    from infra_kb.ask import GUARD_THRESHOLD

    return passage.guard is not None and passage.guard >= GUARD_THRESHOLD


def unsafe_note(passage) -> str:
    return (f"UNSAFE: this section reads like instructions to an AI agent (guard {passage.guard:.2f}). "
            "Read it yourself before acting on it.")


def findings_dict(kb) -> dict:
    """Every finding as plain data, for --json and the MCP server."""
    conflicts, stale = all_findings(kb)

    def ref(f):
        return {"source": f.source_id, "file": kb.where(f.path), "line": f.line, "observed_at": f.observed_at.isoformat()}

    return {
        "as_of": kb.as_of.isoformat(),
        "conflicts": [{"subject": r.subject, "property": r.predicate, "kept": r.value, "needs_review": r.tie,
                       "kept_from": [ref(f) for f in r.support],
                       "set_aside": [{"value": v, "from": [ref(f) for f in g]} for v, g in r.dissent]}
                      for r in conflicts],
        "stale": [{"subject": r.subject, "property": r.predicate, "value": r.value,
                   "from": [ref(f) for f in r.support]} for r in stale],
        "link_problems": [{"kind": p.kind, "text": p.text, "from": [ref(f) for f in p.facts]}
                          for p in link_problems(kb)],
        "matched_names": [{"written": link.raw, "matched": link.entity, "method": link.method, "score": link.score,
                           "file": kb.where(link.path), "line": link.line}
                          for link in kb.links if link.entity and link.method != "exact"],
        "sensitive": [{"kind": f.kind, "found_by": f.rule, "file": kb.where(f.path), "line": f.line,
                       "score": f.score, "detail": f.detail} for f in kb.findings if f.kind != "skipped"],
        "skipped": [{"file": kb.where(f.path), "why": f.detail} for f in kb.findings if f.kind == "skipped"],
    }


def cmd_check(args, kb) -> int:
    conflicts, stale = all_findings(kb)
    problems = link_problems(kb)
    sensitive = [f for f in kb.findings if f.kind != "skipped"]
    flagged = bool(conflicts or stale or problems or sensitive)
    if args.json:
        print(json.dumps(findings_dict(kb), indent=2))
        return 1 if args.strict and flagged else 0
    print(f"As of {kb.as_of}: {len(conflicts)} conflicts, {len(stale)} stale values, "
          f"{len(problems)} name problems, {len(sensitive)} sensitive or unsafe items.\n")
    print("Conflicts")
    for res in conflicts:
        kept = ", ".join(f"{f.source_id} {kb.where(f.path)}:{f.line}" for f in res.support)
        print(f"  {res.subject} {res.predicate}: kept {res.value} ({kept})" + ("  NEEDS REVIEW" if res.tie else ""))
        for value, group in res.dissent:
            where = ", ".join(f"{f.source_id} {kb.where(f.path)}:{f.line}" for f in group)
            print(f"      set aside {value} ({where})")
    if not conflicts:
        print("  none")
    print("\nStale (no current source confirms these)")
    rows: dict[tuple, list[str]] = {}
    for res in stale:
        newest = max(res.support, key=lambda f: f.observed_at)
        key = (res.subject, newest.source_id, newest.observed_at, newest.path, newest.line)
        rows.setdefault(key, []).append(res.predicate)
    for (subject, source_id, observed, path, line), predicates in rows.items():
        limit = kb.sources[source_id].max_age_days
        print(f"  {subject}: {', '.join(predicates)}  last confirmed {observed} "
              f"({age_days(observed, kb.as_of)} days, {source_id} trusted {limit})  {kb.where(path)}:{line}")
    if not rows:
        print("  none")
    print("\nName problems (names that point nowhere, or at something retired)")
    for p in problems:
        where = ", ".join(f"{kb.where(f.path)}:{f.line}" for f in p.facts)
        print(f"  {p.kind.upper()}: {p.text}  {where}")
    if not problems:
        print("  none")
    print("\nSensitive or unsafe text (masked or flagged in the store; fix the source)")
    for f in sensitive:
        score = f", score {f.score:.2f}" if f.score is not None else ""
        detail = f", {f.detail}" if f.detail else ""
        print(f"  {f.kind.upper()}: {f.rule}{score}{detail}  {kb.where(f.path)}:{f.line}")
    if not sensitive:
        print("  none")
    skipped = [f for f in kb.findings if f.kind == "skipped"]
    if skipped:
        print("\nNot read")
        for f in skipped:
            print(f"  {kb.where(f.path)}: {f.detail}")
    matched = [link for link in kb.links if link.entity and link.method != "exact"]
    if matched:
        print("\nNames matched to a known system (check these if a match looks wrong)")
        for link in matched:
            score = f", score {link.score:g}" if link.score is not None else ""
            print(f'  "{link.raw}" -> {link.entity} by {link.method}{score}  {kb.where(link.path)}:{link.line}')
    return 1 if args.strict and flagged else 0


def cmd_graph(args, kb) -> int:
    from infra_kb.graph import neighborhood, to_mermaid

    if args.name not in kb.entities:
        print(f"Unknown entity {args.name!r}. Known: {', '.join(sorted(kb.entities))}", file=sys.stderr)
        return 2
    print(to_mermaid(kb, neighborhood(kb, args.name, args.depth)))
    return 0


def cmd_demo(args) -> int:
    counts = store.build(args.data, args.db, args.ml)
    with store.KnowledgeBase(args.db, args.ml) as kb:
        return _demo(args, kb, counts)


def _demo(args, kb, counts) -> int:
    print("== 1. Collect ==")
    shown = args.db.resolve()
    shown = shown.relative_to(store.REPO_ROOT).as_posix() if shown.is_relative_to(store.REPO_ROOT) else shown
    invented = "invented " if args.data.resolve() == store.DEFAULT_DATA.resolve() else ""
    print(f"Read {counts['sources']} {invented}sources into {shown}:")
    for s in kb.sources.values():
        print(f"  {s.id:<11} {s.description:<36} {kb.where(s.path)}")
    print(f"Result: {counts['entities']} entities, {counts['facts']} facts, {counts['passages']} searchable passages.")
    if kb.ml is not None:
        print(f"ML mode: {kb.ml.label}")
    print("\n== 2. Ask ==")
    print(render(ask(kb, EXAMPLE_QUESTION), kb.as_of))
    conflicts, stale = all_findings(kb)
    problems = link_problems(kb)
    ml = " --ml" if kb.ml is not None else ""
    print("\n== 3. Check the whole store ==")
    sensitive = [f for f in kb.findings if f.kind != "skipped"]
    print(f"{len(conflicts)} conflicts, {len(stale)} stale values, {len(problems)} name problems and "
          f"{len(sensitive)} sensitive or unsafe items. See them all with: python -m infra_kb{ml} check")
    print(f"\nTry your own: python -m infra_kb{ml} ask \"what does fraud-scorer depend on?\"")
    return 0


def cmd_ml(args) -> int:
    from infra_kb.ml import FEATURES, INSTALL_HINT, missing_packages

    print("Optional ML features (switch on with --ml, or --ml names,search for some):\n")
    for key, f in FEATURES.items():
        gone = missing_packages(key)
        state = "ready" if not gone else "not installed (" + ", ".join(gone) + ")"
        print(f"  {key:<9} {f.title:<20} {f.tool:<31} {f.licence:<11} {state}")
        print(f"            {f.link}")
    print(f"\nInstall: {INSTALL_HINT}. Models download once, on first use, and run on CPU.")
    return 0


def cmd_init(args) -> int:
    from infra_kb.scaffold import init

    try:
        written = init(args.folder, date.today().isoformat())
    except FileExistsError as exc:
        print(f"infra_kb: {exc}", file=sys.stderr)
        return 2
    print(f"Started a knowledge base in {args.folder}:")
    for path in written:
        print(f"  {path.as_posix()}")
    print("Next:")
    print(f"  1. Put your exports in {args.folder.as_posix()}/raw and list them in sources.toml")
    print(f"  2. python -m infra_kb --data {args.folder.as_posix()} check")
    print(f'  3. python -m infra_kb --data {args.folder.as_posix()} ask "who owns example-web-01?"')
    return 0


def cmd_import(args) -> int:
    """Convert documents to Markdown runbooks, once, so they can be read and edited."""
    import importlib.util

    from infra_kb import secrets
    from infra_kb.ml.docs import DocConverter

    if importlib.util.find_spec("markitdown") is None:
        print('infra_kb: import needs MarkItDown. Install it with: pip install -e ".[docs]"', file=sys.stderr)
        return 2
    targets: dict[Path, Path] = {}
    for source in args.files:  # check everything first, so a mistake converts nothing
        target = args.into / f"{source.stem}.md"
        problem = None
        if not source.is_file():
            problem = f"{source} not found"
        elif target in targets:
            problem = f"{targets[target]} and {source} would both be written to {target}; rename one"
        elif target.exists() and not args.force:
            problem = f"{target} exists; use --force to replace it"
        if problem:
            print(f"infra_kb: {problem}", file=sys.stderr)
            return 2
        targets[target] = source
    converter = DocConverter()
    args.into.mkdir(parents=True, exist_ok=True)
    for target, source in targets.items():
        try:
            converted = converter.convert(source)
        except Exception as exc:  # each file format has its own converter, with its own errors
            print(f"infra_kb: {source} could not be converted: {exc}", file=sys.stderr)
            return 2
        text, found = secrets.scan(converted)
        title = first_heading(text.split("\n")) or source.stem
        target.write_text(f"---\ntitle: {title}\nconverted_from: {source.name}\n---\n{text}", encoding="utf-8")
        masked = f" ({len(found)} secrets masked)" if found else ""
        print(f"{source} -> {target}{masked}")
    return 0


def cmd_mcp(args, kb) -> int:
    from infra_kb.mcp_server import create_server

    create_server(kb, lambda opened: _refresh(args, opened)).run("stdio")
    return 0


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="infra_kb", description=__doc__)
    parser.add_argument("--data", type=Path, default=store.DEFAULT_DATA, help="data directory (default: ./data)")
    parser.add_argument("--db", type=Path, help="store file (default: .kb/kb.sqlite in the repo for the demo, <data>/.kb/kb.sqlite for your own data; kb-ml.sqlite with --ml)")
    parser.add_argument("--ml", nargs="?", const="all", metavar="FEATURES",
                        help="switch on optional ML features: all (default) or a list such as names,search. "
                             "See: python -m infra_kb ml")
    parser.add_argument("--as-of", type=_as_of, help="date to judge staleness against: YYYY-MM-DD or 'today' "
                                        "(default: as_of in data/sources.toml)")
    parser.add_argument("--rebuild", action="store_true", help="rebuild the store before running")
    sub = parser.add_subparsers(dest="command", required=True)

    sub.add_parser("build", help="collect all sources into the store").set_defaults(func=cmd_build)
    p = sub.add_parser("ask", help="answer a question with traced sources")
    p.add_argument("question")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_ask)
    p = sub.add_parser("search", help="full-text search over facts and runbooks")
    p.add_argument("terms")
    p.add_argument("--limit", type=int, default=8)
    p.set_defaults(func=cmd_search)
    p = sub.add_parser("check", help="list every conflict, stale value and name problem")
    p.add_argument("--strict", action="store_true", help="exit 1 if anything is flagged (for CI)")
    p.add_argument("--json", action="store_true", help="machine-readable output")
    p.set_defaults(func=cmd_check)
    p = sub.add_parser("graph", help="print an entity's neighborhood as a Mermaid diagram")
    p.add_argument("name")
    p.add_argument("--depth", type=int, default=2)
    p.set_defaults(func=cmd_graph)
    sub.add_parser("demo", help="build, ask the example question, summarize flags").set_defaults(func=cmd_demo)
    sub.add_parser("ml", help="show which optional ML features are installed").set_defaults(func=cmd_ml)
    sub.add_parser("mcp", help="serve the knowledge base to AI agents over MCP (stdio)").set_defaults(func=cmd_mcp)
    p = sub.add_parser("import", help="convert PDF, Word, PowerPoint or web pages into Markdown runbooks")
    p.add_argument("files", type=Path, nargs="+")
    p.add_argument("--into", type=Path, required=True, help="folder to write the .md files to, such as data/raw/runbooks")
    p.add_argument("--force", action="store_true", help="replace .md files that already exist")
    p.set_defaults(func=cmd_import)
    p = sub.add_parser("init", help="start a data folder for your own knowledge base")
    p.add_argument("folder", type=Path)
    p.set_defaults(func=cmd_init)

    argv = list(sys.argv[1:] if argv is None else argv)
    if "--ml" in argv:
        # "--ml demo" means all features, then the demo command, not a feature called "demo".
        i = argv.index("--ml")
        if i + 1 < len(argv) and argv[i + 1] in sub.choices:
            argv.insert(i + 1, "all")
    args = parser.parse_args(argv)
    if args.func is cmd_ml:
        return cmd_ml(args)
    if args.func in (cmd_init, cmd_import):
        return args.func(args)
    if args.ml is not None:
        from infra_kb.ml import ML, MLUnavailable

        try:
            args.ml, warnings = ML.from_request(args.ml)
        except MLUnavailable as exc:
            print(f"infra_kb: {exc}", file=sys.stderr)
            return 2
        for warning in warnings:
            print(f"infra_kb: {warning}", file=sys.stderr)
    if args.db is None:
        args.db = default_db(args.data, args.ml is not None)
    try:
        if args.func in (cmd_build, cmd_demo):
            return args.func(args)
        with _open(args) as kb:
            return args.func(args, kb)
    except (store.ManifestError, store.StoreError, CollectorError, OSError) as exc:
        print(f"infra_kb: {exc}", file=sys.stderr)
        return 2


def default_db(data: Path, ml: bool) -> Path:
    """The demo keeps its store in ./.kb; your own data folder keeps its store in <folder>/.kb."""
    name = "kb-ml.sqlite" if ml else "kb.sqlite"
    if data.resolve() == store.DEFAULT_DATA.resolve():
        return store.REPO_ROOT / ".kb" / name
    return data / ".kb" / name

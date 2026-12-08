"""Building a knowledge base from your own data: init, column mapping, table_csv, rebuilds.

The second invented dataset in examples/larkspur-labs was written without infra-kb in
mind (its own headers, US dates, notes with no front matter), so these tests show the
own-data path works on files that were not shaped for it.
"""

import contextlib
import io
import shutil
import tempfile
import unittest
from pathlib import Path

from infra_kb import store
from infra_kb.checks import all_findings, link_problems
from infra_kb.cli import default_db, main
from infra_kb.collectors import CollectorError

LARKSPUR = store.REPO_ROOT / "examples" / "larkspur-labs"


def run(*argv) -> tuple[int, str, str]:
    out, err = io.StringIO(), io.StringIO()
    with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
        code = main(list(argv))
    return code, out.getvalue(), err.getvalue()


class LarkspurTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.db = Path(cls.tmp.name) / "larkspur.sqlite"
        store.build(LARKSPUR, cls.db)
        cls.kb = store.KnowledgeBase(cls.db)

    @classmethod
    def tearDownClass(cls):
        cls.kb.close()
        cls.tmp.cleanup()

    def test_every_fact_traces_to_the_line_that_says_it(self):
        for fact in self.kb.facts:
            lines = (LARKSPUR / fact.path).read_text(encoding="utf-8").splitlines()
            with self.subTest(fact=fact):
                if fact.predicate == "documented_by":
                    self.assertIn(fact.subject, lines[fact.line - 1])
                else:
                    self.assertIn(fact.value, lines[fact.line - 1])

    def test_mapped_columns_and_us_dates(self):
        ip = self.kb.facts_for("lab-db-01", "ip_address")[0]
        self.assertEqual((ip.value, ip.source_id, ip.observed_at.isoformat()), ("10.40.1.21", "servers", "2026-11-18"))
        self.assertEqual(self.kb.kind("lab-it"), "team")
        self.assertEqual(self.kb.facts_for("lab-it", "chat_channel")[0].value, "#lab-it")

    def test_table_csv_fields_edges_and_kinds(self):
        self.assertEqual(self.kb.kind("lab-sw-01"), "switch")
        self.assertEqual(self.kb.facts_for("lab-sw-01", "model")[0].value, "edge-48p")
        self.assertEqual(self.kb.facts_for("lab-sw-01", "owned_by")[0].value, "lab-it")
        # switch_audit keeps only the column it maps; "ports up" is left out.
        self.assertFalse(self.kb.facts_for("lab-sw-01", "ports_up"))

    def test_findings(self):
        conflicts, stale = all_findings(self.kb)
        self.assertEqual([(r.subject, r.predicate, r.value) for r in conflicts], [("lab-sw-02", "firmware", "7.2.1")])
        self.assertEqual({r.subject for r in stale}, {"lab-fw-01", "lab-seq-02"})
        problems = {(p.kind, p.text) for p in link_problems(self.kb)}
        self.assertIn(("retired", "sequencer-storage-full mentions lab-seq-02, which servers says is retired"), problems)
        self.assertIn(("unmatched", 'patching lists "lab-seq-1", which matches no known host'), problems)

    def test_patch_report_rows_are_matched_not_defined(self):
        fact = self.kb.facts_for("lab-web-01", "last_patched")[0]
        self.assertIn("short name", fact.how)
        self.assertEqual(self.kb.facts_for("lab-db-01", "last_patched")[0].how, 'patching writes "LAB-DB-01"; matched by exact')

    def test_notes_without_front_matter(self):
        self.assertEqual(self.kb.kind("sequencer-storage-full"), "runbook")
        self.assertIn("Sequencer storage is full", self.kb.entities["sequencer-storage-full"].aliases)
        self.assertFalse(self.kb.facts_for("sequencer-storage-full", "last_reviewed"))  # nothing claimed

    def test_ask_names_a_custom_property(self):
        code, out, _ = run("--data", str(LARKSPUR), "--db", str(self.db), "ask", "what firmware is lab-sw-02 on?")
        self.assertEqual(code, 0)
        self.assertIn("  1. lab-sw-02 firmware: 7.2.1. [1]", out)
        self.assertIn("CONFLICT: network says 7.1.4 [2].", out)
        self.assertIn("examples/larkspur-labs/raw/switch_audit.csv:3", out)


class ReadmeLarkspurTests(unittest.TestCase):
    def test_readme_shows_real_output(self):
        readme = (store.REPO_ROOT / "README.md").read_text(encoding="utf-8")
        block = readme.split("$ python3 -m infra_kb --data examples/larkspur-labs check\n", 1)[1].split("```", 1)[0]
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp:
            _code, out, _err = run("--data", str(LARKSPUR), "--db", str(Path(tmp) / "kb.sqlite"), "check")
        lines = out.splitlines()
        for want in block.strip("\n").splitlines():
            if want.strip() in ("", "..."):
                continue
            with self.subTest(line=want):
                if want.endswith("  ..."):
                    self.assertTrue(any(line.startswith(want[:-5]) for line in lines), want)
                else:
                    self.assertIn(want, lines)


class InitTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.folder = Path(self.tmp.name) / "mykb"

    def tearDown(self):
        self.tmp.cleanup()

    def test_init_then_ask(self):
        code, out, _ = run("init", str(self.folder))
        self.assertEqual(code, 0)
        self.assertTrue((self.folder / "sources.toml").exists())
        code, out, _ = run("--data", str(self.folder), "ask", "who owns example-web-01?")
        self.assertEqual(code, 0)
        self.assertIn("example-web-01 is owned by team example-team.", out)
        self.assertIn("raw/inventory.csv:2", out)
        self.assertTrue((self.folder / ".kb" / "kb.sqlite").exists())  # the store lives with the data
        code, out, _ = run("--data", str(self.folder), "check", "--strict")
        self.assertEqual(code, 0, out)

    def test_init_refuses_a_folder_with_files(self):
        self.folder.mkdir()
        (self.folder / "keep.txt").write_text("mine")
        code, _out, err = run("init", str(self.folder))
        self.assertEqual(code, 2)
        self.assertIn("not empty", err)


class RebuildTests(unittest.TestCase):
    """The store must never answer from data it was not built from."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.data = Path(self.tmp.name) / "lab"
        shutil.copytree(LARKSPUR, self.data, ignore=shutil.ignore_patterns(".kb"))
        self.db = str(Path(self.tmp.name) / "kb.sqlite")

    def tearDown(self):
        self.tmp.cleanup()

    def ask(self, data, question="what is the IP address of lab-web-01?"):
        return run("--data", str(data), "--db", self.db, "ask", question)

    def test_editing_a_file_rebuilds(self):
        self.assertIn("10.40.1.11", self.ask(self.data)[1])
        servers = self.data / "raw" / "servers.csv"
        servers.write_text(servers.read_text().replace("10.40.1.11", "10.40.1.99"))
        _code, out, err = self.ask(self.data)
        self.assertIn("10.40.1.99", out)
        self.assertIn("rebuilding", err)

    def test_pointing_the_same_store_at_another_folder_rebuilds(self):
        self.assertIn("lab-web-01", self.ask(self.data)[1])
        _code, out, _err = self.ask(store.DEFAULT_DATA, "who owns payments-api?")
        self.assertIn("payments-api is owned by team", out)

    def test_each_folder_gets_its_own_store_by_default(self):
        self.assertEqual(default_db(self.data, False), self.data / ".kb" / "kb.sqlite")
        self.assertEqual(default_db(store.DEFAULT_DATA, True), store.REPO_ROOT / ".kb" / "kb-ml.sqlite")


class HelpfulErrorTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        self.data = Path(self.tmp.name)
        (self.data / "hosts.csv").write_text("Server,IP\nweb-01,10.0.0.1\n")

    def tearDown(self):
        self.tmp.cleanup()

    def manifest(self, text):
        (self.data / "sources.toml").write_text(text)
        return run("--data", str(self.data), "check")

    def test_missing_manifest(self):
        code, _out, err = run("--data", str(self.data), "check")
        self.assertEqual(code, 2)
        self.assertIn("python -m infra_kb init", err)

    def test_unmapped_column_names_the_fix(self):
        code, _out, err = self.manifest('[[source]]\nid = "h"\npath = "hosts.csv"\ncollector = "cmdb_csv"\n')
        self.assertEqual(code, 2)
        self.assertIn("missing column 'hostname'", err)
        self.assertIn("[source.options.columns]", err)

    def test_bad_edge(self):
        code, _out, err = self.manifest('[[source]]\nid = "h"\npath = "hosts.csv"\ncollector = "table_csv"\n'
                                        '[source.options]\nsubject = "Server"\nedges = { IP = "talks_to" }\n')
        self.assertEqual(code, 2)
        self.assertIn("talks_to is not one of", err)

    def test_missing_file(self):
        with self.assertRaises(CollectorError):
            (self.data / "sources.toml").write_text('[[source]]\nid = "x"\npath = "nope.csv"\ncollector = "table_csv"\n')
            store.build(self.data, self.data / "kb.sqlite")


if __name__ == "__main__":
    unittest.main()

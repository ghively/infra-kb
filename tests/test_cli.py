import contextlib
import io
import json
import tempfile
import unittest
from pathlib import Path
from unittest import mock

from infra_kb import store
from infra_kb.cli import main
from infra_kb.graph import EDGE_ORDER
from infra_kb.model import EDGE_PREDICATES


def run(*argv) -> tuple[int, str]:
    out = io.StringIO()
    with contextlib.redirect_stdout(out):
        code = main(list(argv))
    return code, out.getvalue()


class CliTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        cls.db = str(Path(cls.tmp.name) / "kb.sqlite")

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_demo(self):
        code, out = run("--db", self.db, "demo")
        self.assertEqual(code, 0)
        self.assertIn("CONFLICT", out)
        self.assertIn("STALE", out)
        self.assertIn("data/raw/catalog/services.toml:8", out)

    def test_bare_ml_flag_before_a_command(self):
        # "--ml ml" must run the ml command with all features, not ask for a feature named "ml".
        code, out = run("--ml", "ml")
        self.assertEqual(code, 0)
        self.assertIn("Optional ML features", out)

    def test_ask_json(self):
        code, out = run("--db", self.db, "ask", "who owns pg-payments?", "--json")
        self.assertEqual(code, 0)
        data = json.loads(out)
        self.assertEqual(data["lines"][0]["text"], "pg-payments is owned by team data-platform.")

    def test_check_strict_fails_when_flags_exist(self):
        self.assertEqual(run("--db", self.db, "check")[0], 0)
        self.assertEqual(run("--db", self.db, "check", "--strict")[0], 1)

    def test_as_of_changes_staleness(self):
        _, early = run("--db", self.db, "--as-of", "2026-05-01", "check")
        self.assertNotIn("db-prod-02: environment", early)

    def test_graph_mermaid(self):
        code, out = run("--db", self.db, "graph", "pg-payments")
        self.assertEqual(code, 0)
        self.assertTrue(out.startswith("flowchart LR"))
        self.assertIn("conflict, set aside", out)

    def test_search(self):
        _, out = run("--db", self.db, "search", "flush sessions")
        self.assertIn("redis-sessions-flush", out)

    def test_search_works_without_fts5(self):
        with tempfile.TemporaryDirectory(ignore_cleanup_errors=True) as tmp, mock.patch.object(store, "_has_fts5", return_value=False):
            db = Path(tmp) / "kb.sqlite"
            store.build(store.DEFAULT_DATA, db)
            kb = store.KnowledgeBase(db)
            self.assertFalse(kb.fts)
            self.assertTrue(kb.search("flush sessions"))
            kb.conn.close()

    def test_edge_order_covers_every_edge_predicate(self):
        self.assertEqual(set(EDGE_ORDER), EDGE_PREDICATES)


if __name__ == "__main__":
    unittest.main()

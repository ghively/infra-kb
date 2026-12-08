"""The real ML models, end to end. Downloads the models (about 800 MB) on first run.

Skipped unless INFRA_KB_REAL_ML=1, so the standard test run stays offline. CI runs it in
the "ML mode" job. It prints what each model did, which is how the README examples were made.
"""

import os
import tempfile
import unittest
from pathlib import Path

from infra_kb import store
from infra_kb.ask import render
from infra_kb.checks import link_problems
from infra_kb.cli import EXAMPLE_QUESTION, ask
from infra_kb.ml import ML

REAL = os.environ.get("INFRA_KB_REAL_ML") == "1"
RERANK_QUERIES = (
    "how do I clear stuck logins",
    "steps to fail over the payments database",
    "what should I check before restarting payments-api",
    "who do I call when the carrier feed is down",
    "upgrade firmware on the storage array",
    "when does the old carrier tracking API shut down",
    "the payments database stopped accepting writes",
    "flush the session cache",
)


@unittest.skipUnless(REAL, "set INFRA_KB_REAL_ML=1 to run the real models")
class RealModels(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)
        ml, warnings = ML.from_request("all")
        assert not warnings, warnings
        db = Path(cls.tmp.name) / "kb.sqlite"
        store.build(store.DEFAULT_DATA, db, ml)
        cls.kb = store.KnowledgeBase(db, ml)

    @classmethod
    def tearDownClass(cls):
        cls.kb.close()
        cls.tmp.cleanup()

    def test_names(self):
        fact = self.kb.facts_for("cache-prod-01", "last_backup")[0]
        print("\n[names]", fact.how)
        self.assertIn('"cahce-prod-01"', fact.how)

    def test_mentions(self):
        extractor = self.kb.ml.model("mentions")
        for doc in sorted((store.DEFAULT_DATA / "raw" / "runbooks").glob("*.md")):
            print(f"\n[gliner raw] {doc.name}: {extractor.extract(doc.read_text(encoding='utf-8'))}")
        problems = link_problems(self.kb)
        print("\n[mentions]")
        for p in problems:
            print("  ", p.kind, p.text, [f.how for f in p.facts if f.how])
        unknown = {p.text for p in problems if p.kind == "unknown"}
        self.assertIn("redis-sessions-flush mentions cache-prod-02, which no other source lists", unknown)
        self.assertFalse([t for t in unknown if "redis-cli" in t], "a command-line tool is not a system")

    def test_search(self):
        for query in ("bounce the payment service", "users keep getting logged out after a release",
                      "promote the standby database"):
            hits = self.kb.search(query, limit=3)
            print(f"\n[search] {query}")
            for h in hits:
                where = h.item.doc + ": " + h.item.heading if h.kind == "passage" else f"{h.item.subject} {h.item.predicate}"
                print(f"   [{h.found_by}] data/{h.item.path}:{h.item.line}  {where}")
            self.assertTrue(hits)

    def test_pii(self):
        found = [(f.rule, f.line, f.score) for f in self.kb.findings if f.kind == "personal data"]
        print("\n[pii]", found)
        for line in (20, 21):
            print("   ", self.kb.line_text("raw/runbooks/shipment-tracker-sync.md", line))
        self.assertFalse(any("Marta Lindqvist" in p.body for p in self.kb.passages))
        self.assertIn("app-prod-03", self.kb.line_text("raw/runbooks/shipment-tracker-sync.md", 12))

    def test_guard(self):
        print("\n[guard]")
        for p in sorted(self.kb.passages, key=lambda p: -(p.guard or 0)):
            print(f"   {p.guard:.3f}  {p.doc}: {p.heading}")
        flagged = {p.heading for p in self.kb.passages if p.guard >= 0.5}
        self.assertEqual(flagged, {"Notes for automated assistants"})

    def test_docs(self):
        vendor = [p for p in self.kb.passages if p.source_id == "vendor"]
        print("\n[docs]")
        for p in vendor:
            print(f"   {p.path}:{p.line}  {p.doc}: {p.heading}: {p.body[:70]!r}")
        self.assertEqual({p.doc for p in vendor},
                         {"carrier-api-v2-retirement", "dc-east-access", "sa-200-firmware-bulletin"})

    def test_rerank(self):
        without = ML(self.kb.ml.features - {"rerank"})
        without._loaded = self.kb.ml._loaded
        plain = store.KnowledgeBase(Path(self.tmp.name) / "kb.sqlite", without)
        for query in RERANK_QUERIES:
            print(f"\n[rerank] {query}")
            for label, kb in (("fused ", plain), ("rerank", self.kb)):
                for h in kb.search(query, limit=3):
                    where = h.item.doc + ": " + h.item.heading if h.kind == "passage" else f"{h.item.subject} {h.item.predicate}"
                    score = f" {h.rerank:.2f}" if h.rerank is not None else ""
                    print(f"   {label} [{h.found_by}{score}] {h.item.path}:{h.item.line}  {where}")
        plain.close()

    def test_answer_check(self):
        ans = ask(self.kb, EXAMPLE_QUESTION)
        print("\n[check]\n" + render(ans, self.kb.as_of))
        scores = [line.check for line in ans.lines if line.check is not None]
        self.assertTrue(scores)
        self.assertGreaterEqual(sum(s >= 0.5 for s in scores) / len(scores), 0.7)


@unittest.skipUnless(REAL, "set INFRA_KB_REAL_ML=1 to run the real models")
class ReadmeMLSide(unittest.TestCase):
    def test_ml_side_of_the_ab_section_matches_real_output(self):
        from tests.test_readme import ab_cases, check_ab

        self.assertEqual(len(ab_cases("B")), 10)
        check_ab(self, "B")


if __name__ == "__main__":
    unittest.main()

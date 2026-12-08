"""ML mode logic, tested with small fakes (tests/fakes.py). No downloads, no extra packages,
except the name-matching tests, which need rapidfuzz and are skipped without it."""

import tempfile
import unittest
from pathlib import Path

from infra_kb import store
from infra_kb.ask import render
from infra_kb.checks import link_problems
from infra_kb.cli import EXAMPLE_QUESTION, ask
from infra_kb.ml import ML, MLUnavailable
from infra_kb.ml.embed import cosine, pack, rrf, unpack
from infra_kb.ml.mentions import parse
from tests.fakes import fake_ml, has_rapidfuzz

_TMP = tempfile.TemporaryDirectory(ignore_cleanup_errors=True)


def build_kb(ml: ML, name: str) -> store.KnowledgeBase:
    db = Path(_TMP.name) / f"{name}.sqlite"
    store.build(store.DEFAULT_DATA, db, ml)
    return store.KnowledgeBase(db, ml)


class Helpers(unittest.TestCase):
    def test_vectors_round_trip(self):
        self.assertEqual(unpack(pack([0.5, -1.0, 2.0])), [0.5, -1.0, 2.0])

    def test_cosine(self):
        self.assertAlmostEqual(cosine([1, 0], [1, 0]), 1.0)
        self.assertAlmostEqual(cosine([1, 0], [0, 1]), 0.0)
        self.assertEqual(cosine([0, 0], [1, 1]), 0.0)

    def test_rrf_rewards_agreement(self):
        fused = [key for key, _ in rrf([["a", "b", "c"], ["b", "c", "a"]])]
        self.assertEqual(fused[0], "b")

    def test_gliner_output_with_and_without_confidence(self):
        self.assertEqual(parse({"entities": {"host": [{"text": "db-1", "confidence": 0.9}], "team": ["ops"]}}),
                         [("db-1", "host", 0.9), ("ops", "team", 1.0)])

    def test_unknown_feature_is_an_error(self):
        with self.assertRaises(MLUnavailable):
            ML.from_request("names,telepathy")


@unittest.skipUnless(has_rapidfuzz(), "rapidfuzz not installed")
class NameMatching(unittest.TestCase):
    def setUp(self):
        from infra_kb.ml.names import SpellingMatcher

        self.match = SpellingMatcher().match
        self.hosts = ["db-prod-01", "db-prod-02", "db-prod-03", "cache-prod-01", "app-prod-01"]

    def test_spelling_slip_matches(self):
        self.assertEqual(self.match("cahce-prod-01", self.hosts)[0], "cache-prod-01")

    def test_missing_separator_matches(self):
        self.assertEqual(self.match("app-prod01", self.hosts), ("app-prod-01", 100.0))

    def test_different_number_never_matches(self):
        self.assertIsNone(self.match("db-prod-04", self.hosts))

    def test_ambiguous_match_is_refused(self):
        # "dbc" is as close to "db" as to "dc", so neither is picked.
        self.assertIsNone(self.match("dbc-prod-01", ["db-prod-01", "dc-prod-01"]))

    def test_store_reports_only_the_real_leftover(self):
        kb = build_kb(ML(frozenset({"names"})), "names")
        unmatched = [p.text for p in link_problems(kb) if p.kind == "unmatched"]
        self.assertEqual(unmatched, ['backups lists "db-prod-04", which matches no known host'])
        fact = kb.facts_for("cache-prod-01", "last_backup")[0]
        self.assertIn("matched by spelling, score 88.9", fact.how)
        kb.close()


class MeaningSearch(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = build_kb(fake_ml("search"), "search")

    @classmethod
    def tearDownClass(cls):
        cls.kb.close()

    def test_finds_by_meaning_when_no_keyword_matches(self):
        self.assertEqual(self.kb._keyword_ranking("bounce reboot"), [])
        hits = self.kb.search("bounce reboot", kind="passage")
        self.assertTrue(hits)
        self.assertEqual(hits[0].found_by, "meaning")
        self.assertEqual(hits[0].item.doc, "payments-api-restart")

    def test_keyword_hits_still_count(self):
        hits = self.kb.search("flush sessions", kind="passage")
        self.assertEqual(hits[0].item.doc, "redis-sessions-flush")
        self.assertIn(hits[0].found_by, ("keyword", "both"))

    def test_store_without_vectors_falls_back_to_keywords(self):
        kb = build_kb(fake_ml("check"), "novectors")
        kb.ml = fake_ml("search")
        self.assertFalse(kb.meaning_search)
        self.assertEqual(kb.search("bounce reboot"), [])
        kb.close()


class RunbookReading(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = build_kb(fake_ml("mentions"), "mentions")

    @classmethod
    def tearDownClass(cls):
        cls.kb.close()

    def test_model_finds_a_host_no_source_lists(self):
        problems = {p.text: p for p in link_problems(self.kb) if p.kind == "unknown"}
        self.assertIn("redis-sessions-flush mentions cache-prod-02, which no other source lists", problems)
        fact = problems["redis-sessions-flush mentions cache-prod-02, which no other source lists"].facts[0]
        line = (store.DEFAULT_DATA / fact.path).read_text(encoding="utf-8").splitlines()[fact.line - 1]
        self.assertIn("cache-prod-02", line)
        self.assertEqual(fact.how, "found by gliner as a server (0.91)")

    def test_plain_words_and_repeats_are_ignored(self):
        mentioned = [f.value for f in self.kb.facts if f.predicate == "mentions"]
        self.assertNotIn("primary", mentioned)
        self.assertNotIn("redis-cli", mentioned)  # labelled a command, so not a system
        self.assertEqual(mentioned.count("cache-prod-01"), 1)

    def test_runbook_line_in_an_answer_carries_the_flag(self):
        ans = ask(self.kb, "how do I flush the session cache?")
        flags = [flag for line in ans.lines for flag in line.flags]
        self.assertIn("unknown-mention", flags)


class AnswerCheck(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.kb = build_kb(fake_ml("check"), "check")
        cls.ans = ask(cls.kb, EXAMPLE_QUESTION)
        cls.judge = cls.kb.ml.model("check")

    @classmethod
    def tearDownClass(cls):
        cls.kb.close()

    def test_every_claim_is_checked_and_pointers_are_not(self):
        for line in self.ans.lines:
            with self.subTest(line=line.text):
                if line.claim:
                    self.assertIsNotNone(line.check)
                else:
                    self.assertIsNone(line.check)

    def test_premise_is_the_cited_source_text(self):
        premises = {claim: premise for premise, claim in self.judge.pairs}
        premise = premises["db-prod-02 IP address: 10.20.1.51."]
        self.assertIn("10.20.1.51", premise)
        self.assertIn("Internal DNS zone file", premise)
        # CSV rows are given with their column names so the row reads as a sentence.
        self.assertIn("ip_address: 10.20.1.16", premises["db-prod-03 IP address: 10.20.1.16."])
        # The kind in brackets comes from another source, so it is not part of the claim.
        self.assertIn("pg-payments runs on db-prod-02.", premises)

    def test_render_shows_scores_and_a_summary(self):
        text = render(self.ans, self.kb.as_of)
        self.assertIn("CHECK: 0.90, its sources support it.", text)
        self.assertIn("CHECK: 0.20, its sources do NOT clearly support it.", text)
        self.assertRegex(text, r"Answer check \(HHEM-2.1-Open\): \d+ of \d+ lines supported by their sources.")

    def test_json_includes_check_scores(self):
        lines = self.ans.to_dict()["lines"]
        self.assertTrue(all("check" in line for line in lines if line["text"].startswith("db-prod-02")))
        self.assertNotIn("evidence", lines[0])

    def test_check_never_changes_the_answer(self):
        from infra_kb.ask import answer

        plain = answer(self.kb, EXAMPLE_QUESTION)
        self.assertEqual([(l.text, l.notes) for l in self.ans.lines], [(l.text, l.notes) for l in plain.lines])


if __name__ == "__main__":
    unittest.main()

import unittest

from infra_kb.ask import answer, link_entities, render
from infra_kb.cli import EXAMPLE_QUESTION
from infra_kb.store import DEFAULT_DATA
from tests.helpers import kb


class AskTests(unittest.TestCase):
    def setUp(self):
        self.kb = kb()

    def test_example_question(self):
        ans = answer(self.kb, EXAMPLE_QUESTION)
        text = "\n".join(line.text for line in ans.lines)
        self.assertIn("payments-api depends on pg-payments", text)
        self.assertIn("pg-payments runs on db-prod-02", text)
        self.assertIn("db-prod-02 IP address: 10.20.1.51", text)
        self.assertIn("owned by team data-platform", text)
        self.assertIn("dp-primary", text)
        self.assertIn("pg-payments has a runbook: pg-payments-failover", text)
        self.assertEqual(ans.flag_counts.get("conflict"), 3)
        self.assertEqual(ans.flag_counts.get("stale"), 2)
        self.assertEqual(ans.flag_counts.get("retired-mention"), 1)

    def test_every_line_has_a_citation_that_resolves(self):
        ans = answer(self.kb, EXAMPLE_QUESTION)
        numbers = {c["n"] for c in ans.citations}
        for line in ans.lines:
            self.assertTrue(line.cites, line.text)
            self.assertTrue(set(line.cites) <= numbers)
        for c in ans.citations:
            path = DEFAULT_DATA / c["file"].removeprefix("data/")
            self.assertTrue(path.exists())
            self.assertLessEqual(c["line"], len(path.read_text(encoding="utf-8").splitlines()))

    def test_conflict_names_the_losing_source(self):
        ans = answer(self.kb, EXAMPLE_QUESTION)
        notes = "\n".join(n for line in ans.lines for n in line.notes)
        self.assertIn("cmdb says 10.20.1.15", notes)
        self.assertIn("says dba-team", notes)
        self.assertIn("dba-team does not exist in any other source", notes)

    def test_aliases_link(self):
        self.assertEqual(link_entities(self.kb, "who owns the session cache?"), ["redis-sessions"])
        self.assertEqual(link_entities(self.kb, "restart the payments api"), ["payments-api"])

    def test_hyphenated_names_do_not_match_inside_each_other(self):
        self.assertEqual(link_entities(self.kb, "tell me about payments-api"), ["payments-api"])

    def test_detail_question_stays_narrow(self):
        ans = answer(self.kb, "what is the IP of db-prod-02")
        self.assertEqual(len(ans.lines), 1)

    def test_unknown_question_falls_back_to_search(self):
        ans = answer(self.kb, "failover steps")
        self.assertEqual(ans.matched, [])
        self.assertIn("pg-payments-failover", "\n".join(line.text for line in ans.lines))

    def test_backup_question_shows_how_the_name_was_matched(self):
        ans = answer(self.kb, "when was db-prod-02 last backed up?")
        self.assertEqual(ans.lines[0].text, "db-prod-02 last successful backup: 2026-11-29.")
        self.assertIn("matched by short name", ans.lines[0].notes[0])

    def test_render_is_ascii(self):
        render(answer(self.kb, EXAMPLE_QUESTION), self.kb.as_of).encode("ascii")


if __name__ == "__main__":
    unittest.main()

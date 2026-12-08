import unittest

from infra_kb.checks import link_problems
from infra_kb.link import match_name
from tests.helpers import kb


class NameMatchingWithoutML(unittest.TestCase):
    HOSTS = ["db-prod-02", "db-prod-03", "cache-prod-01"]

    def test_exact_ignores_case(self):
        self.assertEqual(match_name("DB-PROD-03", self.HOSTS), ("db-prod-03", "exact", None))

    def test_fully_qualified_name_matches_short_name(self):
        self.assertEqual(match_name("DB-PROD-02.kestrel.internal", self.HOSTS), ("db-prod-02", "short name", None))

    def test_spelling_slips_are_not_guessed_without_ml(self):
        self.assertEqual(match_name("cahce-prod-01", self.HOSTS), (None, "none", None))


class SampleDataLinks(unittest.TestCase):
    def setUp(self):
        self.kb = kb()

    def test_backup_row_lands_on_the_known_host_with_how(self):
        facts = self.kb.facts_for("db-prod-02", "last_backup")
        self.assertEqual(len(facts), 1)
        self.assertIn('"DB-PROD-02.kestrel.internal"', facts[0].how)

    def test_runbook_naming_a_retired_host_is_flagged(self):
        problems = {(p.kind, p.text) for p in link_problems(self.kb)}
        self.assertIn(("retired", "pg-payments-failover mentions db-prod-01, which cmdb says is retired"), problems)

    def test_unmatched_backup_names_are_reported(self):
        unmatched = {p.text for p in link_problems(self.kb) if p.kind == "unmatched"}
        self.assertEqual(unmatched, {
            'backups lists "cahce-prod-01", which matches no known host',
            'backups lists "app-prod01", which matches no known host',
            'backups lists "db-prod-04", which matches no known host',
        })

    def test_plain_word_team_names_are_not_treated_as_mentions(self):
        # The "payments" team must not match "Checkout payments fail ..." in a runbook.
        mentioned = {f.value for f in self.kb.facts if f.predicate == "mentions"}
        self.assertNotIn("payments", mentioned)
        self.assertIn("db-prod-01", mentioned)


if __name__ == "__main__":
    unittest.main()

import unittest
from datetime import date

from infra_kb.checks import all_findings, normalize, resolve
from infra_kb.model import Fact, Source
from tests.helpers import kb

AS_OF = date(2026, 11, 30)
SOURCES = {s: Source(s, s, "x", AS_OF, 30, s) for s in ("a", "b", "c")}


def fact(source, value, observed, predicate="ip_address"):
    return Fact("host-1", predicate, value, source, source, 1, observed)


class ResolveTests(unittest.TestCase):
    def test_agreeing_sources_are_not_a_conflict(self):
        res = resolve([fact("a", "10.0.0.1", AS_OF), fact("b", "10.0.0.1", AS_OF)], SOURCES, AS_OF)
        self.assertEqual(len(res), 1)
        self.assertFalse(res[0].conflict)

    def test_more_current_sources_win_over_newest(self):
        facts = [fact("a", "10.0.0.1", date(2026, 11, 20)), fact("b", "10.0.0.1", date(2026, 11, 21)),
                 fact("c", "10.0.0.9", date(2026, 11, 29))]
        res = resolve(facts, SOURCES, AS_OF)[0]
        self.assertEqual(res.value, "10.0.0.1")
        self.assertEqual(res.dissent[0][0], "10.0.0.9")
        self.assertFalse(res.tie)

    def test_stale_side_loses_even_if_it_has_more_sources(self):
        old = date(2026, 1, 1)
        facts = [fact("a", "10.0.0.1", old), fact("b", "10.0.0.1", old), fact("c", "10.0.0.9", AS_OF)]
        self.assertEqual(resolve(facts, SOURCES, AS_OF)[0].value, "10.0.0.9")

    def test_tie_between_current_sources_needs_review(self):
        facts = [fact("a", "10.0.0.1", date(2026, 11, 20)), fact("b", "10.0.0.9", date(2026, 11, 29))]
        res = resolve(facts, SOURCES, AS_OF)[0]
        self.assertEqual(res.value, "10.0.0.9")
        self.assertTrue(res.tie)

    def test_multi_valued_predicates_never_conflict(self):
        facts = [fact("a", "db-1", AS_OF, "runs_on"), fact("a", "db-2", AS_OF, "runs_on")]
        res = resolve(facts, SOURCES, AS_OF)
        self.assertEqual(sorted(r.value for r in res), ["db-1", "db-2"])
        self.assertFalse(any(r.conflict for r in res))

    def test_os_versions_compare_by_major_minor(self):
        self.assertEqual(normalize("os", "Ubuntu 22.04.4 LTS"), normalize("os", "Ubuntu 22.04"))
        self.assertNotEqual(normalize("os", "Ubuntu 20.04"), normalize("os", "Ubuntu 22.04"))


class SampleDataFindings(unittest.TestCase):
    def test_expected_conflicts(self):
        conflicts, _ = all_findings(kb())
        found = {(r.subject, r.predicate): r for r in conflicts}
        self.assertEqual(set(found), {("db-prod-02", "ip_address"), ("db-prod-02", "os"),
                                      ("pg-payments", "owned_by"), ("cache-prod-01", "os")})
        self.assertEqual(found["db-prod-02", "ip_address"].value, "10.20.1.51")
        self.assertEqual(found["pg-payments", "owned_by"].value, "data-platform")
        self.assertTrue(found["cache-prod-01", "os"].tie)

    def test_stale_items(self):
        _, stale = all_findings(kb())
        subjects = {r.subject for r in stale}
        self.assertEqual(subjects, {"db-prod-01", "db-prod-02", "db-prod-03", "pg-payments", "pg-payments-failover"})
        # db-prod-03 is stale only for its backup: the last good one is 10 days old, trusted for 2.
        self.assertEqual({r.predicate for r in stale if r.subject == "db-prod-03"}, {"last_backup"})

    def test_stale_value_confirmed_by_a_current_source_is_not_reported(self):
        # Monitoring last saw app-prod-03 in August, but the CMDB confirmed the same OS in September.
        _, stale = all_findings(kb())
        self.assertNotIn("app-prod-03", {r.subject for r in stale})


if __name__ == "__main__":
    unittest.main()

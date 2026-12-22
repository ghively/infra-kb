import unittest
from pathlib import Path

from infra_kb.store import DEFAULT_DATA
from tests.helpers import kb


class CollectorTests(unittest.TestCase):
    def setUp(self):
        self.kb = kb()

    def test_every_source_contributes_facts(self):
        used = {f.source_id for f in self.kb.facts}
        # Vendor documents are PDF, Word and HTML: read only with --ml docs (tests/test_safety.py).
        self.assertEqual(used, set(self.kb.sources) - {"vendor"})

    def test_entity_kinds(self):
        kinds = {name: e.kind for name, e in self.kb.entities.items()}
        self.assertEqual(kinds["db-prod-02"], "host")
        self.assertEqual(kinds["payments-api"], "service")
        self.assertEqual(kinds["pg-payments"], "database")
        self.assertEqual(kinds["redis-sessions"], "cache")
        self.assertEqual(kinds["data-platform"], "team")
        self.assertEqual(kinds["pg-payments-failover"], "runbook")
        # Named only by the stale runbook, never defined anywhere.
        self.assertEqual(kinds["dba-team"], "unknown")

    def test_every_fact_traces_to_the_line_that_says_it(self):
        """The core promise: open the cited file at the cited line and the value is there."""
        for fact in self.kb.facts:
            lines = (DEFAULT_DATA / fact.path).read_text(encoding="utf-8").splitlines()
            with self.subTest(fact=fact):
                self.assertGreaterEqual(fact.line, 1)
                if fact.predicate == "documented_by":
                    # The claim is the runbook file itself, at the line naming what it covers.
                    self.assertEqual(Path(fact.path).stem, fact.value)
                    self.assertIn(fact.subject, lines[fact.line - 1])
                else:
                    self.assertIn(fact.value, lines[fact.line - 1])

    def test_every_passage_traces_to_its_heading(self):
        for p in self.kb.passages:
            lines = (DEFAULT_DATA / p.path).read_text(encoding="utf-8").splitlines()
            with self.subTest(passage=p.heading):
                self.assertIn(p.heading, lines[p.line - 1])

    def test_row_level_dates_override_source_date(self):
        cmdb = [f for f in self.kb.facts_for("db-prod-02", "ip_address") if f.source_id == "cmdb"]
        self.assertEqual(cmdb[0].observed_at.isoformat(), "2026-04-18")


class DnsTtlTests(unittest.TestCase):
    """The zone collector reads A records whose TTL is plain seconds or in BIND units."""

    def collect(self, text):
        from infra_kb import collectors

        found = []

        class Sink:
            def entity(self, name, kind, aliases=()):
                pass

            def fact(self, name, predicate, value, line_no, *rest):
                found.append((name, predicate, value, line_no))

            def skipped(self, detail):
                pass

        collectors.dns_zone(Sink(), text)
        return found

    def test_plain_seconds_and_no_ttl_still_work(self):
        found = self.collect("web-01 300 IN A 10.1.1.1\nweb-02 IN A 10.1.1.2\n")
        self.assertEqual(found, [("web-01", "ip_address", "10.1.1.1", 1), ("web-02", "ip_address", "10.1.1.2", 2)])

    def test_bind_ttl_units(self):
        for ttl in ("1H", "2D", "1W", "30M", "45S", "1h", "2d"):
            with self.subTest(ttl=ttl):
                self.assertEqual(self.collect(f"ns0 {ttl} IN A 10.1.1.9"), [("ns0", "ip_address", "10.1.1.9", 1)])

    def test_combined_ttl_forms(self):
        for ttl in ("1H30M", "1W2D", "1D12H30M", "1h30m"):
            with self.subTest(ttl=ttl):
                self.assertEqual(self.collect(f"ns0 {ttl} IN A 10.1.1.9"), [("ns0", "ip_address", "10.1.1.9", 1)])

    def test_bad_ttl_is_not_a_record(self):
        for ttl in ("1X", "H", "1H30", "soon"):
            with self.subTest(ttl=ttl):
                self.assertEqual(self.collect(f"ns0 {ttl} IN A 10.1.1.9"), [])


if __name__ == "__main__":
    unittest.main()

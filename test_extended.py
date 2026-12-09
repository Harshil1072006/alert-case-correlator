import unittest
from main import analyze

class ExtendedTests(unittest.TestCase):
    def sample(self):
        import json
        with open("examples/extended.json",encoding="utf-8") as f:
            return json.load(f)
    def test_late_is_quarantined_and_reconciled(self):
        r=analyze(self.sample())
        self.assertEqual([q["event_id"] for q in r["quarantined_late"]],["c"])
        self.assertEqual(r["evidence_reconciled"],4)
    def test_family_merges_rules_and_limits_repeated_source_weight(self):
        c=analyze(self.sample())["cases"][0]
        self.assertEqual(c["rules"],["AUTH-ERROR","AUTH-RATE"])
        self.assertEqual(c["triage_weight"],6)
        self.assertEqual([e["event_id"] for e in c["evidence"]],["b","a","d"])
    def test_input_permutation_invariant(self):
        d=self.sample()
        a=analyze(d)
        d["alerts"].reverse()
        self.assertEqual(a,analyze(d))
    def test_duplicate_retains_earliest_ingest(self):
        d=self.sample()
        extra=dict(d["alerts"][1],ingested_at="2027-01-02T00:20:00Z")
        d["alerts"].insert(0,extra)
        r=analyze(d)
        self.assertEqual(r["duplicates"],1)
        self.assertEqual(r["evidence_reconciled"],5)

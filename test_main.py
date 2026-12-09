import unittest
import json
import subprocess
import sys
from main import analyze

class ProjectTests(unittest.TestCase):
    def event(self, ident, minute, asset="a"):
        return {"event_id":ident,"timestamp":f"2027-01-01T00:{minute}:00Z","asset":asset,"rule":"r"}
    def test_gap_and_duplicate(self):
        a=self.event("a","01")
        r=analyze({"idle_seconds":60,"alerts":[self.event("b","02"),a,a,self.event("c","05")]})
        self.assertEqual(r["duplicates"],1)
        self.assertEqual([x["evidence_ids"] for x in r["cases"]],[["a","b"],["c"]])
    def test_asset_boundary(self):
        r=analyze({"idle_seconds":60,"alerts":[self.event("a","01"),self.event("b","01","b")]})
        self.assertEqual(len(r["cases"]),2)
    def test_conflicting_id(self):
        with self.assertRaises(ValueError):
            analyze({"idle_seconds":60,"alerts":[self.event("a","01"),self.event("a","02")]})
    def test_idle_validation(self):
        with self.assertRaises(ValueError):
            analyze({"idle_seconds":False,"alerts":[]})

    def test_cli_demo(self):
        result=subprocess.run([sys.executable,"main.py","examples/demo.json"],capture_output=True,text=True,check=True)
        with open("examples/demo.json",encoding="utf-8") as f:
            self.assertEqual(json.loads(result.stdout),analyze(json.load(f)))

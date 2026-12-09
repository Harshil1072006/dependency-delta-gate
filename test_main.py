import copy
import json
from pathlib import Path
import subprocess
import sys
import unittest
from main import evaluate

DEMO = json.loads(Path(__file__).with_name("examples").joinpath("demo.json").read_text())

class Checks(unittest.TestCase):
    def setUp(self):
        self.doc = copy.deepcopy(DEMO)

    def test_cli(self):
        run = subprocess.run([sys.executable, "main.py", "examples/demo.json"], capture_output=True, text=True, check=True)
        self.assertEqual(json.loads(run.stdout), evaluate(self.doc))
    def test_expired_escalation_blocks(self):
        self.assertEqual(evaluate(self.doc)["decision"], "block")

    def test_expiration_is_inclusive(self):
        self.doc["exceptions"][0]["expires"] = self.doc["as_of"]
        self.assertEqual(evaluate(self.doc)["decision"], "allow")

    def test_resolved(self):
        self.doc["current"] = []
        self.assertEqual(evaluate(self.doc)["resolved"][0]["package"], "demo-util")

    def test_duplicate_identity(self):
        self.doc["current"].append(self.doc["current"][0])
        with self.assertRaises(ValueError):
            evaluate(self.doc)

    def extended(self):
        return json.loads(Path("examples/extended.json").read_text())

    def test_critical_outside_waiver(self):
        result = evaluate(self.extended())
        self.assertEqual(result["decision"], "block")
        self.assertIn("severity_outside_approval", [r["exception_state"] for r in result["decision_trace"]])

    def test_separation_of_duties(self):
        doc = self.extended()
        doc["exceptions"][0]["approved_by"] = doc["exceptions"][0]["requested_by"]
        with self.assertRaisesRegex(ValueError, "independent approval"):
            evaluate(doc)

    def test_long_waiver_fails_closed(self):
        doc = self.extended()
        doc["release_policy"]["max_waiver_days"] = 1
        with self.assertRaisesRegex(ValueError, "lifetime"):
            evaluate(doc)

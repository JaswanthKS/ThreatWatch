import json
import unittest
from pathlib import Path

from infra.cloudformation import template


class CloudFormationTests(unittest.TestCase):
    def test_template(self):
        stack = template()
        res = stack["Resources"]
        self.assertEqual(stack["Parameters"]["Monitoring"]["Default"], "DISABLED")
        rule = res["EventRule"]["Properties"]
        self.assertEqual(rule["State"], {"Ref": "Monitoring"})
        self.assertEqual(
            rule["EventPattern"]["detail"]["eventName"],
            json.loads(Path("infra/events.json").read_text()),
        )
        self.assertLess(len(json.dumps(stack).encode()), 51200)
        self.assertNotIn("from engine import", res["Detector"]["Properties"]["Code"]["ZipFile"])

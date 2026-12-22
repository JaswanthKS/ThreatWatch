import json
import tempfile
import unittest
from pathlib import Path
from unittest.mock import Mock

from botocore.exceptions import ClientError

from engine import RULES, assess, detect, replay
from handler import process
from report import render

DEMO = json.loads(Path("src/demo.json").read_text())


def event(**kwargs):
    return {**DEMO[0], **kwargs}


def duplicate():
    return ClientError(
        {"Error": {"Code": "ConditionalCheckFailedException"}}, "PutItem"
    )


class Rules(unittest.TestCase):
    def test_demo(self):
        self.assertEqual(
            [r["score"] for r in replay(reversed(DEMO))], [50, 70, 85, 100]
        )

    def test_account_boundary(self):
        a = detect(event())
        b = detect(event(eventID="other", recipientAccountId="100000000000"))
        self.assertEqual(assess(b, [a])["related"], 0)

    def test_window(self):
        a = detect(event())
        for sec, count in [(0, 1), (1, 0)]:
            b = detect(event(eventID="x", eventTime=f"2026-12-01T14:11:0{sec}Z"))
            self.assertEqual(assess(a, [b, b, a])["related"], count)

    def test_malformed(self):
        for e in [
            None,
            [],
            {},
            {"detail": False},
            event(eventName=[]),
            event(eventTime="bad"),
            event(userIdentity=None),
            event(awsRegion="<script>"),
            event(eventTime="2026-01-01"),
            event(eventSource="sts.amazonaws.com"),
        ]:
            self.assertIsNone(detect(e))

    def test_filter(self):
        for v in [True, None, "false"]:
            self.assertIsNone(
                detect(
                    event(
                        eventSource="guardduty.amazonaws.com",
                        eventName="UpdateDetector",
                        requestParameters={"enable": v},
                    )
                )
            )

    def test_login(self):
        for t, status in [("IAMUser", "Success"), ("Root", "Failure")]:
            self.assertIsNone(
                detect(
                    event(
                        eventSource="signin.amazonaws.com",
                        eventName="ConsoleLogin",
                        userIdentity=dict(event()["userIdentity"], type=t),
                        responseElements={"ConsoleLogin": status},
                    )
                )
            )

    def test_admin(self):
        self.assertEqual(
            detect(
                dict(
                    DEMO[2],
                    requestParameters={
                        "policyArn": "arn:aws:iam::aws:policy/AdministratorAccess"
                    },
                )
            )["base"],
            90,
        )

    def test_privacy(self):
        r = detect(event(requestParameters={"password": "private"}))
        for s in ["private", "fictional-reviewer", "000000000000"]:
            self.assertNotIn(s, json.dumps(r))

    def test_reports(self):
        with tempfile.TemporaryDirectory() as d:
            for rows in [[], replay(DEMO) * 2]:
                render(rows, Path(d), "<demo>")
                self.assertIn("&lt;demo&gt;", Path(d, "incidents.html").read_text())
                self.assertTrue(
                    Path(d, "incidents.pdf").read_bytes().startswith(b"%PDF")
                )
                self.assertEqual(json.loads(Path(d, "findings.json").read_text()), rows)


def case(source, action):
    def check(self):
        e = event(
            eventName=action,
            eventSource=source,
            userIdentity=dict(event()["userIdentity"], type="Root"),
            requestParameters={"enable": False},
            responseElements={"ConsoleLogin": "Success"},
        )
        self.assertEqual(detect({"detail": e})["action"], action)
        self.assertIsNone(detect(dict(e, errorCode="AccessDenied")))

    return check


for source, action in RULES:
    setattr(Rules, "test_" + action, case(source, action))


class Delivery(unittest.TestCase):
    def setUp(self):
        self.t, self.s = Mock(), Mock()
        self.t.query.return_value = {"Items": []}

    def send(self, e):
        return process(e, self.t, self.s, "topic")

    def test_ignore(self):
        self.assertEqual(self.send({}), "ignored")
        self.t.query.assert_not_called()

    def test_record(self):
        self.assertEqual(self.send(DEMO[0]), "recorded")
        self.s.publish.assert_not_called()

    def test_notify(self):
        self.t.query.return_value = {"Items": [detect(DEMO[0])]}
        self.assertEqual(self.send(DEMO[1]), "sent")
        self.assertNotIn(
            "fictional-reviewer", self.s.publish.call_args.kwargs["Message"]
        )
        self.t.update_item.assert_called_once()

    def test_duplicate(self):
        self.t.put_item.side_effect = duplicate()
        self.t.get_item.return_value = {"Item": {"status": "sent"}}
        self.assertEqual(self.send(DEMO[3]), "duplicate")
        self.s.publish.assert_not_called()

    def test_retry(self):
        self.s.publish.side_effect = [RuntimeError(), {}]
        with self.assertRaises(RuntimeError):
            self.send(DEMO[3])
        self.t.update_item.assert_not_called()
        self.t.put_item.side_effect = duplicate()
        self.t.get_item.return_value = {
            "Item": self.t.put_item.call_args.kwargs["Item"]
        }
        self.assertEqual(self.send(DEMO[3]), "sent")

    def test_fail_closed(self):
        self.t.put_item.side_effect = ClientError(
            {"Error": {"Code": "AccessDenied"}}, "PutItem"
        )
        with self.assertRaises(ClientError):
            self.send(DEMO[3])
        self.s.publish.assert_not_called()


class Infrastructure(unittest.TestCase):
    def test_event_filter(self):
        self.assertEqual(
            json.loads(Path("infra/events.json").read_text()),
            sorted(a for _, a in RULES),
        )

    def test_sources(self):
        template = Path("infra/main.tf").read_text()
        for rule in RULES.values():
            self.assertIn('"aws.' + rule.service + '"', template)

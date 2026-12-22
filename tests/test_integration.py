"""Exercise SDK serialization and conditional writes without real AWS resources."""

import json
import unittest
from pathlib import Path
from unittest.mock import Mock

import boto3
from moto import mock_aws

from handler import process


class Integration(unittest.TestCase):
    @mock_aws
    def test_demo_through_sdk(self):
        session = boto3.Session(
            region_name="us-east-1",
            aws_access_key_id="testing",
            aws_secret_access_key="testing",
        )
        table = session.resource("dynamodb").create_table(
            TableName="test-history",
            BillingMode="PAY_PER_REQUEST",
            KeySchema=[
                {"AttributeName": "actor", "KeyType": "HASH"},
                {"AttributeName": "key", "KeyType": "RANGE"},
            ],
            AttributeDefinitions=[
                {"AttributeName": key, "AttributeType": "S"} for key in ("actor", "key")
            ],
        )
        sns = session.client("sns")
        topic = sns.create_topic(Name="test-alerts")["TopicArn"]
        sns.publish = Mock(wraps=sns.publish)
        records = json.loads(Path("src/demo.json").read_text())
        status = [
            process({"detail": e}, table, sns, topic) for e in records + [records[1]]
        ]
        self.assertEqual(
            status,
            [
                "recorded",
                "sent",
                "sent",
                "sent",
                "ignored",
                "ignored",
                "duplicate",
                "duplicate",
            ],
        )
        self.assertEqual(sns.publish.call_count, 3)
        self.assertEqual(
            sorted(int(i["score"]) for i in table.scan()["Items"]), [50, 70, 85, 100]
        )

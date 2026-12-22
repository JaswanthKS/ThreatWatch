"""EventBridge adapter. A pending high-risk notification can be retried."""

import json
import os
import time
from functools import lru_cache

import boto3
from boto3.dynamodb.conditions import Key
from botocore.exceptions import ClientError

from engine import WINDOW, assess, detect


@lru_cache
def clients():
    return (
        boto3.resource("dynamodb").Table(os.environ["TABLE"]),
        boto3.client("sns"),
        os.environ["TOPIC"],
    )


def process(event, table, sns, topic):
    row = detect(event)
    if not row:
        return "ignored"
    ts = int(row["key"].split("#")[0])
    response = table.query(
        KeyConditionExpression=Key("actor").eq(row["actor"])
        & Key("key").between(f"{ts - WINDOW:012d}#", f"{ts + WINDOW:012d}#~"),
        ConsistentRead=True,
        Limit=100,
    )
    item = assess(row, response["Items"])
    item["expires"] = int(time.time()) + 30 * 86400
    item["status"] = "pending" if item["score"] >= 70 else "recorded"
    key = {k: item[k] for k in ("actor", "key")}
    try:
        table.put_item(Item=item, ConditionExpression="attribute_not_exists(actor)")
    except ClientError as exc:
        if exc.response["Error"]["Code"] != "ConditionalCheckFailedException":
            raise
        item = table.get_item(Key=key, ConsistentRead=True)["Item"]
        if item["status"] != "pending":
            return "duplicate"
    if item["status"] == "pending":
        safe = {
            k: item[k]
            for k in (
                "title",
                "service",
                "action",
                "region",
                "time",
                "technique",
                "severity",
                "score",
                "key",
            )
        }
        sns.publish(
            TopicArn=topic,
            Subject="ThreatWatch | " + item["severity"] + " | " + item["action"],
            Message=json.dumps(safe, default=str, indent=2),
        )
        table.update_item(
            Key=key,
            UpdateExpression="SET #s = :sent",
            ExpressionAttributeNames={"#s": "status"},
            ExpressionAttributeValues={":sent": "sent"},
        )
        return "sent"
    return "recorded"


def handler(event, context):
    return process(event, *clients())

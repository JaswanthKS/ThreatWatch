"""Pure CloudTrail detection and scoring. No AWS SDK or network required."""

import re
from datetime import UTC, datetime
from hashlib import sha256
from typing import NamedTuple


class Rule(NamedTuple):
    service: str
    action: str
    points: int
    technique: str
    title: str
    group: str


RULES = {}


def add(service, group, technique, rows):
    for action, points, title in rows:
        key = (service + ".amazonaws.com", action)
        assert key not in RULES
        RULES[key] = Rule(service, action, points, technique, title, group)


add(
    "cloudtrail",
    "Logging",
    "T1685.002",
    [
        ("StopLogging", 95, "Trail logging stopped"),
        ("DeleteTrail", 95, "Trail deleted"),
        ("UpdateTrail", 55, "Trail configuration changed"),
        ("PutEventSelectors", 60, "Trail event selection changed"),
        ("StopEventDataStoreIngestion", 85, "Event store ingestion stopped"),
        ("DeleteEventDataStore", 85, "Event store deletion requested"),
    ],
)
add(
    "logs",
    "Logging",
    "T1685.002",
    [
        ("DeleteLogGroup", 75, "Log group deleted"),
        ("DeleteLogStream", 55, "Log stream deleted"),
        ("PutRetentionPolicy", 40, "Log retention changed"),
        ("DeleteSubscriptionFilter", 65, "Log subscription removed"),
    ],
)
add(
    "iam",
    "Identity",
    "T1098.001",
    [
        ("CreateAccessKey", 55, "Access key created"),
        ("CreateLoginProfile", 60, "Console password created"),
        ("UpdateLoginProfile", 55, "Console password changed"),
    ],
)
add(
    "iam",
    "Identity",
    "T1556.006",
    [
        ("DeactivateMFADevice", 85, "MFA device deactivated"),
        ("DeleteVirtualMFADevice", 70, "Virtual MFA device deleted"),
    ],
)
add(
    "iam",
    "Permissions",
    "T1098.003",
    [
        ("AttachUserPolicy", 55, "Managed policy attached to user"),
        ("AttachRolePolicy", 55, "Managed policy attached to role"),
        ("AttachGroupPolicy", 55, "Managed policy attached to group"),
        ("PutUserPolicy", 60, "Inline user policy written"),
        ("PutRolePolicy", 60, "Inline role policy written"),
        ("PutGroupPolicy", 60, "Inline group policy written"),
        ("AddUserToGroup", 50, "Group membership granted"),
        ("UpdateAssumeRolePolicy", 65, "Role trust policy changed"),
    ],
)
add("iam", "Identity", "T1136.003", [("CreateUser", 50, "IAM user created")])
add(
    "guardduty",
    "Monitoring",
    "T1685",
    [
        ("DeleteDetector", 95, "GuardDuty detector deleted"),
        ("UpdateDetector", 90, "GuardDuty detector disabled"),
        (
            "DisassociateFromAdministratorAccount",
            75,
            "GuardDuty administrator link removed",
        ),
    ],
)
add(
    "securityhub",
    "Monitoring",
    "T1685",
    [
        ("DisableSecurityHub", 95, "Security Hub disabled"),
        ("BatchDisableStandards", 70, "Standards disable request accepted"),
    ],
)
add(
    "config",
    "Monitoring",
    "T1685",
    [
        ("StopConfigurationRecorder", 85, "Configuration recording stopped"),
        ("DeleteConfigurationRecorder", 85, "Configuration recorder deleted"),
    ],
)
add("signin", "Identity", "T1078.004", [("ConsoleLogin", 85, "Root console login")])

WINDOW = 600


def detect(event):
    if not isinstance(event, dict):
        return None
    d = event.get("detail", event)
    if not isinstance(d, dict) or d.get("errorCode") or d.get("errorMessage"):
        return None
    source, action = d.get("eventSource"), d.get("eventName")
    if not isinstance(source, str) or not isinstance(action, str):
        return None
    rule = RULES.get((source, action))
    if not rule:
        return None
    u = d.get("userIdentity")
    if not isinstance(u, dict):
        return None
    req = d.get("requestParameters") or {}
    if not isinstance(req, dict):
        return None
    if action == "UpdateDetector" and req.get("enable") is not False:
        return None
    if action == "ConsoleLogin":
        res = d.get("responseElements")
        if (
            u.get("type") != "Root"
            or not isinstance(res, dict)
            or res.get("ConsoleLogin") != "Success"
        ):
            return None
    account = d.get("recipientAccountId") or u.get("accountId")
    principal = u.get("principalId") or u.get("arn") or u.get("invokedBy")
    eid = d.get("eventID")
    region = d.get("awsRegion")
    if not all(isinstance(x, str) and x for x in (account, principal, eid, region)):
        return None
    if (
        not re.fullmatch(r"[0-9]{12}", account)
        or not re.fullmatch(r"[a-z0-9-]{3,40}", region)
        or not re.fullmatch(r"[a-zA-Z0-9-]{1,80}", eid)
    ):
        return None
    try:
        dt = datetime.fromisoformat(d["eventTime"])
        if dt.tzinfo is None:
            return None
        ts = int(dt.timestamp())
    except (KeyError, ValueError, AttributeError, TypeError, OverflowError):
        return None
    actor = sha256(f"{account}/{principal}".encode()).hexdigest()
    admin = (
        action.startswith("Attach")
        and req.get("policyArn") == "arn:aws:iam::aws:policy/AdministratorAccess"
    )
    return {
        "actor": actor,
        "key": f"{ts:012d}#{eid}",
        "time": datetime.fromtimestamp(ts, UTC).isoformat(),
        "region": region,
        "action": action,
        "service": rule.service,
        "group": rule.group,
        "technique": rule.technique,
        "title": "AdministratorAccess attached" if admin else rule.title,
        "base": 90 if admin else rule.points,
    }


def assess(item, neighbors):
    """Score the arriving event. Never rewrite older findings."""
    ts = int(item["key"].split("#")[0])
    related = {
        x["key"]
        for x in neighbors
        if x["actor"] == item["actor"]
        and x["key"] != item["key"]
        and abs(int(x["key"].split("#")[0]) - ts) <= WINDOW
    }
    score = min(100, int(item["base"]) + min(30, 15 * len(related)))
    level = (
        "Critical"
        if score >= 90
        else "High"
        if score >= 70
        else "Medium"
        if score >= 40
        else "Low"
    )
    return dict(item, score=score, severity=level, related=len(related))


def replay(events):
    unique = {}
    for e in events:
        row = detect(e)
        if row:
            unique[(row["actor"], row["key"])] = row
    result = []
    for row in sorted(unique.values(), key=lambda x: x["key"]):
        result.append(assess(row, result))
    return result

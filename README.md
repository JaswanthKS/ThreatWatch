# ThreatWatch

[![Offline checks](https://github.com/JaswanthKS/ThreatWatch/actions/workflows/ci.yml/badge.svg)](https://github.com/JaswanthKS/ThreatWatch/actions/workflows/ci.yml)

ThreatWatch helps an analyst investigate sensitive AWS changes. It matches 32 CloudTrail event patterns, groups related changes by principal and scores each finding. It never modifies the resources under review.

[Detection catalog and ATT&CK mappings](docs/rules.md) · [AWS setup and triage](docs/operations.md) · [Fictional event file](src/demo.json)

## Live AWS validation

On December 22, 2026, I deployed the detector with [CloudFormation](docs/cloudformation.md) in us-east-1. I reapplied the existing seven-day retention policy to the project's own log group. EventBridge delivered the CloudTrail event to Lambda, which wrote a finding to DynamoDB. The event ID, request ID and log group matched the original operation.

A separate synthetic replay on the deployed function produced scores of 50 and 70. SNS accepted the second alert, duplicate invocations were suppressed and a denied request was ignored. No IAM users or credentials were created for the test. The deployment uses an existing trail and a separate confirmed email subscription.

## Why did a new key trigger an alert?

A key creation scores 55 alone. In this fictional replay, the same principal just created a user. The second event earns 15 extra points and crosses the notification threshold.

| UTC | Observed change | Base | Related events | Score |
|---|---|---:|---:|---:|
| 14:01 | IAM user created | 50 | 0 | 50 · Medium |
| 14:02 | Access key created | 55 | 1 | 70 · High |
| 14:03 | Managed policy attached | 55 | 2 | 85 · High |
| 14:04 | Trail logging stopped | 95 | 3 | 100 · Critical |

Seven input records produce four findings. The engine skips a list operation and a denied request, then discards a duplicate. Three findings reach the alert threshold. An analyst should check the change ticket and confirm which resources the principal modified. The sequence alone does not prove compromise.

## Run the demo locally

Use Python 3.11–3.13. The demo and tests require no AWS credentials.

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements-dev.txt
python src/report.py
PYTHONPATH=src python -m unittest discover -s tests -v
```

On Windows PowerShell, activate with `.venv\Scripts\Activate.ps1` and set `$env:PYTHONPATH = "src"` before running the test command without its environment prefix.

Open `reports/incidents.html` or `reports/incidents.pdf`. The same folder contains normalized findings in JSON. To replay a small authorized export, run `python src/report.py /path/to/events.json --out reports/review`. Input can be an event, an EventBridge envelope, an array, or a CloudTrail Records object. Each run overwrites the three files in its output folder. Keep input and output private.

## How events flow

```mermaid
flowchart TD
  A[Existing CloudTrail trail] --> B[EventBridge rule]
  B --> C[Python Lambda]
  C --> D[Detection and correlation]
  D <--> E[DynamoDB history]
  D -->|Score 70 or higher| F[SNS email topic]
  G[Local JSON replay] --> H[Same Python rules]
  H --> I[HTML, PDF and JSON]
```

**Offline replay** sorts by event time. **Lambda** queries up to 100 stored matches within ten minutes on either side of the incoming timestamp. Each distinct neighbor adds 15 points, capped at 30 extra and 100 total. High starts at 70 and critical at 90. Scores guide review and do not estimate the probability of compromise.

The account ID and principal identifier form a SHA-256 grouping key. Role sessions may split across keys. Matching uses the service and action plus selected request fields. Events missing required identity, time, region or event ID are skipped, as are reported API failures. The scanner has no visibility into unreported activity.

## Validation and limits

The Python suite covers each rule, time boundaries, identity isolation, retries, duplicate delivery, report output and a Moto-backed DynamoDB/SNS replay. Terraform tests use a mock AWS provider. CI has read-only repository permissions and no deployment job.

This is a single-region portfolio implementation. Delivery can be delayed or incomplete. Concurrent events may miss one another and older scores are never recalculated. An interrupted notification or simultaneous retry may deliver twice. The local report uses original events and can differ from live arrival order. The live exercise verifies a single regional event path. It does not establish comprehensive coverage or a delivery guarantee.

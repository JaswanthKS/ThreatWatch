# AWS setup and analyst guide

## Prepare an isolated test account

Use a dedicated sandbox and a separate Terraform state location. Terraform 1.7+ packages only the engine and handler. The Lambda runtime supplies Boto3. The stack creates a regional rule, function, execution role and inline policy, log group, on-demand table, topic and optional email subscription. It does not create or change a trail. Check for an [active management-event trail](https://docs.aws.amazon.com/eventbridge/latest/userguide/eb-service-event-cloudtrail.html) in the region. Confirm where your global IAM and sign-in events arrive.

From the repository root, run these checks without account credentials.

```bash
terraform -chdir=infra fmt -check
terraform -chdir=infra init -backend=false
terraform -chdir=infra validate
terraform -chdir=infra test
```

## Optional deployment

Review service costs and the target account first. Keep state and plans encrypted and private. Even a sensitive email address can appear in state. The default region is us-east-1. The default rule is disabled and there is no email subscriber. Existing resources with matching names can cause conflicts.

1. With a dedicated deployment identity, check the account using `aws sts get-caller-identity`. Set `TF_VAR_region` and optionally `TF_VAR_alert_email` in the deployment environment.
2. Review `terraform -chdir=infra plan`. Only apply after reviewing the proposed resources and obtaining approval. Confirm any SNS subscription email.
3. With the rule disabled, invoke the function in the Lambda console using one fictional object from src/demo.json. A high score can send a real notification. Check the matching table row, log group and subscriber. Replay the same object to check duplicate handling. No change to real logging or IAM settings is necessary.
4. Set `TF_VAR_enabled=true` and review the new plan before enabling delivery. Confirm a known authorized change arrives through EventBridge. Monitor Lambda errors, throttles and EventBridge failed invocations. A successful direct Lambda test does not verify upstream delivery.
5. Disable the rule before teardown. Export needed evidence privately. Review a destroy plan in the same isolated state before destroying the stack. Deleting the table loses history.

## Investigate an alert

Locate the event ID after the # in the notification key. Match region, time and event ID against CloudTrail. Check the original principal, session issuer, source, target and change approval. Compare the surrounding events and document the evidence. Escalate unexplained changes to the account owner. The pipeline performs no automatic containment.

DynamoDB retains normalized records with a 30-day expiration timestamp. TTL removal is asynchronous. Lambda logs have seven-day retention. Hashing reduces exposure of account and principal strings but does not guarantee anonymity. Event IDs remain in notifications for investigation. Restrict access to state, history, logs and email.

A pending item means SNS publication has not been recorded as complete. Check Lambda errors before replaying. A sent item means SNS accepted the publish request, not that a mailbox received it. This version has no dead-letter queue, cross-region aggregation or automated backfill.

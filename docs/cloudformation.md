# CloudFormation deployment

This is an alternative to the Terraform deployment. Choose one owner for the resources. Do not apply Terraform over the CloudFormation stack. Both use the same regional names in us-east-1.

## Build

Use Python 3.11 or later from the repository root.

```sh
python infra/cloudformation.py > /tmp/threatwatch.json
aws cloudformation validate-template --region us-east-1 --template-body file:///tmp/threatwatch.json
```

The generator combines the engine and adapter into one inline Python file for Lambda. The event names come from infra/events.json. Use the generated file, since the source skeleton contains placeholders. Validate the target account, active management trail, regional costs and absence of conflicting names first.

## Deploy in a dedicated environment

Create a stack named ThreatWatch in us-east-1 using the generated template and acknowledge the scoped IAM role. The initial Monitoring parameter is DISABLED. The stack creates a function, role, log group, DynamoDB table, SNS topic, EventBridge rule and invoke permission. Logging coverage comes from an existing trail.

Subscribe an authorized inbox to the dedicated topic separately and confirm the SNS email. This keeps personal addresses out of the template. Submit a fictional event directly to Lambda and confirm the normalized row in DynamoDB. Repeat the event to test duplicate handling. A score of 70 or more can send email.

After verifying the target and permissions, update Monitoring to ENABLED. To check live delivery, reapply the existing seven-day retention setting only to the ThreatWatch log group. Look for a PutRetentionPolicy finding and match its event ID to CloudTrail. No IAM or trail change is required.

## Operation

Use CloudFormation for updates. Preserve the Monitoring parameter when supplying a new template. To pause delivery, set it to DISABLED. Back up required evidence before removing the stack. Deleting the stack removes the history table and logs.

See [analyst guidance](operations.md) for investigation steps and delivery limitations.

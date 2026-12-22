# Detection catalog

These mappings describe possible attacker behavior. Legitimate administration can trigger every rule. Review the underlying event before escalating.

| Service | Event | Signal | Base | ATT&CK hypothesis |
|---|---|---|---:|---|
| cloudtrail | StopLogging | Trail logging stopped | 95 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| cloudtrail | DeleteTrail | Trail deleted | 95 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| cloudtrail | UpdateTrail | Trail configuration changed | 55 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| cloudtrail | PutEventSelectors | Trail event selection changed | 60 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| cloudtrail | StopEventDataStoreIngestion | Event store ingestion stopped | 85 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| cloudtrail | DeleteEventDataStore | Event store deletion requested | 85 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| logs | DeleteLogGroup | Log group deleted | 75 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| logs | DeleteLogStream | Log stream deleted | 55 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| logs | PutRetentionPolicy | Log retention changed | 40 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| logs | DeleteSubscriptionFilter | Log subscription removed | 65 | [T1685.002](https://attack.mitre.org/techniques/T1685/002/) |
| iam | CreateAccessKey | Access key created | 55 | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| iam | CreateLoginProfile | Console password created | 60 | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| iam | UpdateLoginProfile | Console password changed | 55 | [T1098.001](https://attack.mitre.org/techniques/T1098/001/) |
| iam | DeactivateMFADevice | MFA device deactivated | 85 | [T1556.006](https://attack.mitre.org/techniques/T1556/006/) |
| iam | DeleteVirtualMFADevice | Virtual MFA device deleted | 70 | [T1556.006](https://attack.mitre.org/techniques/T1556/006/) |
| iam | AttachUserPolicy | Managed policy attached to user | 55 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| iam | AttachRolePolicy | Managed policy attached to role | 55 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| iam | AttachGroupPolicy | Managed policy attached to group | 55 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| iam | PutUserPolicy | Inline user policy written | 60 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| iam | PutRolePolicy | Inline role policy written | 60 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| iam | PutGroupPolicy | Inline group policy written | 60 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| iam | AddUserToGroup | Group membership granted | 50 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| iam | UpdateAssumeRolePolicy | Role trust policy changed | 65 | [T1098.003](https://attack.mitre.org/techniques/T1098/003/) |
| iam | CreateUser | IAM user created | 50 | [T1136.003](https://attack.mitre.org/techniques/T1136/003/) |
| guardduty | DeleteDetector | GuardDuty detector deleted | 95 | [T1685](https://attack.mitre.org/techniques/T1685/) |
| guardduty | UpdateDetector | GuardDuty detector disabled | 90 | [T1685](https://attack.mitre.org/techniques/T1685/) |
| guardduty | DisassociateFromAdministratorAccount | GuardDuty administrator link removed | 75 | [T1685](https://attack.mitre.org/techniques/T1685/) |
| securityhub | DisableSecurityHub | Security Hub disabled | 95 | [T1685](https://attack.mitre.org/techniques/T1685/) |
| securityhub | BatchDisableStandards | Standards disable request accepted | 70 | [T1685](https://attack.mitre.org/techniques/T1685/) |
| config | StopConfigurationRecorder | Configuration recording stopped | 85 | [T1685](https://attack.mitre.org/techniques/T1685/) |
| config | DeleteConfigurationRecorder | Configuration recorder deleted | 85 | [T1685](https://attack.mitre.org/techniques/T1685/) |
| signin | ConsoleLogin | Root console login | 85 | [T1078.004](https://attack.mitre.org/techniques/T1078/004/) |

UpdateDetector requires an explicit false enable flag. ConsoleLogin requires successful root authentication. Attaching the AWS-managed AdministratorAccess policy in the standard partition raises the base score to 90. Other policy changes flag the operation without evaluating effective privileges. Retention and logging edits may strengthen coverage. Batch API acceptance does not establish per-item success.

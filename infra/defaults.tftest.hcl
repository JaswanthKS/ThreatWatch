mock_provider "aws" {}

run "safe_defaults" {
  command = plan
  assert {
    condition     = aws_cloudwatch_event_rule.events.state == "DISABLED"
    error_message = "Event delivery must be opt-in."
  }
  assert {
    condition     = length(aws_sns_topic_subscription.email) == 0
    error_message = "An email subscription requires an explicit address."
  }
  assert {
    condition     = aws_dynamodb_table.history.ttl[0].enabled
    error_message = "Incident expiration must be enabled."
  }
}

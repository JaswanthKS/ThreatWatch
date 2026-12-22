terraform {
  required_version = ">= 1.7.0"
  required_providers {
    aws = {
      source  = "hashicorp/aws"
      version = "~> 6.0"
    }
    archive = {
      source  = "hashicorp/archive"
      version = "~> 2.7"
    }
  }
}

variable "region" {
  type    = string
  default = "us-east-1"
}

variable "alert_email" {
  type      = string
  sensitive = true
  default   = ""
}

variable "enabled" {
  type    = bool
  default = false
}

provider "aws" {
  region = var.region
}

locals {
  name = "threatwatch-${var.region}"
}

data "archive_file" "function" {
  type        = "zip"
  output_path = "${path.module}/function.zip"
  source {
    content  = file("${path.module}/../src/engine.py")
    filename = "engine.py"
  }
  source {
    content  = file("${path.module}/../src/handler.py")
    filename = "handler.py"
  }
}

resource "aws_dynamodb_table" "history" {
  name         = local.name
  billing_mode = "PAY_PER_REQUEST"
  hash_key     = "actor"
  range_key    = "key"
  attribute {
    name = "actor"
    type = "S"
  }
  attribute {
    name = "key"
    type = "S"
  }
  ttl {
    attribute_name = "expires"
    enabled        = true
  }
}

resource "aws_sns_topic" "alerts" {
  name = local.name
}

resource "aws_sns_topic_subscription" "email" {
  count     = nonsensitive(var.alert_email != "") ? 1 : 0
  topic_arn = aws_sns_topic.alerts.arn
  protocol  = "email"
  endpoint  = var.alert_email
}

resource "aws_cloudwatch_log_group" "lambda" {
  name              = "/aws/lambda/${local.name}"
  retention_in_days = 7
}

resource "aws_iam_role" "function" {
  name = local.name
  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "function" {
  name = local.name
  role = aws_iam_role.function.id
  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Effect   = "Allow"
        Action   = ["dynamodb:Query", "dynamodb:GetItem", "dynamodb:PutItem", "dynamodb:UpdateItem"]
        Resource = aws_dynamodb_table.history.arn
      },
      {
        Effect   = "Allow"
        Action   = ["sns:Publish"]
        Resource = aws_sns_topic.alerts.arn
      },
      {
        Effect   = "Allow"
        Action   = ["logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "${aws_cloudwatch_log_group.lambda.arn}:*"
      }
    ]
  })
}

resource "aws_lambda_function" "detector" {
  function_name    = local.name
  filename         = data.archive_file.function.output_path
  source_code_hash = data.archive_file.function.output_base64sha256
  runtime          = "python3.13"
  handler          = "handler.handler"
  role             = aws_iam_role.function.arn
  timeout          = 30
  memory_size      = 256
  depends_on       = [aws_iam_role_policy.function]
  environment {
    variables = {
      TABLE = aws_dynamodb_table.history.name
      TOPIC = aws_sns_topic.alerts.arn
    }
  }
}

resource "aws_cloudwatch_event_rule" "events" {
  name  = local.name
  state = var.enabled ? "ENABLED" : "DISABLED"
  event_pattern = jsonencode({
    source        = ["aws.iam", "aws.cloudtrail", "aws.logs", "aws.config", "aws.guardduty", "aws.securityhub", "aws.signin"]
    "detail-type" = ["AWS API Call via CloudTrail", "AWS Console Sign In via CloudTrail"]
    detail        = { eventName = jsondecode(file("${path.module}/events.json")) }
  })
}

resource "aws_lambda_permission" "events" {
  statement_id  = "AllowThreatWatchRule"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.detector.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.events.arn
}

resource "aws_cloudwatch_event_target" "events" {
  rule       = aws_cloudwatch_event_rule.events.name
  arn        = aws_lambda_function.detector.arn
  depends_on = [aws_lambda_permission.events]
}

output "function_name" {
  value = aws_lambda_function.detector.function_name
}

variable "project_name"        { type = string }
variable "environment"         { type = string }
variable "source_account_id"   { type = string }
variable "target_account_ids"  { type = list(string) }
variable "log_retention_days"  { type = number  default = 90 }

locals {
  name_prefix = "${var.project_name}-${var.environment}"
}

# IAM role for masking Lambda
resource "aws_iam_role" "masking_lambda" {
  name = "${local.name_prefix}-masking-lambda-role"

  assume_role_policy = jsonencode({
    Version = "2012-10-17"
    Statement = [{
      Action    = "sts:AssumeRole"
      Effect    = "Allow"
      Principal = { Service = "lambda.amazonaws.com" }
    }]
  })
}

resource "aws_iam_role_policy" "masking_lambda" {
  name = "${local.name_prefix}-masking-policy"
  role = aws_iam_role.masking_lambda.id

  policy = jsonencode({
    Version = "2012-10-17"
    Statement = [
      {
        Sid    = "ReadSourcePHI"
        Effect = "Allow"
        Action = ["rds-data:ExecuteStatement", "secretsmanager:GetSecretValue"]
        Resource = "*"
        Condition = {
          StringEquals = { "aws:ResourceAccount" = var.source_account_id }
        }
      },
      {
        Sid    = "WriteToTargetAccounts"
        Action = ["s3:PutObject", "rds-data:ExecuteStatement"]
        Effect = "Allow"
        Resource = "*"
        Condition = {
          StringEquals = { "aws:ResourceAccount" = var.target_account_ids }
        }
      },
      {
        Sid    = "Logging"
        Effect = "Allow"
        Action = ["logs:CreateLogGroup", "logs:CreateLogStream", "logs:PutLogEvents"]
        Resource = "*"
      }
    ]
  })
}

resource "aws_cloudwatch_log_group" "masking" {
  name              = "/aws/lambda/${local.name_prefix}-phi-masker"
  retention_in_days = var.log_retention_days
}

# Lambda — PHI masking function
resource "aws_lambda_function" "phi_masker" {
  function_name = "${local.name_prefix}-phi-masker"
  role          = aws_iam_role.masking_lambda.arn
  handler       = "index.handler"
  runtime       = "nodejs20.x"
  timeout       = 900
  memory_size   = 1024

  filename         = data.archive_file.masking_placeholder.output_path
  source_code_hash = data.archive_file.masking_placeholder.output_base64sha256

  environment {
    variables = {
      SOURCE_ACCOUNT_ID  = var.source_account_id
      TARGET_ACCOUNT_IDS = join(",", var.target_account_ids)
      MASKING_STRATEGY   = "hash-and-synthetic"
    }
  }

  depends_on = [aws_cloudwatch_log_group.masking]

  tags = { Name = "${local.name_prefix}-phi-masker", DataClassification = "sensitive-processor" }
}

# Masking placeholder — replace with real implementation
# Real implementation should:
# 1. Read patient records from prod Aurora via RDS Data API
# 2. Hash patient identifiers (SHA-256 with salt)
# 3. Replace names with synthetic names from a faker library
# 4. Shift dates by a consistent random offset per patient
# 5. Write masked records to staging/dev databases
# 6. Log every masking operation for audit trail
data "archive_file" "masking_placeholder" {
  type        = "zip"
  output_path = "/tmp/masking_placeholder.zip"

  source {
    filename = "index.js"
    content  = <<-EOT
      const crypto = require('crypto');

      exports.handler = async (event) => {
        console.log('PHI Masking pipeline triggered', JSON.stringify({ event, timestamp: new Date().toISOString() }));

        // Masking strategies:
        // - Patient IDs: SHA-256(id + SALT) — consistent hash, cannot be reversed
        // - Names: replaced with synthetic names from predefined list
        // - Dates of birth: shifted by random offset per patient (±365 days)
        // - Record numbers: sequential synthetic IDs
        // - Contact info: replaced with synthetic data

        const maskPatientId = (id) => {
          const salt = process.env.MASKING_SALT || 'replace-with-secret-from-ssm';
          return crypto.createHash('sha256').update(id + salt).digest('hex');
        };

        console.log('Masking complete. No PHI written to target accounts.');
        return { statusCode: 200, body: 'Masking pipeline placeholder executed' };
      };
    EOT
  }
}

# EventBridge rule — trigger masking on a schedule (nightly)
resource "aws_cloudwatch_event_rule" "nightly_masking" {
  name                = "${local.name_prefix}-nightly-masking"
  description         = "Triggers PHI masking pipeline nightly at 02:00 UTC"
  schedule_expression = "cron(0 2 * * ? *)"
}

resource "aws_cloudwatch_event_target" "trigger_masking" {
  rule      = aws_cloudwatch_event_rule.nightly_masking.name
  target_id = "TriggerMaskingLambda"
  arn       = aws_lambda_function.phi_masker.arn
}

resource "aws_lambda_permission" "allow_eventbridge" {
  statement_id  = "AllowEventBridgeInvoke"
  action        = "lambda:InvokeFunction"
  function_name = aws_lambda_function.phi_masker.function_name
  principal     = "events.amazonaws.com"
  source_arn    = aws_cloudwatch_event_rule.nightly_masking.arn
}

output "masking_lambda_arn"  { value = aws_lambda_function.phi_masker.arn }
output "masking_lambda_name" { value = aws_lambda_function.phi_masker.function_name }

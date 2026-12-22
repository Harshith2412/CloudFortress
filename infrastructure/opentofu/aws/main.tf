# Optional hosted single-VM deployment. NOT APPLIED. Every resource is gated by var.deploy_enabled (default false).
provider "aws" {
  region = var.region
  default_tags {
    tags = { project = "cloudfortress", environment = "lab" }
  }
}

locals {
  n = var.deploy_enabled ? 1 : 0
}

resource "aws_vpc" "lab" {
  count                = local.n
  cidr_block           = "10.100.0.0/16"
  enable_dns_hostnames = true
}

resource "aws_subnet" "mgmt" {
  count      = local.n
  vpc_id     = aws_vpc.lab[0].id
  cidr_block = "10.100.50.0/24"
}

resource "aws_subnet" "data" {
  count      = local.n
  vpc_id     = aws_vpc.lab[0].id
  cidr_block = "10.100.30.0/24"
}

resource "aws_security_group" "mgmt" {
  count       = local.n
  name        = "cf-mgmt"
  description = "CloudFortress management: admin CIDR only; default deny"
  vpc_id      = aws_vpc.lab[0].id
  ingress {
    description = "SSH from admin CIDR"
    from_port   = 22
    to_port     = 22
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
  ingress {
    description = "HTTPS from admin CIDR"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = [var.admin_cidr]
  }
  egress {
    description = "HTTPS egress for package updates"
    from_port   = 443
    to_port     = 443
    protocol    = "tcp"
    cidr_blocks = ["0.0.0.0/0"]
  }
}

data "aws_ami" "ubuntu" {
  count       = local.n
  most_recent = true
  owners      = ["099720109477"]
  filter {
    name   = "name"
    values = ["ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-amd64-server-*"]
  }
}

resource "aws_instance" "cf" {
  count                       = local.n
  ami                         = data.aws_ami.ubuntu[0].id
  instance_type               = var.instance_type
  subnet_id                   = aws_subnet.mgmt[0].id
  vpc_security_group_ids      = [aws_security_group.mgmt[0].id]
  associate_public_ip_address = false
  user_data                   = file("${path.module}/../../cloud-init/user-data.yaml")
  metadata_options {
    http_tokens = "required"
  }
  root_block_device {
    encrypted   = true
    volume_size = 20
  }
}

resource "aws_budgets_budget" "cf" {
  count        = var.deploy_enabled && var.budget_email != "" ? 1 : 0
  name         = "cloudfortress-lab"
  budget_type  = "COST"
  limit_amount = tostring(var.monthly_budget_usd)
  limit_unit   = "USD"
  time_unit    = "MONTHLY"
  notification {
    comparison_operator        = "GREATER_THAN"
    threshold                  = 80
    threshold_type             = "PERCENTAGE"
    notification_type          = "FORECASTED"
    subscriber_email_addresses = [var.budget_email]
  }
}

output "instance_private_ip" {
  value = var.deploy_enabled ? aws_instance.cf[0].private_ip : null
}

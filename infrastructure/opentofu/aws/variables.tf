variable "deploy_enabled" {
  description = "Must be explicitly set to true to create any resource. Default false: plan shows zero resources."
  type        = bool
  default     = false
}
variable "region" {
  type    = string
  default = "us-east-1"
}
variable "admin_cidr" {
  description = "Single trusted admin CIDR for SSH/HTTPS to the management subnet (no 0.0.0.0/0)."
  type        = string
  validation {
    condition     = var.admin_cidr != "0.0.0.0/0" && can(cidrhost(var.admin_cidr, 0))
    error_message = "admin_cidr must be a specific CIDR, not 0.0.0.0/0."
  }
}
variable "instance_type" {
  type    = string
  default = "t3.small"
}
variable "monthly_budget_usd" {
  type    = number
  default = 20
}
variable "budget_email" {
  type    = string
  default = ""
}

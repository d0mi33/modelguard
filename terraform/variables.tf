# -----------------------------------------------------------------------------
# variables.tf - Input variables for the ModelGuard EKS deployment
# -----------------------------------------------------------------------------

variable "region" {
  description = "AWS region for all resources"
  type        = string
  default     = "us-east-1"
}

variable "cluster_name" {
  description = "Name of the EKS cluster and resource prefix"
  type        = string
  default     = "modelguard"
}

variable "cluster_version" {
  description = "Kubernetes version for the EKS cluster"
  type        = string
  default     = "1.31"
}

variable "node_instance_type" {
  description = "EC2 instance type for the managed node group"
  type        = string
  default     = "t3.medium"
}

variable "node_count" {
  description = "Desired number of worker nodes"
  type        = number
  default     = 2

  validation {
    condition     = var.node_count >= 1 && var.node_count <= 5
    error_message = "node_count must be between 1 and 5."
  }
}

variable "environment" {
  description = "Deployment environment (dev, staging, prod)"
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "ecr_repo_names" {
  description = "List of ECR repository names for ModelGuard container images"
  type        = list(string)
  default = [
    "modelguard-api",
    "modelguard-scanner",
    "modelguard-tester",
    "modelguard-webhook",
  ]
}

variable "tags" {
  description = "Additional tags applied to every resource via the AWS provider default_tags"
  type        = map(string)
  default = {
    Project     = "modelguard"
    ManagedBy   = "terraform"
  }
}

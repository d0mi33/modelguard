# -----------------------------------------------------------------------------
# outputs.tf - Values needed by CI/CD and Helm deploys
# -----------------------------------------------------------------------------

output "cluster_endpoint" {
  description = "EKS cluster API endpoint"
  value       = aws_eks_cluster.this.endpoint
}

output "cluster_name" {
  description = "EKS cluster name"
  value       = aws_eks_cluster.this.name
}

output "cluster_ca" {
  description = "Base64-encoded cluster CA certificate"
  value       = aws_eks_cluster.this.certificate_authority[0].data
  sensitive   = true
}

output "ecr_repository_urls" {
  description = "Map of ECR repository name to URL"
  value       = { for name, repo in aws_ecr_repository.this : name => repo.repository_url }
}

output "s3_bucket_name" {
  description = "S3 bucket for ML model storage"
  value       = aws_s3_bucket.models.id
}

output "kubeconfig_command" {
  description = "Command to configure kubectl for this cluster"
  value       = "aws eks update-kubeconfig --region ${var.region} --name ${aws_eks_cluster.this.name}"
}

output "irsa_api_role_arn" {
  description = "IAM role ARN for the modelguard-api service account (IRSA)"
  value       = aws_iam_role.irsa_api.arn
}

output "irsa_jobs_role_arn" {
  description = "IAM role ARN for the modelguard-jobs service account (IRSA)"
  value       = aws_iam_role.irsa_jobs.arn
}

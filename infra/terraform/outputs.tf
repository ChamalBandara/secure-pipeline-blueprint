output "service_url" {
  description = "Cloud Run service endpoint URL."
  value       = google_cloud_run_v2_service.app.uri
}

output "artifact_registry_repository" {
  description = "Artifact Registry repository ID for container images."
  value       = google_artifact_registry_repository.containers.id
}

output "workload_identity_provider" {
  description = "Workload Identity Provider resource name for GitHub Actions OIDC auth."
  value       = google_iam_workload_identity_pool_provider.github.name
}

output "ci_deployer_service_account" {
  description = "Service account email impersonated by GitHub Actions."
  value       = google_service_account.ci_deployer.email
}

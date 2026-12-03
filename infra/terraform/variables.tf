variable "project_id" {
  description = "Target Google Cloud project ID."
  type        = string

  validation {
    condition     = can(regex("^[a-z][a-z0-9-]{4,28}[a-z0-9]$", var.project_id))
    error_message = "project_id must be a valid GCP project ID (6-30 lowercase letters, digits, or hyphens)."
  }
}

variable "region" {
  description = "GCP region for Artifact Registry and Cloud Run."
  type        = string
  default     = "europe-west2"
}

variable "environment" {
  description = "Deployment environment label (dev, staging, prod)."
  type        = string
  default     = "dev"

  validation {
    condition     = contains(["dev", "staging", "prod"], var.environment)
    error_message = "environment must be one of: dev, staging, prod."
  }
}

variable "service_name" {
  description = "Name of the Cloud Run service and supporting resources."
  type        = string
  default     = "secure-pipeline-svc"
}

variable "image_uri" {
  description = "Pinned container image digest URI to deploy on Cloud Run."
  type        = string

  validation {
    condition     = !endswith(var.image_uri, ":latest")
    error_message = "image_uri must not use the mutable :latest tag; pin by immutable tag or @sha256 digest."
  }
}

variable "github_repository" {
  description = "Exact GitHub repository allowed to assume the deployer SA via OIDC (owner/repo)."
  type        = string

  validation {
    condition     = can(regex("^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$", var.github_repository))
    error_message = "github_repository must follow the format 'owner/repo'."
  }
}

variable "ingress_setting" {
  description = "Cloud Run ingress policy (defaults to internal load balancer for least-privilege exposure)."
  type        = string
  default     = "INGRESS_TRAFFIC_INTERNAL_LOAD_BALANCER"
}

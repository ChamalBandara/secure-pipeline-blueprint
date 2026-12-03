locals {
  common_labels = {
    environment = var.environment
    managed_by  = "terraform"
    blueprint   = "secure-pipeline-blueprint"
  }
}

# -----------------------------------------------------------------------------
# 1. Dedicated Least-Privilege Service Accounts (Zero Static JSON Keys)
# -----------------------------------------------------------------------------
resource "google_service_account" "runtime" {
  account_id   = "${var.service_name}-rt"
  display_name = "Cloud Run Runtime SA (${var.environment})"
  description  = "Dedicated least-privilege runtime identity for ${var.service_name}."
}

resource "google_service_account" "ci_deployer" {
  account_id   = "${var.service_name}-ci"
  display_name = "GitHub Actions OIDC Deployer SA (${var.environment})"
  description  = "Keyless CI/CD deployment identity bound via Workload Identity Federation."
}

# -----------------------------------------------------------------------------
# 2. Artifact Registry (Immutable Tags + Vulnerability Hygiene)
# -----------------------------------------------------------------------------
resource "google_artifact_registry_repository" "containers" {
  location      = var.region
  repository_id = "${var.service_name}-images"
  description   = "Container repository for ${var.service_name} (${var.environment})."
  format        = "DOCKER"
  labels        = local.common_labels

  docker_config {
    immutable_tags = true
  }
}

# Allow CI deployer to push container images only to this repository.
resource "google_artifact_registry_repository_iam_member" "ci_writer" {
  location   = google_artifact_registry_repository.containers.location
  repository = google_artifact_registry_repository.containers.name
  role       = "roles/artifactregistry.writer"
  member     = "serviceAccount:${google_service_account.ci_deployer.email}"
}

# Allow runtime SA to pull container images only from this repository.
resource "google_artifact_registry_repository_iam_member" "runtime_reader" {
  location   = google_artifact_registry_repository.containers.location
  repository = google_artifact_registry_repository.containers.name
  role       = "roles/artifactregistry.reader"
  member     = "serviceAccount:${google_service_account.runtime.email}"
}

# -----------------------------------------------------------------------------
# 3. GitHub Actions Workload Identity Federation (Keyless OIDC)
# -----------------------------------------------------------------------------
resource "google_iam_workload_identity_pool" "github" {
  workload_identity_pool_id = "${var.service_name}-gh-pool"
  display_name              = "GitHub Actions OIDC Pool"
  description               = "Federated identity pool eliminating long-lived GCP JSON keys."
}

resource "google_iam_workload_identity_pool_provider" "github" {
  workload_identity_pool_id          = google_iam_workload_identity_pool.github.workload_identity_pool_id
  workload_identity_pool_provider_id = "github-oidc"
  display_name                       = "GitHub Actions OIDC Provider"

  oidc {
    issuer_uri = "https://token.actions.githubusercontent.com"
  }

  attribute_mapping = {
    "google.subject"       = "assertion.sub"
    "attribute.actor"      = "assertion.actor"
    "attribute.repository" = "assertion.repository"
    "attribute.ref"        = "assertion.ref"
  }

  # Restrict token exchange strictly to the exact repository and main branch.
  attribute_condition = "assertion.repository == '${var.github_repository}' && assertion.ref == 'refs/heads/main'"
}

resource "google_service_account_iam_member" "github_wif_binding" {
  service_account_id = google_service_account.ci_deployer.name
  role               = "roles/iam.workloadIdentityUser"
  member             = "principalSet://iam.googleapis.com/${google_iam_workload_identity_pool.github.name}/attribute.repository/${var.github_repository}"
}

# Least-privilege deploy permissions: deploy Cloud Run revisions and act only as runtime SA.
resource "google_project_iam_member" "ci_run_developer" {
  project = var.project_id
  role    = "roles/run.developer"
  member  = "serviceAccount:${google_service_account.ci_deployer.email}"
}

resource "google_service_account_iam_member" "ci_act_as_runtime" {
  service_account_id = google_service_account.runtime.name
  role               = "roles/iam.serviceAccountUser"
  member             = "serviceAccount:${google_service_account.ci_deployer.email}"
}

# -----------------------------------------------------------------------------
# 4. Hardened Cloud Run v2 Service
# -----------------------------------------------------------------------------
resource "google_cloud_run_v2_service" "app" {
  name                = "${var.service_name}-${var.environment}"
  location            = var.region
  ingress             = var.ingress_setting
  deletion_protection = var.environment == "prod"
  labels              = local.common_labels

  template {
    service_account = google_service_account.runtime.email

    scaling {
      min_instance_count = 0
      max_instance_count = 5
    }

    containers {
      image = var.image_uri

      ports {
        container_port = 8080
      }

      resources {
        limits = {
          cpu    = "1"
          memory = "512Mi"
        }
        cpu_idle = true
      }

      env {
        name  = "APP_ENV"
        value = var.environment
      }

      env {
        name  = "SERVICE_NAME"
        value = var.service_name
      }

      startup_probe {
        http_get {
          path = "/readyz"
          port = 8080
        }
        initial_delay_seconds = 2
        period_seconds        = 5
        failure_threshold     = 3
      }

      liveness_probe {
        http_get {
          path = "/healthz"
          port = 8080
        }
        period_seconds    = 30
        failure_threshold = 3
      }
    }
  }
}

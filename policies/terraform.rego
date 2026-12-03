package main

import rego.v1

# Deny creation of static GCP service account keys (enforce OIDC / WIF instead).
deny contains msg if {
	some name
	input.resource.google_service_account_key[name]
	msg := sprintf("TF001: Static service account key '%s' is forbidden; use Workload Identity Federation (OIDC).", [name])
}

# Deny overly permissive primitive IAM roles (Owner / Editor).
deny contains msg if {
	some name
	binding := input.resource.google_project_iam_member[name]
	binding.role in {"roles/owner", "roles/editor"}
	msg := sprintf("TF002: IAM binding '%s' uses overly broad role '%s'; enforce least-privilege roles.", [name, binding.role])
}

# Deny Artifact Registry repositories without immutable tags enabled.
deny contains msg if {
	some name
	repo := input.resource.google_artifact_registry_repository[name]
	not repo.docker_config.immutable_tags == true
	msg := sprintf("TF003: Artifact Registry '%s' must enable docker_config.immutable_tags = true.", [name])
}

# Deny Cloud Run v2 services that omit a dedicated runtime service account.
deny contains msg if {
	some name
	svc := input.resource.google_cloud_run_v2_service[name]
	not svc.template.service_account
	msg := sprintf("TF004: Cloud Run service '%s' must specify a dedicated least-privilege service_account.", [name])
}

# Deny Workload Identity Pool Providers without an attribute_condition restriction.
deny contains msg if {
	some name
	provider := input.resource.google_iam_workload_identity_pool_provider[name]
	not provider.attribute_condition
	msg := sprintf("TF005: Workload Identity Provider '%s' must restrict token exchange with attribute_condition.", [name])
}

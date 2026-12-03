package main

import rego.v1

# Conftest HCL2 parses resource and nested blocks as arrays; normalise safely.
as_list(x) := x if is_array(x)
as_list(x) := [x] if not is_array(x)

# Deny creation of static GCP service account keys (enforce OIDC / WIF instead).
deny contains msg if {
	some name
	input.resource.google_service_account_key[name]
	msg := sprintf("TF001: Static service account key '%s' is forbidden; use Workload Identity Federation (OIDC).", [name])
}

# Deny overly permissive primitive IAM roles (Owner / Editor).
deny contains msg if {
	some name
	binding := as_list(input.resource.google_project_iam_member[name])[_]
	binding.role in {"roles/owner", "roles/editor"}
	msg := sprintf("TF002: IAM binding '%s' uses overly broad role '%s'; enforce least-privilege roles.", [name, binding.role])
}

has_immutable_tags(repo) if {
	cfg := as_list(repo.docker_config)[_]
	cfg.immutable_tags == true
}

# Deny Artifact Registry repositories without immutable tags enabled.
deny contains msg if {
	some name
	repo := as_list(input.resource.google_artifact_registry_repository[name])[_]
	not has_immutable_tags(repo)
	msg := sprintf("TF003: Artifact Registry '%s' must enable docker_config.immutable_tags = true.", [name])
}

has_dedicated_service_account(svc) if {
	tpl := as_list(svc.template)[_]
	is_string(tpl.service_account)
	count(tpl.service_account) > 0
}

# Deny Cloud Run v2 services that omit a dedicated runtime service account.
deny contains msg if {
	some name
	svc := as_list(input.resource.google_cloud_run_v2_service[name])[_]
	not has_dedicated_service_account(svc)
	msg := sprintf("TF004: Cloud Run service '%s' must specify a dedicated least-privilege service_account.", [name])
}

# Deny Workload Identity Pool Providers without an attribute_condition restriction.
deny contains msg if {
	some name
	provider := as_list(input.resource.google_iam_workload_identity_pool_provider[name])[_]
	not provider.attribute_condition
	msg := sprintf("TF005: Workload Identity Provider '%s' must restrict token exchange with attribute_condition.", [name])
}

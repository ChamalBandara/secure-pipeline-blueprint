"""Structural security tests validating IaC, policies, Docker, and CI blueprints."""

from __future__ import annotations

import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


class TestBlueprintSecurityInvariants(unittest.TestCase):
    def test_terraform_enforces_oidc_and_least_privilege(self) -> None:
        tf_main = (ROOT / "infra" / "terraform" / "main.tf").read_text(encoding="utf-8")
        self.assertNotIn("google_service_account_key", tf_main)
        self.assertNotIn("roles/owner", tf_main)
        self.assertNotIn("roles/editor", tf_main)
        self.assertIn("google_iam_workload_identity_pool_provider", tf_main)
        self.assertIn("attribute_condition", tf_main)
        self.assertIn("immutable_tags = true", tf_main)
        self.assertIn("service_account = google_service_account.runtime.email", tf_main)

    def test_dockerfile_enforces_pinned_base_non_root_and_healthcheck(self) -> None:
        df = (ROOT / "app" / "Dockerfile").read_text(encoding="utf-8")
        self.assertIn("FROM python:3.12.8-slim", df)
        self.assertNotIn(":latest", df)
        self.assertIn("USER 10001:10001", df)
        self.assertIn("HEALTHCHECK", df)

    def test_opa_policies_use_rego_v1_rules(self) -> None:
        tf_rego = (ROOT / "policies" / "terraform.rego").read_text(encoding="utf-8")
        dk_rego = (ROOT / "policies" / "dockerfile.rego").read_text(encoding="utf-8")
        for policy in (tf_rego, dk_rego):
            self.assertIn("import rego.v1", policy)
            self.assertIn("deny contains msg if", policy)

    def test_ci_pipelines_include_all_devsecops_gates(self) -> None:
        reusable = (
            ROOT / ".github" / "workflows" / "reusable-devsecops.yml"
        ).read_text(encoding="utf-8")
        jenkins = (ROOT / "jenkins" / "Jenkinsfile").read_text(encoding="utf-8")

        for gate in ("gitleaks", "semgrep", "terraform", "conftest", "trivy", "cyclonedx"):
            self.assertIn(gate, reusable.lower(), f"Missing {gate} in GitHub reusable workflow")
            self.assertIn(gate, jenkins.lower(), f"Missing {gate} in Jenkinsfile")


if __name__ == "__main__":
    unittest.main()

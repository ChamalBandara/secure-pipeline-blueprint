# Security Policy

## Reporting a Vulnerability

Do **not** open a public issue for security vulnerabilities.
Report privately via GitHub's private vulnerability reporting feature or contact the repository owner with reproduction details.

## Built-In Security Guarantees
- **Zero Static Cloud Keys:** GCP deployments use Workload Identity Federation (OIDC) scoped to an exact repository and `refs/heads/main`.
- **Least-Privilege IAM:** Dedicated runtime and deployer service accounts; OPA Conftest blocks `roles/owner`, `roles/editor`, and `google_service_account_key`.
- **Hardened Containers:** Non-root UID `10001`, pinned Python base image, built-in `HEALTHCHECK`, and automated Trivy image + CycloneDX SBOM checks.
- **Zero Hardcoded Secrets:** Enforced locally via `.pre-commit-config.yaml` and in CI via Gitleaks and Trivy secret scanning.

# secure-pipeline-blueprint

**Production-grade DevSecOps reference architecture** combining **Terraform IaC (GCP)**, **keyless GitHub Actions OIDC**, **OPA Conftest Policy-as-Code**, **reusable GitHub Actions workflows**, **Jenkins Secure SDLC**, and a **hardened non-root containerised microservice**.

---

## Problem Statement

Many engineering teams wire security scanners together ad hoc—using static cloud service-account keys, mutable `:latest` Docker images, overly broad IAM roles, and inconsistent CI gates across repositories.

`secure-pipeline-blueprint` provides a clean, copy-and-adopt **Secure SDLC reference platform** that enforces security from pre-commit through Terraform IaC, Policy-as-Code, container scanning, and CycloneDX SBOM generation—implemented in parallel for both **GitHub Actions** and **Jenkins**.

---

## Architecture

```mermaid
flowchart LR
    Dev["Developer PR\n(pre-commit: Gitleaks)"] --> CI["CI/CD Orchestrator\nGitHub Actions Reusable Workflow / Jenkins"]
    CI --> Tests["Unit & Blueprint Tests\nPython 3.11-3.13"]
    CI --> Secrets["Secret Detection\nGitleaks"]
    CI --> SAST["SAST\nSemgrep Custom Rules"]
    CI --> IaC["Terraform fmt/validate\n+ OPA Conftest (Rego v1)"]
    CI --> TrivyFS["Trivy FS & IaC Scan\nSARIF Upload"]
    CI --> Build["Hardened Docker Build\nNon-Root UID 10001"]
    Build --> TrivyImg["Trivy Container Scan\n+ CycloneDX 1.5 SBOM"]
    TrivyImg --> Deploy["Keyless GCP Deployment\nWorkload Identity Federation (OIDC)\nArtifact Registry -> Cloud Run v2"]
```

---

## Security Gate Matrix

| Gate | Tooling | GitHub Actions | Jenkins | What It Blocks |
| :--- | :--- | :---: | :---: | :--- |
| **Secret Detection** | Gitleaks + pre-commit | ✓ | ✓ | Hardcoded API keys, private keys, tokens |
| **SAST** | Semgrep (`policies/semgrep-rules.yml`) | ✓ | ✓ | `eval`/`exec`, `shell=True`, unsafe `yaml.load` / `pickle` |
| **IaC Validation** | Terraform `fmt` + `validate` | ✓ | ✓ | Formatting drift and invalid GCP provider schemas |
| **Policy-as-Code** | OPA Conftest (`policies/*.rego`) | ✓ | ✓ | Static SA keys (`TF001`), `Owner`/`Editor` IAM (`TF002`), mutable tags (`TF003`), missing runtime SA (`TF004`), unconditioned OIDC (`TF005`), root or `:latest` Dockerfiles (`DK001`–`DK005`) |
| **IaC & Container CVE Scan** | Trivy (`v0.36.0`) | ✓ | ✓ | HIGH/CRITICAL CVEs and cloud/Docker misconfigurations |
| **SBOM & Code Scanning** | CycloneDX 1.5 + SARIF | ✓ | ✓ | Missing supply-chain inventory; uploads SARIF to GitHub Security |

---

## Repository Structure

```text
secure-pipeline-blueprint/
├── .github/workflows/
│   ├── ci-devsecops.yml           # Repository CI calling the reusable workflow
│   └── reusable-devsecops.yml     # Reusable workflow_call template for any repo
├── app/
│   ├── server.py                  # Zero-dependency hardened Python HTTP microservice
│   └── Dockerfile                 # Non-root UID 10001, pinned base, HEALTHCHECK
├── infra/terraform/
│   ├── versions.tf                # Pinned Terraform & Google provider versions
│   ├── variables.tf               # Validated inputs (rejects :latest image URIs)
│   ├── main.tf                    # Cloud Run v2, immutable Artifact Registry, OIDC WIF
│   ├── outputs.tf                 # Non-sensitive deployment outputs
│   └── terraform.tfvars.example   # Safe example configuration (no secrets)
├── jenkins/
│   └── Jenkinsfile                # Declarative Jenkins Secure SDLC equivalent
├── policies/
│   ├── terraform.rego             # OPA Rego v1 guardrails for GCP IaC
│   ├── dockerfile.rego            # OPA Rego v1 guardrails for container builds
│   └── semgrep-rules.yml          # Custom Python SAST rules
├── tests/
│   ├── test_server.py             # HTTP integration & security header tests
│   └── test_blueprint_validation.py # IaC, policy, and pipeline invariant checks
└── .pre-commit-config.yaml        # Local developer secret & hygiene hooks
```

---

## Quickstart & Usage

### 1. Run Local Unit & Security Invariant Tests
Requires **Python 3.11+** (no external runtime dependencies):
```bash
git clone https://github.com/ChamalBandara/secure-pipeline-blueprint.git
cd secure-pipeline-blueprint
python3 -m unittest discover -s tests -v
```

### 2. Run the Hardened Microservice Locally
```bash
python3 -m app.server
curl -i http://127.0.0.1:8080/healthz
```

### 3. Call the Reusable DevSecOps Workflow from Another Repository
```yaml
jobs:
  security:
    uses: ChamalBandara/secure-pipeline-blueprint/.github/workflows/reusable-devsecops.yml@main
    with:
      terraform-dir: "infra/terraform"
      dockerfile-path: "app/Dockerfile"
      scan-severity: "HIGH,CRITICAL"
```

### 4. Validate Terraform & OPA Policies Locally
```bash
cd infra/terraform
terraform fmt -check -recursive
terraform init -backend=false
terraform validate

# Policy-as-Code via Conftest (OPA)
conftest test infra/terraform --policy policies/terraform.rego --parser hcl2
conftest test app/Dockerfile --policy policies/dockerfile.rego --parser dockerfile
```

### 5. Build & Run the Hardened Container
```bash
docker build -f app/Dockerfile -t secure-pipeline-blueprint:local .
docker run --rm -p 8080:8080 --read-only secure-pipeline-blueprint:local
```

---

## Security & Threat Model Highlights

- **Eliminates Static Cloud Keys:** Uses GCP Workload Identity Federation (`google_iam_workload_identity_pool_provider`) locked down by `attribute_condition` to an exact `owner/repo` and `refs/heads/main`.
- **Immutable Supply Chain:** Artifact Registry enforces `immutable_tags = true`, Terraform variables reject `:latest`, and Trivy generates a **CycloneDX 1.5 SBOM** per build.
- **Least-Privilege Execution:** Separate Cloud Run runtime and CI deployer service accounts; container runs as unprivileged UID `10001` with strict HTTP security headers (`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `CSP`).

---

## Known Limitations

- **Terraform Plan/Apply Not Executed in Public CI:** CI validates formatting, provider schemas (`terraform init -backend=false && terraform validate`), OPA policies, and Trivy IaC rules without connecting to a live billed GCP project.
- **Cosign Keyless Signing & SLSA Attestation:** Planned for the follow-up Tier 2 repository (`slsa-kube-supplychain`).
- **Jenkinsfile Verification:** The declarative `Jenkinsfile` mirrors the tested GitHub Actions stages, but requires a Jenkins agent with Docker socket access to execute end-to-end.

---

## Roadmap

- [ ] Add AWS ECS/ECR Terraform module parity alongside GCP Cloud Run
- [ ] Add Sigstore Cosign keyless image signing & SLSA provenance verification
- [ ] Add Trivy/Checkov drift-detection scheduled workflow
- [ ] Add OpenTelemetry metrics & structured JSON log exporter

---

## License

MIT — see [LICENSE](LICENSE).

# 🔐 DevSecOps Pipeline Demo

[![Security Pipeline](https://img.shields.io/badge/Security-Pipeline-brightgreen?logo=github-actions)](https://github.com/Sushanta175/devsecops-pipeline-demo/actions)
[![Trivy](https://img.shields.io/badge/Trivy-Container%20Scan-blue?logo=aquasecurity)](https://trivy.dev/)
[![Checkov](https://img.shields.io/badge/Checkov-IaC%20Scan-purple?logo=terraform)](https://www.checkov.io/)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](./LICENSE)

> A production-grade CI/CD pipeline demonstrating **security-first DevSecOps practices** — integrating SAST, SCA, container scanning, IaC security, and secret detection as automated gates in GitHub Actions.

---

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────┐
│                    GitHub Actions Pipeline                   │
├─────────────┬──────────────┬──────────────┬─────────────────┤
│  🔍 SAST    │  📦 SCA      │  🐳 Container│  🏗️ IaC        │
│  Bandit     │  Snyk        │  Trivy       │  Checkov        │
│  (Python)   │  (Deps)      │  (Docker)    │  (Terraform)    │
├─────────────┴──────────────┴──────────────┴─────────────────┤
│                    🔑 Secret Detection                       │
│                    Gitleaks + trufflehog                     │
├─────────────────────────────────────────────────────────────┤
│                    📊 SBOM Generation                        │
│                    Syft (SPDX format)                        │
└─────────────────────────────────────────────────────────────┘
```

## 🛡️ Security Tools Integrated

| Tool | Category | Purpose | Gate Type |
|------|----------|---------|-----------|
| **Trivy** | Container Security | Scans Docker images for OS & library CVEs | ❌ Blocks merge on HIGH/CRITICAL |
| **Checkov** | IaC Security | Validates Terraform for misconfigurations | ❌ Blocks merge on FAILED checks |
| **Bandit** | SAST | Static analysis for Python security issues | ❌ Blocks merge on HIGH severity |
| **Snyk** | SCA / Dependency | Scans dependencies for known CVEs | ⚠️ Warning (non-blocking) |
| **Gitleaks** | Secret Detection | Prevents hardcoded secrets from being committed | ❌ Blocks merge |
| **Syft** | SBOM | Generates Software Bill of Materials | 📄 Artifact only |

## 📁 Project Structure

```
devsecops-pipeline-demo/
├── .github/
│   └── workflows/
│       └── security-pipeline.yml    # Main CI/CD + security pipeline
├── app/
│   ├── main.py                      # Flask API (secure coding patterns)
│   ├── requirements.txt             # Pinned dependencies
│   └── tests/
│       └── test_main.py             # Security-aware unit tests
├── terraform/
│   ├── main.tf                      # AWS infra (S3, IAM, Security Groups)
│   ├── variables.tf                 # Parameterized configuration
│   └── outputs.tf                   # Output definitions
├── scripts/
│   └── vulnerability_report.py      # Automated CVE triage script
├── Dockerfile                       # Multi-stage, non-root, hardened
├── .trivyignore                     # Accepted risk CVEs with justification
├── .gitleaks.toml                   # Secret detection rules
├── .pre-commit-config.yaml          # Pre-commit hooks (Checkov, Bandit)
├── .bandit                          # Bandit SAST configuration
├── SECURITY.md                      # Security policy & disclosure
└── README.md
```

## 🚀 Quick Start

### Prerequisites
- Docker 20.10+
- Python 3.11+
- Terraform 1.5+
- [pre-commit](https://pre-commit.com/) (`pip install pre-commit`)

### Run Locally

```bash
# Clone
git clone https://github.com/Sushanta175/devsecops-pipeline-demo.git
cd devsecops-pipeline-demo

# Install pre-commit hooks (runs Checkov + Bandit on every commit)
pre-commit install

# Build secure Docker image
docker build -t devsecops-demo:latest .

# Run container
docker run -p 8080:8080 --read-only --cap-drop ALL devsecops-demo:latest

# Run Trivy scan locally
trivy image --severity HIGH,CRITICAL devsecops-demo:latest

# Run Checkov on Terraform
checkov -d terraform/

# Run Bandit SAST
bandit -r app/ -c .bandit
```

### Run Security Pipeline Locally

```bash
# Run the full vulnerability report
python scripts/vulnerability_report.py --image devsecops-demo:latest --terraform-dir terraform/
```

## 🔧 Pipeline Behavior

### On Every Pull Request:
1. **Secret Detection** → Gitleaks scans for leaked credentials
2. **SAST** → Bandit analyzes Python source for security anti-patterns
3. **Dependency Scan** → Snyk checks `requirements.txt` for vulnerable packages
4. **Docker Build** → Multi-stage build with security hardening
5. **Container Scan** → Trivy scans the built image for CVEs
6. **IaC Scan** → Checkov validates all Terraform configurations
7. **SBOM** → Syft generates a Software Bill of Materials

### Security Gate Policy:
- 🔴 **HIGH/CRITICAL CVEs** → Pipeline FAILS, merge blocked
- 🟡 **MEDIUM CVEs** → Warning in PR comment, merge allowed
- 🟢 **LOW CVEs** → Logged for tracking, no action required

## 📜 License

MIT License — see [LICENSE](./LICENSE) for details.

## 👤 Author

**Sushanta Sahu** — [GitHub](https://github.com/Sushanta175) | [LinkedIn](https://linkedin.com/in/sushantasahu)

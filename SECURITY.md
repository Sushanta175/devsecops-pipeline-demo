# Security Policy

## Supported Versions

| Version | Supported          |
|---------|--------------------|
| 1.x     | ✅ Actively supported |
| 0.x     | ❌ No longer supported |

## Reporting a Vulnerability

If you discover a security vulnerability in this project, please report it responsibly.

**Contact:** [sushantasahu175@gmail.com](mailto:sushantasahu175@gmail.com)

**Response SLA:**
- **Acknowledgment:** Within 48 hours of report
- **Initial Assessment:** Within 5 business days
- **Remediation:** Based on severity (Critical: 7 days, High: 14 days, Medium: 30 days)

**Responsible Disclosure:**
Please do NOT open a public GitHub issue for security vulnerabilities. Use the email above for private disclosure. We will credit you in the security advisory once a fix is released.

## Security Update Process

1. Vulnerability is reported or discovered via automated scanning
2. Security team triages and assigns severity (CVSS 3.1)
3. Fix is developed and tested in an isolated branch
4. Fix is reviewed and merged via the standard security pipeline
5. Security advisory is published with CVE assignment (if applicable)

## Security Tools Used in This Project

| Tool | Purpose | Integration Point |
|------|---------|-------------------|
| **Trivy** | Container image CVE scanning | GitHub Actions CI, pre-deploy gate |
| **Checkov** | IaC security misconfiguration detection | GitHub Actions CI, pre-commit hook |
| **Bandit** | Python SAST (static analysis) | GitHub Actions CI, pre-commit hook |
| **Gitleaks** | Hardcoded secret detection | GitHub Actions CI, pre-commit hook |
| **pip-audit** | Python dependency vulnerability scan | GitHub Actions CI |
| **Syft** | SBOM generation (SPDX format) | GitHub Actions CI |

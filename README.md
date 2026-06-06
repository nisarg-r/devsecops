# DevSecOps CI/CD Pipeline

End-to-end DevSecOps pipeline for a containerised fintech application built on GitHub Actions and AWS ECR. Security is enforced at every stage of the delivery lifecycle — from dependency scanning to automated AI-driven remediation — aligned to the SEBI Cybersecurity and Cyber Resilience Framework (CSCRF).

---

## Architecture Overview

```
 Developer Push / PR
        │
        ▼
┌─────────────────┐
│  Job 1: Build   │  Docker multi-stage build (builder + runtime)
│  Docker Image   │  Non-root user, pinned base image, HEALTHCHECK
└────────┬────────┘
         │  (image artifact passed to parallel scan jobs)
         ├──────────────────────────────────┐
         ▼                                  ▼
┌─────────────────┐              ┌──────────────────────┐
│  Job 2: Trivy   │              │  Job 3: OWASP         │
│  Container Scan │              │  Dependency-Check     │
│  (CRITICAL/HIGH)│              │  (CVSS ≥ 7.0 block)  │
└────────┬────────┘              └──────────┬───────────┘
         │                                  │
         └──────────────┬───────────────────┘
                        ▼
         ┌──────────────────────────────┐
         │  Job 4: SEBI CSCRF Gate     │  Aggregates both scan reports.
         │  (Policy Enforcement)        │  Enforces thresholds. Writes
         │                              │  signed audit report to artifact.
         └──────┬─────────────┬─────────┘
                │             │
          FAILED │             │ PASSED
                ▼             ▼
   ┌────────────────┐   ┌─────────────────────┐
   │  Job 5: AI     │   │  Job 6: Push to      │
   │  Remediation   │   │  Amazon ECR          │
   │  Agent         │   │  (main branch only)  │
   │                │   │  OIDC auth — no      │
   │  Parses CVEs → │   │  static AWS keys     │
   │  LLM patch  →  │   └─────────────────────┘
   │  Opens PR      │
   └────────────────┘
```

---

## Repository Structure

```
.
├── .github/
│   └── workflows/
│       └── devsecops.yml          # Full CI/CD pipeline definition
├── scripts/
│   ├── ai_remediation.py          # GenAI remediation agent
│   ├── sebi_cscrf_policy_gate.py  # Automated CSCRF compliance gate
│   └── requirements-scripts.txt   # Pipeline script dependencies
├── security/
│   ├── owasp/
│   │   └── suppressions.xml       # Reviewed OWASP false-positive suppressions
│   └── cscrf_audit_report.json    # Generated per-run audit report (gitignored)
├── src/
│   ├── app.py                     # Flask application
│   └── requirements.txt           # Application dependencies (pinned)
├── Dockerfile                     # Multi-stage, hardened container definition
└── README.md
```

---

## Pipeline Jobs

### Job 1 — Build Docker Image

Builds a multi-stage Docker image using `docker/setup-buildx-action` with GitHub Actions cache for fast incremental builds. The image is exported as a tar artifact and shared with downstream scan and push jobs, ensuring every job operates on the same exact image binary.

### Job 2 — Aqua Trivy Container Scan

Runs [Aqua Security Trivy](https://github.com/aquasecurity/trivy) against the built image.

- Produces a **JSON report** consumed by the AI remediation agent.
- Produces a **SARIF report** uploaded to the GitHub Security tab for developer visibility.
- Scans `CRITICAL` and `HIGH` severity CVEs with a known upstream fix (`ignore-unfixed: true`).
- Threshold enforcement is delegated to the SEBI CSCRF gate (Job 4) rather than the Trivy step, so both scan reports are always produced even when one fails.

### Job 3 — OWASP Dependency-Check

Runs [OWASP Dependency-Check](https://owasp.org/www-project-dependency-check/) against the installed Python environment.

- Blocks (`--failOnCVSS 7`) if any dependency has a CVSS score ≥ 7.0.
- Produces a JSON report consumed by the SEBI CSCRF gate and the AI remediation agent.
- False positives reviewed by the security team are recorded in `security/owasp/suppressions.xml` with mandatory justification notes for audit traceability.

### Job 4 — SEBI CSCRF Security Policy Gate

Runs `scripts/sebi_cscrf_policy_gate.py`, which enforces controls across five CSCRF governance domains:

| Domain | Checks |
|---|---|
| **Identify** | Image tagged with a git SHA (enables rollback traceability) |
| **Protect** | Non-root USER, no `:latest` base image, HEALTHCHECK, no hardcoded secrets in ENV |
| **Detect** | Zero CRITICAL CVEs, zero HIGH CVEs (Trivy); max CVSS < 7.0 (OWASP DC) |
| **Respond** | Gate failure triggers the AI remediation agent automatically |
| **Recover** | SHA-tagged image in ECR supports point-in-time rollback |

The gate produces a signed JSON audit report uploaded as a 90-day retained pipeline artifact for regulatory review, reducing manual security review overhead.

### Job 5 — AI Remediation Agent

Runs only when the SEBI CSCRF gate fails. `scripts/ai_remediation.py`:

1. Parses CVE data from both the Trivy and OWASP DC JSON reports.
2. Reads the current `Dockerfile` and `src/requirements.txt`.
3. Calls the Anthropic Claude API with a structured prompt requesting minimal, security-only patches.
4. Applies the LLM's suggested patches directly to the relevant files on a new branch (`ai-security-remediation/<run-id>`).
5. Opens a GitHub Pull Request with a structured description covering: CVEs fixed, files changed, testing notes, and SEBI CSCRF compliance impact.

The PR requires human review before merge. Auto-merge is intentionally not configured for security remediation PRs.

### Job 6 — Push to Amazon ECR

Runs only when:
- The triggering ref is `refs/heads/main` (not a PR), **and**
- The SEBI CSCRF gate passed (no unresolved CVEs).

Uses **OIDC-based keyless authentication** (`aws-actions/configure-aws-credentials`) — no long-lived `AWS_ACCESS_KEY_ID` or `AWS_SECRET_ACCESS_KEY` are stored as secrets. The IAM role is assumed via GitHub's OIDC identity provider.

Two tags are pushed: the git SHA tag (for rollback) and `:latest`.

---

## Setup

### Prerequisites

- An AWS account with an ECR repository named `fintech-app`.
- An IAM role configured to trust GitHub Actions OIDC. See [GitHub OIDC AWS documentation](https://docs.github.com/en/actions/security-for-github-actions/security-hardening-your-deployments/configuring-openid-connect-in-amazon-web-services).
- An Anthropic API key.

### Repository Secrets

Configure the following in **Settings → Secrets and Variables → Actions**:

| Secret | Description |
|---|---|
| `AWS_ECR_ROLE_ARN` | ARN of the IAM role GitHub Actions will assume via OIDC |
| `ANTHROPIC_API_KEY` | Anthropic API key for the AI remediation agent |

> `GITHUB_TOKEN` is provided automatically by GitHub Actions — no configuration needed.

### Environment Protection Rules

The `push-to-ecr` job references a `production` GitHub Environment. Configure required reviewers under **Settings → Environments → production** to enforce manual approval before any image is pushed to production ECR.

---

## Local Development

```bash
# Build the image locally
docker build -t fintech-app:local .

# Run the app
docker run -p 5000:5000 fintech-app:local

# Run Trivy locally
trivy image fintech-app:local --severity CRITICAL,HIGH --ignore-unfixed

# Run the SEBI CSCRF gate locally (requires trivy-results.json to exist)
IMAGE_TAG=local python scripts/sebi_cscrf_policy_gate.py
```

---

## Compliance Notes

This pipeline is designed to align with the following SEBI CSCRF requirements for Regulated Entities:

- **Vulnerability Management**: Automated scanning on every commit with zero-tolerance thresholds for CRITICAL CVEs in production images.
- **Change Management**: Every security-relevant change to the container is mediated through a peer-reviewed Pull Request, including AI-generated fixes.
- **Audit Trail**: Per-run CSCRF audit reports are retained for 90 days as pipeline artifacts.
- **Least Privilege**: Container runs as a non-root user; CI/CD uses OIDC-scoped IAM roles rather than long-lived credentials.
- **Incident Response**: Automated AI remediation reduces mean time to remediate (MTTR) for detected CVEs.

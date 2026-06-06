#!/usr/bin/env python3
"""
ai_remediation.py
──────────────────
GenAI-powered remediation agent for the DevSecOps pipeline.

Workflow
────────
1. Parse vulnerability reports from both Aqua Trivy (container CVEs)
   and OWASP Dependency-Check (Python dependency CVEs).
2. Build a structured, token-efficient prompt and call the LLM API.
3. Apply the LLM's suggested patches directly to the relevant files
   (Dockerfile and/or src/requirements.txt) on a new git branch.
4. Open a GitHub Pull Request with a detailed, structured description
   so a human engineer can review and merge the fix.

The script is triggered by the CI pipeline only when a prior security
scan step has failed, preventing unnecessary LLM API calls on clean runs.

Environment variables (all injected as GitHub Actions secrets):
    GITHUB_TOKEN        — GitHub PAT with repo + PR write scope
    ANTHROPIC_API_KEY   — Anthropic Claude API key
    GITHUB_REPOSITORY   — Owner/repo string e.g. "acme/fintech-app"
    GITHUB_SHA          — The commit SHA that triggered the pipeline
    GITHUB_RUN_ID       — Unique ID for this CI run (used in branch names)
"""

from __future__ import annotations

import json
import logging
import os
import re
import subprocess
import sys
import textwrap
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests
from github import Github, GithubException

# ── Logging ───────────────────────────────────────────────────────────────────
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] %(name)s — %(message)s",
    datefmt="%Y-%m-%dT%H:%M:%SZ",
)
log = logging.getLogger("ai-remediation")

# ── Constants ─────────────────────────────────────────────────────────────────
ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages"
ANTHROPIC_MODEL = "claude-sonnet-4-20250514"
LLM_MAX_TOKENS = 2048
LLM_TEMPERATURE = 0.1   # Near-deterministic for security-sensitive output

TRIVY_REPORT_PATH = Path("trivy-results.json")
OWASP_REPORT_PATH = Path("security/owasp/dependency-check-report.json")
DOCKERFILE_PATH = Path("Dockerfile")
REQUIREMENTS_PATH = Path("src/requirements.txt")


# ══════════════════════════════════════════════════════════════════════════════
# Report parsing
# ══════════════════════════════════════════════════════════════════════════════

def parse_trivy_report(path: Path) -> list[dict[str, Any]]:
    """
    Extract actionable CVE data from a Trivy JSON report.
    Returns only CRITICAL/HIGH findings with a known fix available,
    to keep the LLM prompt concise and focused.
    """
    if not path.exists():
        log.warning("Trivy report not found at %s — skipping", path)
        return []

    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        log.error("Failed to parse Trivy JSON: %s", exc)
        return []

    actionable: list[dict] = []
    for result in data.get("Results", []):
        target = result.get("Target", "unknown")
        result_type = result.get("Type", "unknown")
        for vuln in result.get("Vulnerabilities", []):
            severity = vuln.get("Severity", "").upper()
            fixed_version = vuln.get("FixedVersion", "")
            # Only surface issues that have a concrete fix
            if severity in ("CRITICAL", "HIGH") and fixed_version:
                actionable.append(
                    {
                        "source": "trivy",
                        "target": target,
                        "target_type": result_type,
                        "cve_id": vuln.get("VulnerabilityID"),
                        "package": vuln.get("PkgName"),
                        "installed_version": vuln.get("InstalledVersion"),
                        "fixed_version": fixed_version,
                        "severity": severity,
                        "title": vuln.get("Title", ""),
                        "description": (vuln.get("Description") or "")[:300],
                    }
                )

    log.info("Trivy: %d actionable CRITICAL/HIGH CVEs with known fixes", len(actionable))
    return actionable


def parse_owasp_report(path: Path) -> list[dict[str, Any]]:
    """
    Extract dependency CVEs from an OWASP Dependency-Check JSON report.
    Filters to CVSS >= 7.0 (HIGH/CRITICAL equivalent).
    """
    if not path.exists():
        log.warning("OWASP report not found at %s — skipping", path)
        return []

    try:
        data = json.loads(path.read_text())
    except json.JSONDecodeError as exc:
        log.error("Failed to parse OWASP JSON: %s", exc)
        return []

    actionable: list[dict] = []
    for dep in data.get("dependencies", []):
        filename = dep.get("fileName", "unknown")
        for vuln in dep.get("vulnerabilities", []):
            cvss = float(
                vuln.get("cvssv3", {}).get("baseScore")
                or vuln.get("cvssv2", {}).get("score")
                or 0
            )
            if cvss >= 7.0:
                actionable.append(
                    {
                        "source": "owasp",
                        "dependency_file": filename,
                        "cve_id": vuln.get("name"),
                        "cvss": cvss,
                        "severity": vuln.get("severity", "HIGH"),
                        "description": (vuln.get("description") or "")[:300],
                    }
                )

    log.info("OWASP DC: %d findings with CVSS >= 7.0", len(actionable))
    return actionable


# ══════════════════════════════════════════════════════════════════════════════
# LLM interaction
# ══════════════════════════════════════════════════════════════════════════════

def build_remediation_prompt(
    vulnerabilities: list[dict],
    dockerfile_content: str,
    requirements_content: str,
) -> str:
    """
    Construct a structured, token-efficient prompt for the LLM.
    The prompt asks for concrete file patches and a PR description,
    in a machine-parseable format so we can extract patches programmatically.
    """
    vuln_json = json.dumps(vulnerabilities, indent=2)
    return textwrap.dedent(f"""
        You are a Senior DevSecOps Architect working on a SEBI CSCRF-compliant
        fintech CI/CD pipeline. The automated security scan has found the following
        CRITICAL/HIGH vulnerabilities that are blocking the pipeline:

        ## Vulnerability Report
        ```json
        {vuln_json}
        ```

        ## Current Dockerfile
        ```dockerfile
        {dockerfile_content}
        ```

        ## Current src/requirements.txt
        ```
        {requirements_content}
        ```

        ## Your Task
        Produce the minimum set of changes required to remediate every listed
        vulnerability. Respond ONLY with a JSON object in the following schema
        (no markdown fences around the outer JSON, no extra text):

        {{
          "dockerfile_patch": "<full updated Dockerfile content, or null if no changes needed>",
          "requirements_patch": "<full updated requirements.txt content, or null if no changes needed>",
          "pr_title": "<concise PR title, max 72 chars>",
          "pr_body": "<GitHub-flavoured Markdown PR description covering: what CVEs are fixed, what was changed and why, testing notes, and SEBI CSCRF compliance impact>"
        }}

        Rules:
        - For Trivy OS-layer CVEs, update the base image tag in the Dockerfile to a version where the CVE is patched.
        - For dependency CVEs, bump the affected package to the fixed_version in requirements.txt.
        - Do NOT change any business logic — only security-relevant version pins.
        - Keep all existing Dockerfile security hardening (non-root user, HEALTHCHECK, etc.).
        - If a CVE has no upstream fix yet, note it in the PR body but do not fail silently.
    """).strip()


def call_llm(prompt: str, api_key: str) -> dict[str, Any]:
    """
    Call the Anthropic Claude API and return the parsed JSON response
    from the model's remediation plan.
    """
    headers = {
        "x-api-key": api_key,
        "anthropic-version": "2023-06-01",
        "content-type": "application/json",
    }
    payload = {
        "model": ANTHROPIC_MODEL,
        "max_tokens": LLM_MAX_TOKENS,
        "messages": [{"role": "user", "content": prompt}],
        "system": (
            "You are a DevSecOps security automation agent. "
            "You respond only with valid JSON as instructed. "
            "Never include explanatory text outside the JSON object."
        ),
    }

    log.info("Calling LLM API (model=%s, max_tokens=%d)", ANTHROPIC_MODEL, LLM_MAX_TOKENS)
    try:
        response = requests.post(
            ANTHROPIC_API_URL,
            headers=headers,
            json=payload,
            timeout=120,
        )
        response.raise_for_status()
    except requests.RequestException as exc:
        log.error("LLM API call failed: %s", exc)
        raise

    raw_text = response.json()["content"][0]["text"].strip()
    log.info("LLM response received (%d chars)", len(raw_text))

    # Strip any accidental markdown fences the model may have added
    clean = re.sub(r"^```(?:json)?\s*", "", raw_text)
    clean = re.sub(r"\s*```$", "", clean)

    try:
        return json.loads(clean)
    except json.JSONDecodeError as exc:
        log.error("Failed to parse LLM response as JSON: %s\nRaw: %s", exc, raw_text[:500])
        raise


# ══════════════════════════════════════════════════════════════════════════════
# Git operations
# ══════════════════════════════════════════════════════════════════════════════

def _run_git(args: list[str], check: bool = True) -> subprocess.CompletedProcess:
    """Run a git command, streaming output to the log."""
    cmd = ["git"] + args
    log.debug("Running: %s", " ".join(cmd))
    result = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if result.stdout.strip():
        log.debug("git stdout: %s", result.stdout.strip())
    if result.stderr.strip():
        log.debug("git stderr: %s", result.stderr.strip())
    if check and result.returncode != 0:
        raise subprocess.CalledProcessError(result.returncode, cmd, result.stdout, result.stderr)
    return result


def apply_patches_and_push(
    branch_name: str,
    dockerfile_patch: str | None,
    requirements_patch: str | None,
    github_actor: str,
) -> list[str]:
    """
    Create a new git branch, write patched file content, commit, and push.
    Returns the list of files that were actually modified.
    """
    # Configure git identity for the commit (uses the Actions bot identity)
    _run_git(["config", "user.email", f"{github_actor}@users.noreply.github.com"])
    _run_git(["config", "user.name", github_actor])

    _run_git(["checkout", "-b", branch_name])

    modified_files: list[str] = []

    if dockerfile_patch:
        DOCKERFILE_PATH.write_text(dockerfile_patch)
        _run_git(["add", str(DOCKERFILE_PATH)])
        modified_files.append(str(DOCKERFILE_PATH))
        log.info("Dockerfile patch applied")

    if requirements_patch:
        REQUIREMENTS_PATH.write_text(requirements_patch)
        _run_git(["add", str(REQUIREMENTS_PATH)])
        modified_files.append(str(REQUIREMENTS_PATH))
        log.info("requirements.txt patch applied")

    if not modified_files:
        log.warning("LLM returned no file patches. Nothing to commit.")
        return []

    commit_msg = (
        f"fix(security): AI-generated remediation for CVEs\n\n"
        f"Auto-patched by ai_remediation.py in CI run "
        f"{os.getenv('GITHUB_RUN_ID', 'local')}.\n"
        f"Modified files: {', '.join(modified_files)}"
    )
    _run_git(["commit", "-m", commit_msg])

    remote_url = (
        f"https://{github_actor}:{os.getenv('GITHUB_TOKEN', '')}@"
        f"github.com/{os.getenv('GITHUB_REPOSITORY', '')}.git"
    )
    _run_git(["push", remote_url, f"HEAD:{branch_name}"])
    log.info("Branch '%s' pushed to remote", branch_name)

    return modified_files


# ══════════════════════════════════════════════════════════════════════════════
# GitHub PR creation
# ══════════════════════════════════════════════════════════════════════════════

def create_github_pr(
    repo_name: str,
    github_token: str,
    branch_name: str,
    pr_title: str,
    pr_body: str,
    modified_files: list[str],
    run_id: str,
) -> str:
    """
    Open a Pull Request on GitHub.
    Appends pipeline metadata to the PR body for traceability.
    Returns the PR URL.
    """
    metadata_section = textwrap.dedent(f"""
        ---
        ### 🤖 Pipeline Metadata
        | Field | Value |
        |---|---|
        | **CI Run ID** | `{run_id}` |
        | **Triggered by** | Automated security scan failure |
        | **Patched files** | {", ".join(f"`{f}`" for f in modified_files)} |
        | **AI Model** | `{ANTHROPIC_MODEL}` |
        | **Timestamp** | `{datetime.now(timezone.utc).isoformat()}` |
        | **Compliance** | SEBI CSCRF — Detect / Respond domains |

        > ⚠️ **Review required**: This PR was opened automatically.
        > A human engineer must review all changes before merging.
        > Do not enable auto-merge on security remediation PRs.
    """)

    full_body = pr_body + metadata_section

    g = Github(github_token)
    try:
        repo = g.get_repo(repo_name)
        pr = repo.create_pull(
            title=pr_title,
            body=full_body,
            head=branch_name,
            base="main",
            draft=False,
        )
        # Label the PR for triage
        try:
            repo.get_label("security")
        except GithubException:
            repo.create_label("security", "d73a4a")
        pr.add_to_labels("security")

        log.info("Pull Request created: %s", pr.html_url)
        return pr.html_url

    except GithubException as exc:
        log.error("Failed to create PR: %s", exc)
        raise


# ══════════════════════════════════════════════════════════════════════════════
# Entrypoint
# ══════════════════════════════════════════════════════════════════════════════

def main() -> int:
    log.info("═" * 60)
    log.info("AI Remediation Agent — Starting")
    log.info("═" * 60)

    # ── Validate environment ──────────────────────────────────────────────────
    required_env = ["GITHUB_TOKEN", "ANTHROPIC_API_KEY", "GITHUB_REPOSITORY"]
    missing = [k for k in required_env if not os.getenv(k)]
    if missing:
        log.error("Missing required environment variables: %s", missing)
        return 1

    api_key = os.environ["ANTHROPIC_API_KEY"]
    github_token = os.environ["GITHUB_TOKEN"]
    repo_name = os.environ["GITHUB_REPOSITORY"]
    run_id = os.getenv("GITHUB_RUN_ID", "local")
    github_actor = os.getenv("GITHUB_ACTOR", "github-actions[bot]")

    # ── Parse vulnerability reports ───────────────────────────────────────────
    trivy_vulns = parse_trivy_report(TRIVY_REPORT_PATH)
    owasp_vulns = parse_owasp_report(OWASP_REPORT_PATH)
    all_vulns = trivy_vulns + owasp_vulns

    if not all_vulns:
        log.info("No actionable vulnerabilities found in reports. Nothing to remediate.")
        return 0

    log.info("Total actionable vulnerabilities: %d", len(all_vulns))

    # ── Read current file contents ────────────────────────────────────────────
    dockerfile_content = DOCKERFILE_PATH.read_text() if DOCKERFILE_PATH.exists() else ""
    requirements_content = REQUIREMENTS_PATH.read_text() if REQUIREMENTS_PATH.exists() else ""

    # ── Call LLM ─────────────────────────────────────────────────────────────
    prompt = build_remediation_prompt(all_vulns, dockerfile_content, requirements_content)
    remediation = call_llm(prompt, api_key)

    pr_title = remediation.get("pr_title", "🔒 fix(security): Automated CVE remediation")
    pr_body = remediation.get("pr_body", "AI-generated security fix.")
    dockerfile_patch = remediation.get("dockerfile_patch")
    requirements_patch = remediation.get("requirements_patch")

    if not dockerfile_patch and not requirements_patch:
        log.warning(
            "LLM did not suggest any file changes. "
            "CVEs may require manual investigation."
        )
        return 0

    # ── Apply patches to a new branch and push ────────────────────────────────
    branch_name = f"ai-security-remediation/{run_id}"
    modified_files = apply_patches_and_push(
        branch_name=branch_name,
        dockerfile_patch=dockerfile_patch,
        requirements_patch=requirements_patch,
        github_actor=github_actor,
    )

    if not modified_files:
        return 0

    # ── Open Pull Request ─────────────────────────────────────────────────────
    pr_url = create_github_pr(
        repo_name=repo_name,
        github_token=github_token,
        branch_name=branch_name,
        pr_title=pr_title,
        pr_body=pr_body,
        modified_files=modified_files,
        run_id=run_id,
    )

    log.info("═" * 60)
    log.info("Remediation complete. PR: %s", pr_url)
    log.info("═" * 60)
    return 0


if __name__ == "__main__":
    sys.exit(main())

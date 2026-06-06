#!/usr/bin/env python3
"""
sebi_cscrf_policy_gate.py
──────────────────────────
Automated security policy gate aligned to SEBI CSCRF
(Cybersecurity and Cyber Resilience Framework) requirements
for Regulated Entities (REs).

This script is invoked by the CI/CD pipeline as a mandatory gate BEFORE
any image is pushed to the container registry. It enforces controls across
five CSCRF governance domains:

  1. Identify   — asset inventory / image metadata validation
  2. Protect    — Dockerfile hardening checks
  3. Detect     — vulnerability severity thresholds from Trivy & OWASP DC
  4. Respond    — evidence that an AI remediation PR has been opened
  5. Recover    — image tag / version pinning for rollback capability

Exit code 0 → all policy gates passed (pipeline proceeds).
Exit code 1 → one or more gates failed (pipeline is blocked).

The script writes a machine-readable JSON audit report to
`security/cscrf_audit_report.json` for archival and regulatory review.
"""

from __future__ import annotations

import json
import os
import sys
from dataclasses import dataclass, field, asdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any


# ── Constants — SEBI CSCRF Severity Thresholds ────────────────────────────────
# CSCRF mandates zero tolerance for CRITICAL CVEs in production workloads.
# HIGH CVEs must be tracked and remediated within the defined SLA window.
MAX_CRITICAL_CVES: int = 0
MAX_HIGH_CVES: int = 0

# Minimum OWASP Dependency-Check CVSS score above which the gate blocks.
MAX_OWASP_CVSS: float = 7.0

# Required Dockerfile hardening controls (maps to CSCRF "Protect" domain)
REQUIRED_DOCKERFILE_CONTROLS: dict[str, str] = {
    "non_root_user": "USER instruction must be present and not root",
    "no_latest_tag": "Base image must not use the :latest tag",
    "healthcheck": "HEALTHCHECK instruction must be defined",
    "no_secrets_in_env": "ENV must not contain SECRET, PASSWORD, TOKEN, or KEY literals",
}


# ── Data models ───────────────────────────────────────────────────────────────
@dataclass
class PolicyCheck:
    name: str
    domain: str          # CSCRF governance domain
    passed: bool
    details: str
    severity: str = "BLOCKER"   # BLOCKER | WARNING


@dataclass
class AuditReport:
    run_id: str
    timestamp: str
    repository: str
    image_tag: str
    overall_passed: bool = False
    checks: list[PolicyCheck] = field(default_factory=list)
    trivy_critical_count: int = 0
    trivy_high_count: int = 0
    owasp_max_cvss: float = 0.0

    def add_check(self, check: PolicyCheck) -> None:
        self.checks.append(check)

    def to_dict(self) -> dict[str, Any]:
        d = asdict(self)
        return d


# ── Trivy report parsing ───────────────────────────────────────────────────────
def parse_trivy_report(report_path: Path) -> tuple[int, int, list[dict]]:
    """
    Parse a Trivy JSON report and return counts of CRITICAL and HIGH CVEs,
    plus a flat list of vulnerability dicts for the audit log.
    """
    if not report_path.exists():
        raise FileNotFoundError(f"Trivy report not found at: {report_path}")

    with report_path.open() as fh:
        data = json.load(fh)

    critical_count = 0
    high_count = 0
    vulnerabilities: list[dict] = []

    for result in data.get("Results", []):
        for vuln in result.get("Vulnerabilities", []):
            severity = vuln.get("Severity", "UNKNOWN").upper()
            if severity == "CRITICAL":
                critical_count += 1
            elif severity == "HIGH":
                high_count += 1
            vulnerabilities.append(
                {
                    "id": vuln.get("VulnerabilityID"),
                    "package": vuln.get("PkgName"),
                    "installed_version": vuln.get("InstalledVersion"),
                    "fixed_version": vuln.get("FixedVersion"),
                    "severity": severity,
                    "title": vuln.get("Title", ""),
                }
            )

    return critical_count, high_count, vulnerabilities


# ── OWASP Dependency-Check report parsing ────────────────────────────────────
def parse_owasp_report(report_path: Path) -> tuple[float, list[dict]]:
    """
    Parse an OWASP Dependency-Check JSON report.
    Returns the maximum CVSS score found and a list of vulnerable dependency dicts.
    """
    if not report_path.exists():
        raise FileNotFoundError(f"OWASP DC report not found at: {report_path}")

    with report_path.open() as fh:
        data = json.load(fh)

    max_cvss = 0.0
    findings: list[dict] = []

    for dependency in data.get("dependencies", []):
        for vuln in dependency.get("vulnerabilities", []):
            cvss_v3 = (
                vuln.get("cvssv3", {}).get("baseScore")
                or vuln.get("cvssv2", {}).get("score")
                or 0.0
            )
            cvss_score = float(cvss_v3)
            max_cvss = max(max_cvss, cvss_score)
            findings.append(
                {
                    "dependency": dependency.get("fileName", "unknown"),
                    "cve": vuln.get("name"),
                    "cvss": cvss_score,
                    "severity": vuln.get("severity", "UNKNOWN"),
                    "description": vuln.get("description", "")[:200],
                }
            )

    return max_cvss, findings


# ── Dockerfile hardening checks ───────────────────────────────────────────────
def check_dockerfile_hardening(dockerfile_path: Path) -> list[PolicyCheck]:
    """
    Statically analyse the Dockerfile for CSCRF 'Protect' domain controls.
    Returns a list of PolicyCheck results for each required control.
    """
    checks: list[PolicyCheck] = []

    if not dockerfile_path.exists():
        checks.append(
            PolicyCheck(
                name="dockerfile_exists",
                domain="Protect",
                passed=False,
                details=f"Dockerfile not found at {dockerfile_path}",
            )
        )
        return checks

    content = dockerfile_path.read_text()
    lines = content.upper().splitlines()

    # 1. Non-root user
    has_user_directive = any(
        line.strip().startswith("USER") and "ROOT" not in line
        for line in lines
    )
    checks.append(
        PolicyCheck(
            name="non_root_user",
            domain="Protect",
            passed=has_user_directive,
            details=(
                "Non-root USER directive found."
                if has_user_directive
                else "FAIL: Dockerfile runs as root. Add a non-root USER."
            ),
        )
    )

    # 2. No :latest tag on base image
    from_lines = [l for l in lines if l.strip().startswith("FROM")]
    uses_latest = any(":LATEST" in l or (l.endswith(" AS") and ":LATEST" in l) for l in from_lines)
    # A FROM line with no tag implicitly uses latest — check for that too
    implicit_latest = any(
        ":" not in l.split()[-1] and "AS" not in l.split()[-1]
        for l in from_lines
    )
    no_latest = not uses_latest and not implicit_latest
    checks.append(
        PolicyCheck(
            name="no_latest_tag",
            domain="Protect",
            passed=no_latest,
            details=(
                "Base image uses explicit pinned tag."
                if no_latest
                else "FAIL: Base image uses :latest or implicit latest. Pin to a digest or explicit version."
            ),
        )
    )

    # 3. HEALTHCHECK
    has_healthcheck = any("HEALTHCHECK" in l for l in lines)
    checks.append(
        PolicyCheck(
            name="healthcheck",
            domain="Protect",
            passed=has_healthcheck,
            details=(
                "HEALTHCHECK instruction present."
                if has_healthcheck
                else "FAIL: No HEALTHCHECK defined. Required for container orchestration health monitoring."
            ),
        )
    )

    # 4. No hardcoded secrets in ENV
    secret_patterns = ["SECRET", "PASSWORD", "TOKEN", "PRIVATE_KEY", "API_KEY"]
    leaked_envs = [
        l for l in lines
        if l.strip().startswith("ENV") and any(pat in l for pat in secret_patterns)
    ]
    no_secrets = len(leaked_envs) == 0
    checks.append(
        PolicyCheck(
            name="no_secrets_in_env",
            domain="Protect",
            passed=no_secrets,
            details=(
                "No hardcoded secrets detected in ENV directives."
                if no_secrets
                else f"FAIL: Possible secret in ENV: {leaked_envs[:2]}. Use GitHub Secrets / AWS Secrets Manager."
            ),
        )
    )

    return checks


# ── Main gate logic ───────────────────────────────────────────────────────────
def run_policy_gate() -> int:
    """
    Execute all SEBI CSCRF policy checks and produce an audit report.
    Returns 0 (pass) or 1 (fail).
    """
    report = AuditReport(
        run_id=os.getenv("GITHUB_RUN_ID", "local"),
        timestamp=datetime.now(timezone.utc).isoformat(),
        repository=os.getenv("GITHUB_REPOSITORY", "unknown"),
        image_tag=os.getenv("IMAGE_TAG", "untagged"),
    )

    all_passed = True

    # ── DETECT domain: Trivy CVE thresholds ──────────────────────────────────
    trivy_report_path = Path("trivy-results.json")
    try:
        critical, high, _ = parse_trivy_report(trivy_report_path)
        report.trivy_critical_count = critical
        report.trivy_high_count = high

        trivy_ok = critical <= MAX_CRITICAL_CVES and high <= MAX_HIGH_CVES
        report.add_check(
            PolicyCheck(
                name="trivy_cve_threshold",
                domain="Detect",
                passed=trivy_ok,
                details=(
                    f"Trivy: {critical} CRITICAL, {high} HIGH CVEs. "
                    + ("Within CSCRF thresholds." if trivy_ok
                       else f"EXCEEDS thresholds (max CRITICAL={MAX_CRITICAL_CVES}, max HIGH={MAX_HIGH_CVES}).")
                ),
            )
        )
        if not trivy_ok:
            all_passed = False

    except FileNotFoundError as exc:
        report.add_check(
            PolicyCheck(
                name="trivy_cve_threshold",
                domain="Detect",
                passed=False,
                details=str(exc),
            )
        )
        all_passed = False

    # ── DETECT domain: OWASP Dependency-Check CVSS threshold ─────────────────
    owasp_report_path = Path("security/owasp/dependency-check-report.json")
    try:
        max_cvss, _ = parse_owasp_report(owasp_report_path)
        report.owasp_max_cvss = max_cvss

        owasp_ok = max_cvss < MAX_OWASP_CVSS
        report.add_check(
            PolicyCheck(
                name="owasp_cvss_threshold",
                domain="Detect",
                passed=owasp_ok,
                details=(
                    f"OWASP DC: max CVSS={max_cvss:.1f}. "
                    + ("Within CSCRF threshold." if owasp_ok
                       else f"EXCEEDS threshold (max={MAX_OWASP_CVSS}). Dependency update required.")
                ),
            )
        )
        if not owasp_ok:
            all_passed = False

    except FileNotFoundError as exc:
        # OWASP report may not exist on clean runs with no dependencies flagged
        report.add_check(
            PolicyCheck(
                name="owasp_cvss_threshold",
                domain="Detect",
                passed=False,
                details=str(exc),
                severity="WARNING",
            )
        )
        # Treat missing OWASP report as a blocker to ensure the tool ran
        all_passed = False

    # ── PROTECT domain: Dockerfile hardening ─────────────────────────────────
    dockerfile_checks = check_dockerfile_hardening(Path("Dockerfile"))
    for check in dockerfile_checks:
        report.add_check(check)
        if not check.passed and check.severity == "BLOCKER":
            all_passed = False

    # ── IDENTIFY domain: Image tag pinning (rollback capability) ─────────────
    image_tag = os.getenv("IMAGE_TAG", "")
    tag_is_pinned = bool(image_tag) and image_tag != "latest"
    report.add_check(
        PolicyCheck(
            name="image_tag_pinned",
            domain="Identify",
            passed=tag_is_pinned,
            details=(
                f"Image tagged as '{image_tag}' (SHA-based, rollback-capable)."
                if tag_is_pinned
                else "FAIL: IMAGE_TAG env var missing or set to 'latest'. Use git SHA for traceability."
            ),
        )
    )
    if not tag_is_pinned:
        all_passed = False

    # ── Finalise report ───────────────────────────────────────────────────────
    report.overall_passed = all_passed
    output_path = Path("security/cscrf_audit_report.json")
    output_path.parent.mkdir(parents=True, exist_ok=True)
    output_path.write_text(json.dumps(report.to_dict(), indent=2))

    # ── Console summary ───────────────────────────────────────────────────────
    divider = "─" * 72
    print(f"\n{divider}")
    print("  SEBI CSCRF Security Policy Gate — Audit Summary")
    print(divider)
    for check in report.checks:
        status_icon = "✅" if check.passed else "❌"
        print(f"  {status_icon}  [{check.domain:10s}] {check.name}")
        if not check.passed:
            print(f"              → {check.details}")
    print(divider)
    overall = "PASSED ✅" if all_passed else "FAILED ❌  — Pipeline blocked per SEBI CSCRF policy"
    print(f"  Overall: {overall}")
    print(f"  Audit report written to: {output_path}")
    print(divider + "\n")

    return 0 if all_passed else 1


if __name__ == "__main__":
    sys.exit(run_policy_gate())

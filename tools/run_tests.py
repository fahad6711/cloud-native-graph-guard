"""Graph Guard test pipeline: one command, the same stages locally and in CI (see TESTING.md).

    .venv\\Scripts\\python tools/run_tests.py            all stages
    .venv\\Scripts\\python tools/run_tests.py --fast     skip the dependency audit (needs network) and e2e
    .venv\\Scripts\\python tools/run_tests.py --only lint,unit

Stages (gating unless marked advisory):
    lint         ruff (bug-finding rules, pyproject.toml)
    security     bandit, medium+ severity
    deps         pip-audit: known CVEs in installed packages            (advisory: needs network)
    types        mypy                                                   (advisory: legacy code is untyped)
    unit         pytest, unit + property-based tests, with coverage
    integration  pytest -m integration (modules through real interfaces, in-process)
    e2e          pytest -m e2e against the live crAPI + Envoy stack     (skips itself if the stack is down)
    coverage     branch-coverage gate over unit + integration + e2e

Writes reports/tests/: junit-<stage>.xml, coverage.xml, htmlcov/, summary.md.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
OUT = ROOT / "reports" / "tests"
PY = sys.executable
COVERAGE_GATE = 80

STAGES = {
    "lint": (True, [PY, "-m", "ruff", "check", "graphguard", "deploy", "tests", "tools"]),
    "security": (True, [PY, "-m", "bandit", "-r", "graphguard", "deploy", "-ll", "-c", "pyproject.toml"]),
    "deps": (False, [PY, "-m", "pip_audit", "--progress-spinner", "off"]),
    "types": (False, [PY, "-m", "mypy", "graphguard"]),
    "unit": (True, [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "not integration and not e2e",
                    "--cov", "--cov-report=", "--junitxml", str(OUT / "junit-unit.xml")]),
    "integration": (True, [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "integration",
                           "--cov", "--cov-append", "--cov-report=", "--junitxml", str(OUT / "junit-integration.xml")]),
    "e2e": (True, [PY, "-m", "pytest", "-q", "-p", "no:cacheprovider", "-m", "e2e", "-rs",
                   "--cov", "--cov-append", "--cov-report=", "--junitxml", str(OUT / "junit-e2e.xml")]),
    "coverage": (True, [PY, "-m", "coverage", "report", f"--fail-under={COVERAGE_GATE}"]),
}


def _summary_line(stage: str, out: str) -> str:
    """The one line of a tool's output worth putting in the summary."""
    pats = {
        "lint": r"All checks passed!|Found \d+ errors?",
        "security": r"No issues identified\.|>> Issue: .*",
        "deps": r"No known vulnerabilities found|Found \d+ known vulnerabilit\w+ in \d+ packages?",
        "types": r"Success: no issues found.*|Found \d+ errors? in \d+ files?.*",
        "coverage": r"TOTAL.*",
    }
    if stage in pats:
        m = re.findall(pats[stage], out)
        return m[-1].strip() if m else out.strip().splitlines()[-1] if out.strip() else ""
    m = re.findall(r"\d+ (?:passed|failed|skipped|deselected|error)[^\n]*", out)
    return m[-1].strip() if m else (out.strip().splitlines()[-1] if out.strip() else "")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--only", help="comma-separated stages")
    ap.add_argument("--fast", action="store_true", help="skip deps (network) and e2e")
    a = ap.parse_args()
    stages = a.only.split(",") if a.only else list(STAGES)
    if a.fast:
        stages = [s for s in stages if s not in ("deps", "e2e")]
    unknown = set(stages) - set(STAGES)
    if unknown:
        ap.error(f"unknown stage(s): {', '.join(sorted(unknown))}")
    OUT.mkdir(parents=True, exist_ok=True)
    if "unit" in stages:
        (ROOT / ".coverage").unlink(missing_ok=True)

    rows, failed = [], []
    for stage in stages:
        gating, cmd = STAGES[stage]
        print(f"\n=== {stage} {'' if gating else '(advisory)'}".rstrip(), flush=True)
        t0 = time.perf_counter()
        p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True, encoding="utf-8", errors="replace")
        out = p.stdout + p.stderr
        dt = time.perf_counter() - t0
        # pytest exit 5 = no tests collected (e.g. every e2e test skipped at import): not a failure
        ok = p.returncode == 0 or (stage in ("e2e", "integration") and p.returncode == 5)
        line = _summary_line(stage, out)
        print(out[-3000:] if not ok else line)
        status = "PASS" if ok else ("FAIL" if gating else "WARN")
        if not ok and gating:
            failed.append(stage)
        rows.append((stage, status, f"{dt:.0f}s", line.replace("|", "\\|")))

    if "coverage" in stages:
        subprocess.run([PY, "-m", "coverage", "xml", "-o", str(OUT / "coverage.xml")], cwd=ROOT, capture_output=True)
        subprocess.run([PY, "-m", "coverage", "html", "-d", str(OUT / "htmlcov")], cwd=ROOT, capture_output=True)

    md = ["# Graph Guard test run", "", f"Python {sys.version.split()[0]}, {time.strftime('%Y-%m-%d %H:%M')}", "",
          "| Stage | Result | Time | Detail |", "|---|---|---|---|",
          *[f"| {s} | {r} | {t} | {d} |" for s, r, t, d in rows], "",
          f"**{'FAILED: ' + ', '.join(failed) if failed else 'ALL GATING STAGES PASSED'}**", ""]
    (OUT / "summary.md").write_text("\n".join(md), encoding="utf-8")
    print("\n" + "\n".join(md))
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())

"""Regression checks for the validation waiver audit report artifact.

The ratchet step keeps the audit's `--json` report as a file and each pull
request leg uploads it, so `axiom-encode validation-waivers restate` reads
reports and nobody parses step logs. The audit's arguments, standard output
and exit status must not change. Each check runs the real block from
validate-rulespec.yml with a stand-in audit function.
"""

from __future__ import annotations

import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/validate-rulespec.yml"
RATCHET = "Enforce validation waiver ratchet"
UPLOAD = "Upload validation waiver audit report"
START, END = "# waiver-audit-report-start", "# waiver-audit-report-end"


def steps() -> list[dict]:
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]


def step(name: str) -> dict:
    return next(item for item in steps() if item.get("name") == name)


def block() -> str:
    run = step(RATCHET)["run"]
    assert run.count(START) == 1 and run.count(END) == 1
    return run.split(START, 1)[1].split(END, 1)[0]


def run_block(status: int, *, stdout: str = '{"results": []}\n') -> tuple[subprocess.CompletedProcess[str], str | None, str]:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "out.txt").write_text(stdout)
        prelude = (
            "set -euo pipefail\n"
            # Non-empty arrays: Bash 3.2 (macOS) refuses an empty one under set -u.
            "partition_args=(--partition-key k); restate_args=(--verifier-restate); shadow_args=(--s v)\n"
            "protected_base=p; audit_changed_paths=c\n"
            'run_waiver_audit() { printf "%s\\n" "$@" > "$RUNNER_TEMP/args.txt"; '
            'echo "progress line" >&2; cat "$RUNNER_TEMP/out.txt"; return "$AUDIT_STATUS"; }\n'
        )
        result = subprocess.run(
            [shutil.which("bash") or "/bin/bash", "-c", prelude + block() + "\necho not-reached\n"],
            env={
                "PATH": "/usr/bin:/bin",
                "RUNNER_TEMP": str(root),
                "GITHUB_WORKSPACE": str(root / "work space"),
                "AXIOM_DEPENDENCY_ROOT": str(root / "deps"),
                "AUDIT_STATUS": str(status),
            },
            capture_output=True,
            text=True,
        )
        report = root / "waiver-audit-report" / "audit.json"
        return result, report.read_text() if report.exists() else None, (root / "args.txt").read_text()


def test_the_report_file_equals_the_audit_output_and_the_status_is_kept() -> None:
    for status in (0, 1, 41):
        result, report, args = run_block(status)
        assert result.returncode == status, result.stderr
        assert result.stdout == '{"results": []}\n' == report
        assert "progress line" in result.stderr and "progress line" not in report
        assert args.splitlines()[0] == "--json"
        assert ["--partition-key", "k", "--verifier-restate", "--s", "v"] == args.splitlines()[9:14]
        assert "not-reached" not in result.stdout


def test_a_failed_audit_with_a_partial_report_still_fails_with_its_status() -> None:
    result, report, _ = run_block(2, stdout="")
    assert result.returncode == 2 and result.stdout == "" and report == ""


def test_the_audit_is_called_once_with_the_arguments_it_had_before() -> None:
    run = step(RATCHET)["run"]
    assert run.count("run_waiver_audit \\\n") == 1
    text = block()
    for argument in (
        "--json \\\n",
        '--root "$GITHUB_WORKSPACE"',
        '--corpus-path "${AXIOM_DEPENDENCY_ROOT}/axiom-corpus"',
        '--protected-base "$protected_base"',
        '--changed-paths "$audit_changed_paths"',
        '"${partition_args[@]}"',
        '"${restate_args[@]}"',
        '"${shadow_args[@]}"',
        '--axiom-rules-engine-path "${AXIOM_DEPENDENCY_ROOT}/axiom-rules-engine"',
    ):
        assert text.count(argument) == 1, argument
    assert "${{" not in text and "--scope" not in text
    # Nothing runs after the block: the step ends with the audit's status.
    assert run.split(END, 1)[1].strip() == ""
    assert 'exit "$audit_status"' in text


def test_the_upload_never_gates_and_follows_the_ratchet() -> None:
    names = [item.get("name") for item in steps()]
    # After the shadow upload, which the shadow tests pin directly after the ratchet.
    assert names.index(UPLOAD) == names.index(RATCHET) + 2
    assert not upload_name_matches_shadow_pattern()
    upload = step(UPLOAD)
    assert upload["if"] == "${{ always() && github.event_name == 'pull_request' }}"
    assert upload["continue-on-error"] is True
    assert upload["uses"].startswith("actions/upload-artifact@") and len(upload["uses"].split("@")[1]) == 40
    assert upload["with"] == {
        "name": "waiver-audit-report-${{ matrix.shard }}",
        "path": "${{ runner.temp }}/waiver-audit-report/",
        "if-no-files-found": "warn",
        "overwrite": True,
        "retention-days": 7,
    }


def upload_name_matches_shadow_pattern() -> bool:
    import fnmatch

    return fnmatch.fnmatch(step(UPLOAD)["with"]["name"], "waiver-shadow-*")


def main() -> None:
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            function()
            print(f"{name}: ok")


if __name__ == "__main__":
    sys.exit(main())

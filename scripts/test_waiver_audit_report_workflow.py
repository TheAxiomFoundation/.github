"""Regression checks for the validation waiver audit report artifact.

On pull requests the ratchet step keeps a copy of the audit's `--json` report
as a file and each leg uploads it, so `axiom-encode validation-waivers restate`
reads reports and nobody parses step logs. The audit's arguments, its live
standard output and the step's exit status must not change, also when the copy
cannot be written. Each check runs the real block from validate-rulespec.yml
with a stand-in audit function.
"""

from __future__ import annotations

import fnmatch
import json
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
SHADOW_UPLOAD = "Upload incremental waiver shadow record"
START, END = "# waiver-audit-report-start", "# waiver-audit-report-end"
REPORT = '{"results": []}\n'
BASH = shutil.which("bash") or "/bin/bash"


def steps() -> list[dict]:
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]


def step(name: str) -> dict:
    return next(item for item in steps() if item.get("name") == name)


def block() -> str:
    run = step(RATCHET)["run"]
    assert run.count(START) == 1 and run.count(END) == 1
    return run.split(START, 1)[1].split(END, 1)[0]


def bash_major() -> int:
    out = subprocess.run([BASH, "-c", "echo ${BASH_VERSINFO[0]}"], capture_output=True, text=True)
    return int(out.stdout.strip())


def run_block(
    status: int,
    *,
    stdout: str = REPORT,
    event: str = "pull_request",
    arrays: str = "partition_args=(--partition-key k); restate_args=(--verifier-restate); shadow_args=(--s v)",
    blocked: bool = False,
    audit: str = 'cat "$RUNNER_TEMP/out.txt"; return "$AUDIT_STATUS"',
) -> dict:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        (root / "out.txt").write_text(stdout)
        if blocked:
            # A file where the report directory must be: mkdir fails.
            (root / "waiver-audit-report").write_text("in the way\n")
        prelude = (
            "set -euo pipefail\n"
            f"{arrays}\n"
            "protected_base=p; audit_changed_paths=c\n"
            'run_waiver_audit() { printf "%s\\n" "$@" > "$RUNNER_TEMP/args.txt"; '
            f'echo "progress line" >&2; {audit}; }}\n'
        )
        result = subprocess.run(
            [BASH, "-c", prelude + block()],
            env={
                "PATH": "/usr/bin:/bin",
                "RUNNER_TEMP": str(root),
                "GITHUB_WORKSPACE": str(root / "work space"),
                "AXIOM_DEPENDENCY_ROOT": str(root / "deps"),
                "AUDIT_STATUS": str(status),
                "EVENT_NAME": event,
                "GITHUB_REPOSITORY": "o/r",
                "GITHUB_RUN_ID": "7",
                "GITHUB_RUN_ATTEMPT": "2",
                "PR_HEAD_SHA": "a" * 40,
                "SHADOW_SHARD": "us-ks",
            },
            capture_output=True,
            text=True,
        )
        folder = root / "waiver-audit-report"
        files = {p.name: p.read_text() for p in folder.iterdir()} if folder.is_dir() else None
        args = (root / "args.txt").read_text().splitlines()
        return {"result": result, "files": files, "args": args}


def test_the_copy_equals_the_audit_output_and_the_status_is_kept() -> None:
    for status in (0, 1, 41):
        run = run_block(status)
        assert run["result"].returncode == status, run["result"].stderr
        assert run["result"].stdout == REPORT == run["files"]["audit.json"]
        assert "progress line" in run["result"].stderr
        assert run["args"][0] == "--json"
        assert run["args"][9:14] == ["--partition-key", "k", "--verifier-restate", "--s", "v"]
        assert json.loads(run["files"]["run-identity.json"]) == {
            "repository": "o/r",
            "run_id": "7",
            "run_attempt": "2",
            "head_sha": "a" * 40,
            "shard": "us-ks",
        }


def test_other_events_make_no_copy_and_behave_the_same() -> None:
    for event in ("merge_group", "push", "schedule", "workflow_dispatch", ""):
        for status in (0, 41):
            run = run_block(status, event=event)
            assert run["result"].returncode == status and run["result"].stdout == REPORT
            assert run["files"] is None


def test_a_copy_that_cannot_be_made_changes_nothing() -> None:
    for status in (0, 41):
        run = run_block(status, blocked=True)
        assert run["result"].returncode == status, run["result"].stderr
        assert run["result"].stdout == REPORT and run["files"] is None


def test_partial_and_empty_output_keep_the_audit_status() -> None:
    for stdout in ("", '{"results": ['):
        for status in (0, 2):
            run = run_block(status, stdout=stdout)
            assert run["result"].returncode == status and run["result"].stdout == stdout
            assert run["files"]["audit.json"] == stdout


def test_output_printed_before_the_audit_dies_is_already_on_standard_output() -> None:
    run = run_block(0, audit='cat "$RUNNER_TEMP/out.txt"; kill -TERM $$; sleep 5')
    assert run["result"].returncode != 0
    assert run["result"].stdout == REPORT


def test_empty_argument_arrays_pass_no_argument() -> None:
    if bash_major() < 5:
        # Bash 3.2 (macOS) refuses an empty array under set -u; CI runs Bash 5.
        return
    run = run_block(0, arrays="partition_args=(); restate_args=(); shadow_args=()")
    assert run["result"].returncode == 0, run["result"].stderr
    assert run["args"][9:] == ["--axiom-rules-engine-path", run["args"][-1]]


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
    # The audit pipeline is the last command: the step ends with its status.
    assert text.rstrip().endswith('| { tee "$audit_report_file" 2>/dev/null || true; }')
    assert run.split(END, 1)[1].strip() == ""
    assert step(RATCHET)["env"]["PR_HEAD_SHA"] == "${{ github.event.pull_request.head.sha }}"


def test_the_upload_never_gates_and_keeps_clear_of_the_shadow_collector() -> None:
    names = [item.get("name") for item in steps()]
    # After the shadow upload, which the shadow tests pin directly after the ratchet.
    assert names.index(SHADOW_UPLOAD) == names.index(RATCHET) + 1
    assert names.index(UPLOAD) == names.index(RATCHET) + 2
    upload = step(UPLOAD)
    assert upload["if"] == "${{ always() && github.event_name == 'pull_request' }}"
    assert upload["continue-on-error"] is True
    assert upload["timeout-minutes"] == 5
    assert "run" not in upload
    assert upload["uses"].startswith("actions/upload-artifact@") and len(upload["uses"].split("@")[1]) == 40
    assert upload["with"] == {
        "name": "waiver-audit-report-${{ matrix.shard }}",
        "path": "${{ runner.temp }}/waiver-audit-report/",
        "if-no-files-found": "warn",
        "overwrite": True,
        "retention-days": 7,
    }
    assert not fnmatch.fnmatch(upload["with"]["name"], "waiver-shadow-*")


def main() -> None:
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            function()
            print(f"{name}: ok")


if __name__ == "__main__":
    sys.exit(main())

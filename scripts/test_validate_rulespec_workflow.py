#!/usr/bin/env python3
"""Exercise embedded RuleSpec workflow guards and corpus placement shell."""

from __future__ import annotations

import json
import hashlib
from functools import lru_cache
import os
import random
import re
import shlex
import subprocess
import sys
import tempfile
import textwrap
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/validate-rulespec.yml"
RETIRED = "1" * 64
WAIVER = "2" * 64
CORPUS_PLACEMENT_STEP = "Place the pinned corpus release's provisions"
BASE_CORPUS_PREPARATION_STEP = "Prepare protected-base manifest audit"


def corpus_placement_step() -> dict:
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    return next(step for step in steps if step.get("name") == CORPUS_PLACEMENT_STEP)


def test_corpus_placement_runs_before_supervised_gates_with_step_only_credentials() -> None:
    import yaml

    workflow = yaml.safe_load(WORKFLOW.read_text())
    steps = workflow["jobs"]["validate"]["steps"]
    names = [step.get("name") for step in steps]
    index = names.index(CORPUS_PLACEMENT_STEP)
    assert names[index - 1] == "Authenticate signed corpus provenance commit"
    assert names[index + 1] == "Provision protected verification supervisor"
    install = steps[names.index("Install Python dependencies")]
    assert names.index("Install Python dependencies") < index
    assert 'encoder="$RUNNER_TEMP/axiom-encode-install"' in install["run"]
    assert 'uv pip install --python "$python_bin" --no-deps "$encoder"' in install["run"]

    step = steps[index]
    assert step["shell"] == "bash"
    assert step["run"].startswith("set -euo pipefail\n")
    assert "${{" not in step["run"]
    assert "/opt/axiom-verification" not in step["run"]
    assert "axiom-encode-signing-supervisor" not in step["run"]
    assert step["working-directory"] == "${{ runner.temp }}"
    assert step["env"]["CORPUS_PATH"] == "${{ env.AXIOM_DEPENDENCY_ROOT }}/axiom-corpus"
    assert step["env"]["RELEASE_NAME"] == "${{ steps.toolchain.outputs.axiom_corpus_release }}"
    assert step["env"]["RELEASE_CONTENT_SHA256"] == "${{ steps.toolchain.outputs.axiom_corpus_release_content_sha256 }}"
    assert step["env"]["R2_ACCESS_KEY_ID"] == "${{ secrets.R2_CORPUS_READ_ACCESS_KEY_ID }}"
    assert step["env"]["R2_SECRET_ACCESS_KEY"] == "${{ secrets.R2_CORPUS_READ_SECRET_ACCESS_KEY }}"

    credential_names = ("R2_ACCESS_KEY_ID", "R2_SECRET_ACCESS_KEY")
    secret_names = ("R2_CORPUS_READ_ACCESS_KEY_ID", "R2_CORPUS_READ_SECRET_ACCESS_KEY")
    assert not any(key in workflow.get("env", {}) for key in credential_names)
    for job in workflow["jobs"].values():
        assert not any(key in job.get("env", {}) for key in credential_names)
        for other_step in job.get("steps", []):
            if other_step == step or other_step.get("name") == BASE_CORPUS_PREPARATION_STEP:
                assert other_step["env"]["R2_ACCESS_KEY_ID"] == "${{ secrets.R2_CORPUS_READ_ACCESS_KEY_ID }}"
                assert other_step["env"]["R2_SECRET_ACCESS_KEY"] == "${{ secrets.R2_CORPUS_READ_SECRET_ACCESS_KEY }}"
                continue
            assert not any(key in other_step.get("env", {}) for key in credential_names)
            assert not any(secret in json.dumps(other_step) for secret in secret_names)
    for earlier in steps[:index]:
        assert "axiom-encode-signing-supervisor" not in earlier.get("run", "")


def integrity_helper_source() -> str:
    """The workflow's own source-integrity helper, as the step installs it."""
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    run = next(step["run"] for step in steps if "# dependency-integrity-python-start" in step.get("run", ""))
    start = run.index("# dependency-integrity-python-start")
    return run[start:run.index("# dependency-integrity-python-end")]


def run_corpus_placement(
    *,
    locks: bool = True,
    supported: bool = True,
    credentials: bool = False,
    r2_only: bool = False,
    fetch_script: tuple[dict, ...] = (),
    sleeps: list[str] | None = None,
    integrity_log: list[str] | None = None,
    integrity_fail_after: int | None = None,
    refresh_fails: bool = False,
    real_integrity: bool = False,
    shell_edit: tuple[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], list[dict], bool]:
    """Run the actual shell using a pinned-encoder stand-in, without network access.

    ``fetch_script`` scripts the first placement runs: ``status``, ``failed``
    and ``modified`` maps for the ``--json`` report, ``report`` (fields that
    replace the report's own) and ``drop`` (fields it leaves out), ``place``
    (files the run places anyway), ``stderr``, and ``unreadable`` (no JSON).
    Later runs place the artifact. ``sleeps`` collects the step's waits, which
    a stand-in ``sleep`` records instead of sleeping; ``integrity_log`` collects
    the integrity helper's actions. ``real_integrity`` runs the workflow's own
    helper over a Git corpus checkout instead of the stand-in.
    """
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        workspace = root / "rulespec with spaces"
        dependency_root = root / "dependency root"
        corpus = dependency_root / "axiom-corpus" if real_integrity else root / "corpus checkout with spaces"
        bin_path = root / "bin"
        workspace.mkdir()
        corpus.mkdir(parents=True)
        bin_path.mkdir()
        if locks:
            (corpus / ".axiom/corpus-locks").mkdir(parents=True)
            (corpus / ".axiom/corpus-locks/README").write_text("scope locks\n")
        release_name, release_sha = "pinned-release", "b" * 64
        release = corpus / "releases" / release_name / f"{release_sha}.json"
        release.parent.mkdir(parents=True)
        release.write_text(json.dumps({"release": release_name, "content_sha256": release_sha}))
        calls = root / "encoder-calls.jsonl"
        local = root / "local-provisions.json"
        local.write_text('{"provisions": ["local git artifact"]}\n')
        fake = bin_path / "axiom-encode"
        fake.write_text(
            f"#!{sys.executable}\n"
            + textwrap.dedent("""\
                import argparse
                import json
                import os
                from pathlib import Path
                import sys

                with open(os.environ["ENCODER_CALLS"], "a") as log:
                    log.write(json.dumps({
                        "args": sys.argv[1:],
                        "access_key_id": os.environ.get("R2_ACCESS_KEY_ID", ""),
                        "secret_access_key": os.environ.get("R2_SECRET_ACCESS_KEY", ""),
                    }) + "\\n")
                assert sys.argv[1] == "corpus-fetch", sys.argv[1:]
                if sys.argv[2:] == ["--help"]:
                    if os.environ["ENCODER_SUPPORTED"] == "false":
                        print("unknown command corpus-fetch", file=sys.stderr)
                        sys.exit(2)
                    print("usage: axiom-encode corpus-fetch")
                    sys.exit(0)
                parser = argparse.ArgumentParser()
                parser.add_argument("--corpus-path", type=Path, required=True)
                parser.add_argument("--release", required=True)
                parser.add_argument("--content-sha256", required=True)
                parser.add_argument("--artifact-class", action="append", choices=["provisions"])
                parser.add_argument("--json", action="store_true")
                args = parser.parse_args(sys.argv[2:])
                assert args.corpus_path == Path(os.environ["CORPUS_PATH"])
                assert args.release == os.environ["RELEASE_NAME"]
                assert args.content_sha256 == os.environ["RELEASE_CONTENT_SHA256"]
                release = args.corpus_path / "releases" / args.release / (args.content_sha256 + ".json")
                assert release.is_file(), "must reuse the previously fetched release object"
                script = json.loads(os.environ["FETCH_SCRIPT"])
                runs = Path(os.environ["FETCH_RUNS"])
                run = int(runs.read_text()) if runs.exists() else 0
                runs.write_text(str(run + 1))
                outcome = script[run] if run < len(script) else {}
                if os.environ["R2_ONLY"] == "true" and not (
                    os.environ.get("R2_ACCESS_KEY_ID") and os.environ.get("R2_SECRET_ACCESS_KEY")
                ):
                    outcome = {"status": 1, "failed": {
                        "data/corpus/provisions/us/statutes/v1.json": "git: absent; R2 read credentials absent",
                    }}
                status = outcome.get("status", 0)
                if outcome.get("stderr"):
                    print(outcome["stderr"], file=sys.stderr)
                if status == 2:
                    sys.exit(2)
                placed = {}
                targets = list(outcome.get("place", []))
                if not status:
                    targets.append("data/corpus/provisions/us/statutes/v1.json")
                for relative in targets:
                    destination = args.corpus_path / relative
                    if not destination.exists():
                        destination.parent.mkdir(parents=True, exist_ok=True)
                        destination.write_bytes(Path(os.environ["LOCAL_PROVISIONS"]).read_bytes())
                        placed[relative] = "git"
                report = {
                    "release": args.release, "content_sha256": args.content_sha256,
                    "selected": 2, "present": 0, "materialized": len(placed), "bytes_materialized": 0,
                    "sources": {"git": len(placed)} if placed else {}, "skipped": {},
                    "modified": outcome.get("modified", {}), "failed": outcome.get("failed", {}), "notes": {},
                }
                report.update(outcome.get("report", {}))
                for key in outcome.get("drop", []):
                    del report[key]
                if outcome.get("unreadable"):
                    print("not a report")
                elif args.json:
                    print(json.dumps(report))
                else:
                    print(f"{args.release}: {len(placed)} artifact(s) placed")
                sys.exit(status)
                """)
        )
        fake.chmod(0o755)
        sleep_calls = root / "sleep-calls.txt"
        stand_in_sleep = bin_path / "sleep"
        stand_in_sleep.write_text('#!/bin/sh\nprintf "%s\\n" "$1" >> "$SLEEP_CALLS"\n')
        stand_in_sleep.chmod(0o755)
        # Keep ambient credentials out of these fixtures, including developer
        # overrides that could accidentally make the missing-secret case pass.
        env = {key: value for key, value in os.environ.items() if not key.startswith("R2_")}
        env.update({
            "PATH": str(bin_path) + os.pathsep + env.get("PATH", ""),
            "GITHUB_WORKSPACE": str(workspace),
            "AXIOM_DEPENDENCY_ROOT": str(dependency_root if real_integrity else root),
            "CORPUS_PATH": str(corpus),
            "RELEASE_NAME": release_name,
            "RELEASE_CONTENT_SHA256": release_sha,
            "ENCODER_CALLS": str(calls),
            "ENCODER_SUPPORTED": str(supported).lower(),
            "R2_ONLY": str(r2_only).lower(),
            "LOCAL_PROVISIONS": str(local),
            "R2_ACCESS_KEY_ID": "fixture-read-access-key" if credentials else "",
            "R2_SECRET_ACCESS_KEY": "fixture-read-secret-key" if credentials else "",
            "FETCH_SCRIPT": json.dumps(list(fetch_script)),
            "FETCH_RUNS": str(root / "fetch-runs.txt"),
            "SLEEP_CALLS": str(sleep_calls),
            "INTEGRITY_CALLS": str(root / "integrity-calls.txt"),
            "INTEGRITY_FAIL_AFTER": "" if integrity_fail_after is None else str(integrity_fail_after),
            "INTEGRITY_REFRESH_FAILS": "1" if refresh_fails else "",
        })
        if real_integrity:
            # The workflow's own helper fingerprints the Git checkout, data/corpus
            # included, exactly as the step's source-integrity checks do.
            for args in (("init", "-q"), ("add", "-A"),
                         ("-c", "user.name=Fixture", "-c", "user.email=fixture@example.invalid",
                          "-c", "commit.gpgsign=false", "commit", "-qm", "corpus checkout")):
                subprocess.run(["git", "-C", str(corpus), *args], check=True)
            integrity = root / "integrity/check.py"
            integrity.parent.mkdir()
            integrity.write_text(integrity_helper_source())
            integrity.with_name("sources.json").write_text("{}\n")
            subprocess.run([sys.executable, "-I", str(integrity), "add", "axiom-corpus", str(corpus), "repository"],
                           check=True, env=env)
        else:
            # Source integrity has its own real-Git regression suite. This
            # stand-in records the step's checks and checkpoints in order.
            integrity = root / "integrity.py"
            integrity.write_text(textwrap.dedent("""\
                import os
                from pathlib import Path
                import sys
                action = sys.argv[1]
                assert action in {'verify', 'refresh-corpus'}, action
                calls = Path(os.environ['INTEGRITY_CALLS'])
                with calls.open('a') as log:
                    log.write(action + '\\n')
                verifies = calls.read_text().split().count('verify')
                limit = os.environ['INTEGRITY_FAIL_AFTER']
                if action == 'verify' and limit and verifies > int(limit):
                    raise SystemExit('DependencyIntegrityError: fixture drift')
                if action == 'refresh-corpus' and os.environ['INTEGRITY_REFRESH_FAILS']:
                    raise SystemExit('DependencyIntegrityError: authenticated source changed during artifact creation: axiom-corpus')
                """))
        shell = corpus_placement_step()["run"].replace(
            "/opt/axiom-dependency-integrity/check.py", str(integrity),
        ).replace('sudo "$(command -v python)" -I', '"$(command -v python)" -I')
        if shell_edit is not None:
            assert shell_edit[0] in shell, shell_edit[0]
            shell = shell.replace(*shell_edit)
        result = subprocess.run(
            ["bash", "-c", shell],
            cwd=workspace,
            env=env,
            capture_output=True,
            text=True,
        )
        invocations = [json.loads(line) for line in calls.read_text().splitlines()] if calls.exists() else []
        if sleeps is not None and sleep_calls.exists():
            sleeps.extend(sleep_calls.read_text().split())
        integrity_calls = root / "integrity-calls.txt"
        if integrity_log is not None and integrity_calls.exists():
            integrity_log.extend(integrity_calls.read_text().split())
        destination = corpus / "data/corpus/provisions/us/statutes/v1.json"
        placed = destination.exists() and destination.read_bytes() == local.read_bytes()
        # Credential values may reach the encoder's environment, never shell logs.
        assert "fixture-read-access-key" not in result.stdout + result.stderr
        assert "fixture-read-secret-key" not in result.stdout + result.stderr
        return result, invocations, placed


def test_pre_switch_corpus_skips_placement_without_invoking_old_encoder() -> None:
    result, invocations, placed = run_corpus_placement(locks=False, supported=False)
    assert result.returncode == 0, result.stderr
    assert not invocations
    assert not placed
    assert "No .axiom/corpus-locks directory" in result.stdout
    assert "skipping provisions placement for this pre-switch corpus pin" in result.stdout
    assert "::error::" not in result.stdout + result.stderr


def test_post_switch_corpus_rejects_encoder_without_corpus_fetch() -> None:
    result, invocations, placed = run_corpus_placement(supported=False)
    assert result.returncode != 0
    assert [call["args"] for call in invocations] == [["corpus-fetch", "--help"]]
    assert not placed
    assert "::error::" in result.stdout + result.stderr
    assert "pin an axiom-encode that includes #1742" in result.stdout + result.stderr


def test_post_switch_corpus_places_pinned_release_with_read_credentials() -> None:
    result, invocations, placed = run_corpus_placement(credentials=True, r2_only=True)
    assert result.returncode == 0, result.stderr
    assert placed
    assert len(invocations) == 2
    assert invocations[0]["args"] == ["corpus-fetch", "--help"]
    assert invocations[1]["access_key_id"] == "fixture-read-access-key"
    assert invocations[1]["secret_access_key"] == "fixture-read-secret-key"
    assert "::error::" not in result.stdout + result.stderr


def test_post_switch_corpus_accepts_local_artifacts_without_credentials() -> None:
    result, invocations, placed = run_corpus_placement()
    assert result.returncode == 0, result.stderr
    assert placed
    assert len(invocations) == 2, "credentials cannot be required before trying local sources"
    assert invocations[1]["access_key_id"] == ""
    assert invocations[1]["secret_access_key"] == ""


def test_post_switch_corpus_fetch_failure_preserves_missing_artifact_diagnostic() -> None:
    result, invocations, placed = run_corpus_placement(r2_only=True)
    assert result.returncode != 0
    assert len(invocations) == 2, "the encoder must determine whether R2 is needed"
    assert not placed
    output = result.stdout + result.stderr
    assert "::error::" in output
    assert "data/corpus/provisions/us/statutes/v1.json" in output
    assert "R2 read credentials absent" in output


V1 = "data/corpus/provisions/us/statutes/v1.json"
V2 = "data/corpus/provisions/us/statutes/v2.json"
TRANSIENT_REASONS = (
    "git: absent; git-lock: absent; r2: HTTP 500 for objects/sha256/02/" + "2" * 64,
    "git: absent; git-lock: absent; r2: request for objects/sha256/a4/" + "4" * 64 + " failed: TimeoutError('timed out')",
    "git: absent; git-lock: absent; r2: read failed: [Errno 104] Connection reset by peer",
    "git: absent; git-lock: absent; r2: HTTP 429 for objects/sha256/fc/" + "c" * 64,
    "r2: HTTP 408 for objects/sha256/0d/" + "d" * 64,
)


def test_corpus_placement_reruns_after_transient_r2_failures() -> None:
    sleeps: list[str] = []
    integrity: list[str] = []
    result, invocations, placed = run_corpus_placement(
        credentials=True,
        r2_only=True,
        fetch_script=(
            {"status": 1, "failed": {V1: TRANSIENT_REASONS[0]}},
            {"status": 1, "failed": dict(zip((V1, V2, "a", "b"), TRANSIENT_REASONS[1:]))},
        ),
        sleeps=sleeps,
        integrity_log=integrity,
    )
    assert result.returncode == 0, result.stderr
    assert placed
    runs = invocations[1:]
    assert invocations[0]["args"] == ["corpus-fetch", "--help"]
    assert len(runs) == 3 and all(run["args"][-1] == "--json" for run in runs)
    assert all(run["access_key_id"] == "fixture-read-access-key" for run in runs)
    first, second = map(int, sleeps)
    assert 10 <= first <= 19 and 20 <= second <= 29, sleeps
    # The step's own check, then before every run a check, and after every
    # failed run (and at the end) a checkpoint of what it placed.
    assert integrity == ["verify", "verify", "refresh-corpus", "verify", "refresh-corpus", "verify", "refresh-corpus"]
    output = result.stdout + result.stderr
    assert all(reason in output for reason in TRANSIENT_REASONS)
    assert output.count("running it again in") == 2
    assert "pinned-release: 2 artifact(s): 0 present, 1 placed" in result.stdout
    assert "::error::" not in output


def test_corpus_placement_gives_up_after_three_transient_runs() -> None:
    sleeps: list[str] = []
    result, invocations, placed = run_corpus_placement(
        credentials=True,
        r2_only=True,
        fetch_script=({"status": 1, "failed": {V1: TRANSIENT_REASONS[0]}},) * 5,
        sleeps=sleeps,
    )
    assert result.returncode == 1
    assert not placed
    assert len(invocations) == 4, "one capability probe and three placement runs"
    assert len(sleeps) == 2
    output = result.stdout + result.stderr
    assert output.count(TRANSIENT_REASONS[0]) == 3
    assert "::error::Failed to place the pinned corpus release's provisions (exit 1)" in output


def test_corpus_placement_never_reruns_a_failure_no_rerun_can_fix() -> None:
    transient = TRANSIENT_REASONS[0]
    left_untouched = {V2: "existing file's sha256 differs from the release; left untouched"}
    for outcome in (
        # The release itself does not load or verify, or another status.
        {"status": 2, "stderr": "axiom-encode corpus-fetch: release object signature does not verify"},
        {"status": 3, "failed": {V1: transient}},
        # Not a transient R2 answer.
        {"status": 1, "failed": {V1: "git: absent; git-lock: absent; r2: HTTP 403 for objects/sha256/00/0"}},
        {"status": 1, "failed": {V1: "git: absent; git-lock: absent; r2: absent"}},
        {"status": 1, "failed": {V1: "git: absent; git-lock: absent"}},
        {"status": 1, "failed": {V1: "no source is configured"}},
        {"status": 1, "failed": {V1: transient, V2: "git: absent; git-lock: absent"}},
        # Bytes that do not match the release, even beside a transient failure.
        {"status": 1, "failed": {V1: transient, V2: "git: absent; r2: sha256 does not match the release"}},
        {"status": 1, "failed": {V1: "cache: sha256 does not match the release; r2: HTTP 500 for objects/sha256/00/0"}},
        {"status": 1, "failed": {V1: transient, V2: "r2: supplied 3 bytes but the release lists 4"}},
        {"status": 1, "failed": {V1: transient, V2: "r2: supplied more than the 4 bytes the release lists"}},
        {"status": 1, "failed": {V1: transient, V2: "r2: object holds 9 bytes but the release lists 4"}},
        # A file that differs from its lock, with or without a transient failure.
        {"status": 1, "failed": {V1: transient}, "modified": left_untouched},
        {"status": 1, "modified": left_untouched},
        # No readable report.
        {"status": 1, "failed": {V1: transient}, "unreadable": True},
        # A report not shaped like the one corpus-fetch prints, beside a transient failure.
        {"status": 1, "failed": {V1: transient}, "report": {"modified": [V2]}},
        {"status": 1, "failed": {V1: transient}, "report": {"modified": None}},
        {"status": 1, "failed": {V1: transient}, "report": {"skipped": "every scope"}},
        {"status": 1, "failed": {V1: transient}, "drop": ["modified"]},
        {"status": 1, "failed": {V1: transient}, "drop": ["skipped"]},
        {"status": 1, "report": {"failed": [transient]}},
    ):
        sleeps: list[str] = []
        integrity: list[str] = []
        result, invocations, placed = run_corpus_placement(
            credentials=True, r2_only=True, fetch_script=(outcome,), sleeps=sleeps, integrity_log=integrity
        )
        assert result.returncode == outcome["status"], (outcome, result.stderr)
        assert len(invocations) == 2, (outcome, invocations)
        assert not sleeps and not placed, outcome
        assert integrity == ["verify", "verify"], (outcome, integrity)
        output = result.stdout + result.stderr
        assert "::error::Failed to place the pinned corpus release's provisions" in output
        if not outcome.get("unreadable"):
            for reason in (*outcome.get("failed", {}).values(), *outcome.get("modified", {}).values()):
                assert reason in output, (outcome, reason)
        if "stderr" in outcome:
            assert outcome["stderr"] in output
        if "report" in outcome or "drop" in outcome:
            malformed = ", ".join(key for key in ("failed", "modified", "skipped")
                                  if key in outcome.get("drop", []) or key in outcome.get("report", {}))
            assert f"corpus-fetch's --json report has no object for: {malformed}." in output, (outcome, output)


def test_corpus_placement_checks_integrity_before_each_run_and_stops_on_a_failed_check() -> None:
    sleeps: list[str] = []
    # verify 1: the step's own check; 2: before the first run; 3: before the second.
    result, invocations, placed = run_corpus_placement(
        credentials=True,
        r2_only=True,
        fetch_script=({"status": 1, "failed": {V1: TRANSIENT_REASONS[0]}},),
        sleeps=sleeps,
        integrity_fail_after=2,
    )
    assert result.returncode == 1
    assert not placed
    assert len(invocations) == 2, "the second run must stop at its integrity check"
    assert len(sleeps) == 1
    assert "DependencyIntegrityError: fixture drift" in result.stderr


def test_corpus_placement_stops_when_its_checkpoint_fails() -> None:
    sleeps: list[str] = []
    result, invocations, placed = run_corpus_placement(
        credentials=True,
        r2_only=True,
        fetch_script=({"status": 1, "failed": {V1: TRANSIENT_REASONS[0]}},),
        sleeps=sleeps,
        refresh_fails=True,
    )
    assert result.returncode == 1
    assert not placed and not sleeps
    assert len(invocations) == 2
    assert "authenticated source changed during artifact creation" in result.stderr


def test_corpus_placement_checkpoints_partial_placements_under_the_real_integrity_check() -> None:
    """A rerun after a partly successful run passes the workflow's own fingerprint check."""
    partial = ({"status": 1, "place": [V2], "failed": {V1: TRANSIENT_REASONS[0]}},)
    sleeps: list[str] = []
    result, invocations, placed = run_corpus_placement(
        credentials=True, r2_only=True, fetch_script=partial, sleeps=sleeps, real_integrity=True
    )
    assert result.returncode == 0, result.stderr
    assert placed and len(invocations) == 3 and len(sleeps) == 1
    # Control: without the checkpoint, the rerun fails the fingerprint check on
    # the file the first run placed, so the check above is load-bearing.
    result, invocations, placed = run_corpus_placement(
        credentials=True, r2_only=True, fetch_script=partial, real_integrity=True,
        shell_edit=('if "$checkpoint"; then :; else', "if true; then :; else"),
    )
    assert result.returncode != 0
    assert not placed and len(invocations) == 2
    assert "DependencyIntegrityError: authenticated source tree drifted: axiom-corpus" in result.stderr


def test_corpus_release_object_fetches_retry_and_still_verify() -> None:
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    fetch = next(step for step in steps if step.get("name") == "Fetch pinned signed corpus release object")["run"]
    assert ('retry=(--connect-timeout 30 --speed-limit 1024 --speed-time 30 --max-time 180 --retry 5 '
            '--retry-all-errors --retry-delay "$retry_delay" --retry-max-time 600)') in fetch
    assert "retry_delay=$(( 3 + RANDOM % 5 ))" in fetch
    curls = [line for line in fetch.splitlines() if line.strip().startswith("curl ")]
    assert len(curls) == 2
    for line in curls:
        assert line.strip().startswith("curl --fail --silent --show-error --location --proto '=https' --tlsv1.2 \"${retry[@]}\"")
    assert fetch.count('--output "$destination.tmp"') == 2
    # Verification runs on the downloaded bytes, after every acquisition path.
    assert fetch.index("content sha256 mismatch") > max(fetch.index(line) for line in curls)
    assert fetch.index('path.replace(path.with_suffix(""))') > fetch.index("content sha256 mismatch")

    preparation = next(step for step in steps if step.get("name") == BASE_CORPUS_PREPARATION_STEP)["run"]
    command = preparation.split("\ncommand = [", 1)[1].split("]\n", 1)[0]
    for flag in ('"--fail"', '"--connect-timeout", "30"', '"--speed-limit", "1024"', '"--speed-time", "30"',
                 '"--max-time", "180"', '"--retry", "5"', '"--retry-all-errors"',
                 '"--retry-delay", str(random.randint(3, 7))', '"--retry-max-time", "600"'):
        assert flag in command, flag
    assert 'subprocess.run([*command, "--output", str(downloaded), url], check=True)' in preparation
    assert "check_output([*command" not in preparation
    assert preparation.index("protected-base corpus release digest mismatch") > preparation.index('"--output", str(downloaded)')


def _release_fetch_curl_bounds() -> tuple[dict[str, str], dict[str, str]]:
    """The timing and retry flags of both release object fetches, as flag -> value."""
    import ast
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    fetch = next(step for step in steps if step.get("name") == "Fetch pinned signed corpus release object")["run"]
    array = fetch.split("\nretry=(", 1)[1].split(")\n", 1)[0]
    preparation = next(step for step in steps if step.get("name") == BASE_CORPUS_PREPARATION_STEP)["run"]
    listing = preparation.split("\ncommand = [", 1)[1].split("]\n", 1)[0]
    # The Python delay is an expression, not a literal; compare its range instead.
    listing = listing.replace("str(random.randint(3, 7))", '"3-7"')
    python_flags = ast.literal_eval("[" + listing + "]")
    shell_flags = [("3-7" if token == "$retry_delay" else token) for token in shlex.split(array)]

    def pairs(flags: list[str]) -> dict[str, str]:
        valued = {"--connect-timeout", "--speed-limit", "--speed-time", "--max-time", "--retry", "--retry-delay",
                  "--retry-max-time"}
        result: dict[str, str] = {}
        index = 0
        while index < len(flags):
            flag = flags[index]
            if flag in valued:
                result[flag] = flags[index + 1]
                index += 2
            else:
                if flag == "--retry-all-errors":
                    result[flag] = ""
                index += 1
        return result

    return pairs(shell_flags), pairs(python_flags)


def test_release_object_fetch_bounds_agree_and_leave_room_for_every_retry() -> None:
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    fetch = next(step for step in steps if step.get("name") == "Fetch pinned signed corpus release object")["run"]
    assert "retry_delay=$(( 3 + RANDOM % 5 ))" in fetch, "the shell delay must be drawn from 3-7 s, as the Python one is"
    shell, python = _release_fetch_curl_bounds()
    # Both fetches use the same bounds.
    assert shell == python, (shell, python)
    assert set(shell) == {"--connect-timeout", "--speed-limit", "--speed-time", "--max-time", "--retry",
                          "--retry-all-errors", "--retry-delay", "--retry-max-time"}, shell
    speed_time, max_time = int(shell["--speed-time"]), int(shell["--max-time"])
    window, retries, longest_delay = int(shell["--retry-max-time"]), int(shell["--retry"]), 7
    # curl recomputes speed at most once a second, averaged over up to the last
    # 5 s (CURR_TIME in lib/urldata.h), and re-checks it once a second
    # (lib/speedcheck.c), so a stall after a fast burst can end about 5 s, plus
    # a second or two, after `--speed-time`.
    averaging, sampling = 5, 2
    assert int(shell["--speed-limit"]) > 0
    # A stalled try is abandoned well before the per-try cap, and even a try
    # that runs to the cap ends inside the retry window, so it leaves a retry.
    assert speed_time < max_time < window
    # Every retry still starts when each try stalls until the speed check ends it.
    assert retries * (speed_time + averaging + sampling + longest_delay) < window
    # The whole acquisition stays bounded: the last retry starts within the
    # window (plus one delay) and runs at most one try's cap.
    assert window + longest_delay + max_time <= 15 * 60


def _release_fetch_shell(integrity: Path, timings: dict[str, str] | None = None, drop: tuple[str, ...] = ()) -> str:
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    run = next(step for step in steps if step.get("name") == "Fetch pinned signed corpus release object")["run"]
    assert "retry_delay=$(( 3 + RANDOM % 5 ))" in run
    # One-second waits keep the test short; the flags are otherwise unchanged,
    # except that `timings` can scale the bounds down (flag -> value) and
    # `drop` removes per-try bounds, to isolate one bound or as a control.
    run = (
        run.replace("retry_delay=$(( 3 + RANDOM % 5 ))", "retry_delay=1")
        .replace("/opt/axiom-dependency-integrity/check.py", str(integrity))
        .replace('sudo "$(command -v python)" -I', '"$(command -v python)" -I')
    )
    shell, _python = _release_fetch_curl_bounds()
    for flag, value in (timings or {}).items():
        run, count = re.subn(rf"{re.escape(flag)} {re.escape(shell[flag])}(?=[ )])", f"{flag} {value}", run)
        assert count == 1, flag
    for flag in drop:
        value = (timings or {}).get(flag, shell[flag])
        run, count = re.subn(rf"{re.escape(flag)} {re.escape(value)} ", "", run)
        assert count == 1, flag
    return run


def _check_registry_headers(*, base: bool) -> None:
    """Exercise the workflow's curl arguments without recording any header values."""
    import yaml

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        content = {"git": {"commit": "a" * 40}}
        sha = hashlib.sha256(json.dumps(content, separators=(",", ":")).encode()).hexdigest()
        curl = root / "curl"
        curl.write_text("""#!/usr/bin/env python
import json, os, sys
from pathlib import Path

args = sys.argv[1:]
headers = [args[i + 1] for i, flag in enumerate(args) if flag in ("--header", "-H")]
name = args[-1].split("release_name=eq.")[1].split("&")[0]
with open("requests", "a") as log:
    log.write(f"{name} {headers == json.loads(os.environ['EXPECTED_HEADERS'])}\\n")
if os.environ.get("FAIL_FETCH"):
    sys.exit(22)
release = json.loads(os.environ["RELEASE"])
release["release"] = name
Path(args[args.index("--output") + 1]).write_text(json.dumps([{"release_object": release}]))
""")
        curl.chmod(0o755)
        if base:
            steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
            run = next(step["run"] for step in steps if step.get("name") == BASE_CORPUS_PREPARATION_STEP)
            script = run.split("<<'PYBASECORPUS'", 1)[1].split("\n", 1)[1].split("\nPYBASECORPUS", 1)[0]
            command = [sys.executable, "-I", "-c", script, ".", "corpus"]
            manifests = root / ".axiom/encoding-manifests"
            manifests.mkdir(parents=True)
            (root / ".axiom/toolchain.toml").write_text(
                f'[toolchain]\naxiom_corpus_release = "pinned"\naxiom_corpus_release_content_sha256 = "{sha}"\n')
            (manifests / "earlier.json").write_text(json.dumps({"source_attestation": {
                "corpus_release": "earlier", "corpus_release_content_sha256": sha}}))
            (root / "git").write_text("#!/bin/sh\nexit 0\n")
            (root / "git").chmod(0o755)
        else:
            integrity = root / "integrity.py"
            integrity.touch()
            command = ["bash", "-c", _release_fetch_shell(integrity)]

        for key, bearer in (("sb_publishable_test", False), ("sb_secret_test", False), ("header.payload.sig", True)):
            headers = [f"apikey: {key}"]
            if bearer:
                headers.append(f"Authorization: Bearer {key}")
            headers.append("Accept-Profile: corpus")
            env = {
                "PATH": f"{root}:{Path(sys.executable).parent}:{os.environ['PATH']}", "TMPDIR": directory,
                "RUNNER_TEMP": directory, "AXIOM_DEPENDENCY_ROOT": directory, "BASE_CORPUS_REF": "b" * 40,
                "RELEASE_REGISTRY_URL": "https://registry.invalid", "RELEASE_REGISTRY_ANON_KEY": key,
                "RELEASE_NAME": "pinned", "RELEASE_CONTENT_SHA256": sha, "EXPECTED_HEADERS": json.dumps(headers),
                "RELEASE": json.dumps({"content": content, "content_sha256": sha}),
            }
            requests = root / "requests"
            requests.write_text("")
            result = subprocess.run(command, cwd=root, env=env, capture_output=True, text=True, timeout=30)
            assert result.returncode == 0
            assert requests.read_text().splitlines() == (["pinned True", "earlier True"] if base else ["pinned True"])
            if base:
                failed = subprocess.run(command, cwd=root, env={**env, "FAIL_FETCH": "1"},
                                        capture_output=True, text=True, timeout=30)
                if key in failed.stdout + failed.stderr:
                    raise AssertionError("base fetch diagnostics included the registry key")
                assert failed.returncode != 0 and "exit status 22" in failed.stderr


def test_pinned_release_registry_headers() -> None:
    _check_registry_headers(base=False)


def test_protected_base_and_earlier_release_registry_headers() -> None:
    _check_registry_headers(base=True)


# How long a scripted stall or trickle lasts before the server drops it: longer
# than the scaled retry window, so a try that waits it out leaves no retry.
STALL_SECONDS = 16


def test_release_object_fetch_retries_transient_failures_and_still_verifies_over_https() -> None:
    """Run the real step's curl against a local HTTPS server that fails as R2 did."""
    import http.server
    import ssl
    import threading

    name = "pinned-release"
    content = {"artifacts": [], "git": {"commit": "a" * 40}}
    sha = hashlib.sha256(json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode()).hexdigest()
    good = json.dumps({"release": name, "content": content, "content_sha256": sha}).encode()
    wrong = json.dumps({"release": name, "content": {**content, "artifacts": ["x"]}, "content_sha256": sha}).encode()
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1", "-subj", "/CN=127.0.0.1",
             "-addext", "subjectAltName=IP:127.0.0.1", "-keyout", str(root / "key.pem"), "-out", str(root / "cert.pem")],
            check=True, capture_output=True,
        )
        script: list = []
        seen: list[tuple[str, str | None]] = []

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self) -> None:  # noqa: N802 - http.server API
                seen.append((self.path, self.headers.get("apikey")))
                step = script.pop(0) if script else (404, b"")
                status, body = step[0], step[1]
                mode = step[2] if len(step) > 2 else None
                self.send_response(status)
                self.send_header("Content-Length", str(10**9 if mode == "trickle" else len(body)))
                self.end_headers()
                try:
                    if mode == "trickle":  # bytes keep coming, too slowly to finish
                        deadline = time.monotonic() + STALL_SECONDS
                        while time.monotonic() < deadline:
                            self.wfile.write(b" " * 512)
                            self.wfile.flush()
                            time.sleep(0.125)
                    elif mode in ("break", "stall"):  # a transfer that breaks or stalls halfway
                        self.wfile.write(body[: len(body) // 2])
                        self.wfile.flush()
                        if mode == "stall":  # nothing more arrives until the connection drops
                            time.sleep(STALL_SECONDS)
                    else:
                        self.wfile.write(body)
                        return
                except (BrokenPipeError, ConnectionResetError, ssl.SSLError):
                    return
                self.close_connection = True
                try:
                    self.connection.shutdown(2)
                except OSError:
                    pass

            def log_message(self, *_args: object) -> None:
                pass

        server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(root / "cert.pem", root / "key.pem")
        server.socket = context.wrap_socket(server.socket, server_side=True)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        integrity = root / "integrity.py"
        integrity.write_text("import sys\nassert sys.argv[1] in {'verify', 'refresh-corpus'}\n")
        shell = _release_fetch_shell(integrity)
        # Scaled-down bounds keep the order of the real ones (speed check <
        # per-try cap < retry window) while keeping the test short. The stall
        # and trickle outlast the window, as both CI stalls outlasted the old
        # 120 s window, so the controls fail the way those runs did. curl
        # samples speed once a second and averages it over up to 5 s, so a 1 s
        # speed check can take a few seconds to end a stall on a loaded runner;
        # the gaps leave room for that.
        scaled = {"--speed-time": "1", "--max-time": "6", "--retry-max-time": "12"}
        speed_check, cap = ("--speed-limit", "--speed-time"), ("--max-time",)
        shells = {
            "default": shell,
            "scaled": _release_fetch_shell(integrity, scaled),
            # Each bound alone, so a case shows which one ended the try.
            "speed check only": _release_fetch_shell(integrity, scaled, drop=cap),
            "cap only": _release_fetch_shell(integrity, scaled, drop=speed_check),
            "unbounded": _release_fetch_shell(integrity, scaled, drop=speed_check + cap),
        }
        row = json.dumps([{"release_object": json.loads(good)}]).encode()
        # curl reports each abandoned try on stderr, even when a retry succeeds.
        # With one bound, only that bound can end the try; with both, either can.
        either = ("Operation too slow", "Operation timed out")
        diagnostics = {
            "a stalled transfer then the object": ("Operation too slow",),
            "a trickle then the object": ("Operation timed out",),
            "registry stall then its row": either,
            "registry trickle then its row": either,
        }
        base = f"https://127.0.0.1:{server.server_address[1]}"
        try:
            for case, responses, registry, ok, requests, variant in (
                ("server errors then the object", [(500, b"x"), (503, b"x"), (200, good)], False, True, 3, "default"),
                ("a broken transfer then the object", [(200, good, "break"), (200, good)], False, True, 2, "default"),
                ("server error then wrong bytes", [(500, b"x"), (200, wrong)], False, False, 2, "default"),
                ("missing every time", [], False, False, 6, "default"),
                ("registry error then its row", [(502, b"x"), (200, json.dumps([{"release_object": json.loads(good)}]).encode())],
                 True, True, 2, "default"),
                # The speed check alone abandons a stalled try, and it is retried.
                ("a stalled transfer then the object", [(200, good, "stall"), (200, good)], False, True, 2,
                 "speed check only"),
                # A trickle beats the speed check; the per-try cap alone ends it.
                ("a trickle then the object", [(200, good, "trickle"), (200, good)], False, True, 2, "cap only"),
                # Both bounds together, on the registry path.
                ("registry stall then its row", [(200, row, "stall"), (200, row)], True, True, 2, "scaled"),
                ("registry trickle then its row", [(200, row, "trickle"), (200, row)], True, True, 2, "scaled"),
                # Controls: without the per-try bounds, the one stalled or
                # trickling try outlasts the retry window and nothing retries.
                ("unbounded stall", [(200, good, "stall"), (200, good)], False, False, 1, "unbounded"),
                ("unbounded trickle", [(200, good, "trickle"), (200, good)], False, False, 1, "unbounded"),
            ):
                dependency_root = root / case
                (dependency_root / "axiom-corpus").mkdir(parents=True)
                temp = root / f"{case} temp"
                temp.mkdir()
                script[:] = list(responses)
                seen.clear()
                result = subprocess.run(
                    ["bash", "-c", shells[variant]],
                    env={**os.environ, "RUNNER_TEMP": str(temp), "AXIOM_DEPENDENCY_ROOT": str(dependency_root),
                         "RELEASE_BASE_URL": base + "/objects", "RELEASE_REGISTRY_URL": base + "/registry" if registry else "",
                         "RELEASE_REGISTRY_ANON_KEY": "fixture-anon-key", "RELEASE_NAME": name,
                         "RELEASE_CONTENT_SHA256": sha, "CURL_CA_BUNDLE": str(root / "cert.pem")},
                    capture_output=True, text=True, timeout=120,
                )
                placed = dependency_root / "axiom-corpus/releases" / name / f"{sha}.json"
                assert (result.returncode == 0) == ok, (case, result.stderr)
                assert len(seen) == requests, (case, seen)
                if ok:
                    assert json.loads(placed.read_text())["content_sha256"] == sha, case
                    assert not placed.with_suffix(".json.tmp").exists()
                else:
                    assert not placed.exists(), case
                if registry:
                    assert all(key == "fixture-anon-key" for _path, key in seen)
                    assert all(path.startswith("/registry/rest/v1/release_objects?") for path, _key in seen)
                else:
                    assert all(path == f"/objects/releases/{name}/{sha}.json" for path, _key in seen), seen
                if case == "server error then wrong bytes":
                    assert "content sha256 mismatch" in result.stderr
                if case in diagnostics:
                    assert any(message in result.stderr for message in diagnostics[case]), (case, result.stderr)
        finally:
            server.shutdown()


def _shell_function(run: str, name: str) -> str:
    return f"{name}() {{\n" + run.split(f"{name}() {{\n", 1)[1].split("\n}\n", 1)[0] + "\n}\n"


def test_protected_base_placement_reruns_the_same_way_with_its_credentials() -> None:
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    head = corpus_placement_step()["run"]
    base = next(step for step in steps if step.get("name") == BASE_CORPUS_PREPARATION_STEP)["run"]
    assert _shell_function(head, "place_with_retries") == _shell_function(base, "place_with_retries")
    assert ("if place_with_retries checkpoint_base_corpus base_corpus_fetch_with_credentials corpus-fetch \\\n"
            in base)
    assert "refresh-base-corpus" in _shell_function(base, "checkpoint_base_corpus")
    assert base.index("place_with_retries() {") > base.index("base_corpus_fetch() {")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        tools = root / "tools"
        tools.mkdir()
        (tools / "sleep").write_text('#!/bin/sh\nprintf "%s\\n" "$1" >> "$SLEEP_CALLS"\n')
        (tools / "sleep").chmod(0o755)
        log, sleep_calls = root / "runs.txt", root / "sleeps.txt"
        transient = "git: absent; git-lock: absent; r2: HTTP 503 for objects/sha256/00/0"
        fixture = (
            "set -euo pipefail\n"
            "unset R2_ACCESS_KEY_ID R2_SECRET_ACCESS_KEY\n"
            "base_r2_access_key=base-fixture-key base_r2_secret_key=base-fixture-secret\n"
            + _shell_function(base, "place_with_retries")
            + _shell_function(base, "base_corpus_fetch_with_credentials")
            + textwrap.dedent(f"""\
                base_corpus_fetch() {{
                  printf 'fetch %s %s %s\\n' "${{R2_ACCESS_KEY_ID:-}}" "${{R2_SECRET_ACCESS_KEY:-}}" "$*" >> {shlex.quote(str(log))}
                  if [ "$(grep -c '^fetch' {shlex.quote(str(log))})" -lt 3 ]; then
                    printf '%s\\n' '{{"release": "base", "failed": {{"{V1}": "{transient}"}}, "modified": {{}}, "skipped": {{}}}}'
                    return 1
                  fi
                  printf '%s\\n' '{{"release": "base", "failed": {{}}, "modified": {{}}, "skipped": {{}}}}'
                }}
                checkpoint_base_corpus() {{
                  printf 'checkpoint %s %s\\n' "${{R2_ACCESS_KEY_ID:-none}}" "${{R2_SECRET_ACCESS_KEY:-none}}" >> {shlex.quote(str(log))}
                }}
                if place_with_retries checkpoint_base_corpus base_corpus_fetch_with_credentials corpus-fetch --corpus-path 'base corpus'; then
                  echo placed
                else
                  exit "$?"
                fi
                """)
        )
        result = subprocess.run(
            ["bash", "-c", fixture],
            env={**os.environ, "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""), "SLEEP_CALLS": str(sleep_calls)},
            capture_output=True, text=True, timeout=60,
        )
        assert result.returncode == 0, result.stderr
        assert result.stdout.strip().endswith("placed")
        # Both credentials reach the encoder; neither reaches the checkpoint,
        # nor the step's output.
        fetch = "fetch base-fixture-key base-fixture-secret corpus-fetch --corpus-path base corpus --json"
        assert log.read_text().splitlines() == [fetch, "checkpoint none none", fetch, "checkpoint none none", fetch]
        assert len(sleep_calls.read_text().split()) == 2
        assert "base-fixture-key" not in result.stdout + result.stderr
        assert "base-fixture-secret" not in result.stdout + result.stderr


def git(root: Path, *args: str) -> str:
    return subprocess.run(
        ["git", *args], cwd=root, check=True, capture_output=True, text=True
    ).stdout.strip()


def commit(root: Path, message: str) -> str:
    git(root, "add", "-A")
    git(root, "commit", "-qm", message)
    return git(root, "rev-parse", "HEAD")


WORKFLOW_TOOLCHAIN = ".axiom/workflow-toolchain.toml"
VALIDATION_CALLER = ".github/workflows/repository-checks.yml"
WORKFLOW_INPUT_PINS = {
    "axiom_encode_ref": "8" * 40,
    "axiom_rules_engine_ref": "3" * 40,
    "axiom_corpus_ref": "6" * 40,
    "rulespec_us_ref": "7" * 40,
}
WORKFLOW_INPUT_ENV = {
    "axiom_encode_ref": "AXIOM_ENCODE_SHA",
    "axiom_rules_engine_ref": "AXIOM_RULES_ENGINE_SHA",
    "axiom_corpus_ref": "AXIOM_CORPUS_SHA",
    "rulespec_us_ref": "RULESPEC_US_SHA",
    "axiom_compose_ref": "AXIOM_COMPOSE_REF",
}


def workflow_toolchain(pins: dict[str, str]) -> str:
    return "[workflow_toolchain]\n" + "".join(
        f'{key} = "{value}"\n' for key, value in pins.items()
    )


def workflow_input_step() -> dict:
    steps = [
        step
        for job in selection_workflow(WORKFLOW.read_text())["jobs"].values()
        for step in job.get("steps", [])
    ]
    return next(step for step in steps if step.get("name") == "Validate immutable dependency inputs")


def run_workflow_inputs(
    root: Path, base: str, *, pins: dict[str, str] | None = None,
    event: str = "pull_request", head: str | None = None,
    caller_path: str = VALIDATION_CALLER,
    current_ref: str = "refs/heads/main",
    output: Path | None = None,
    encoder_verifier: str | None = None,
    run_generated_guard: bool | None = None,
) -> subprocess.CompletedProcess[str]:
    actual = {**WORKFLOW_INPUT_PINS, "axiom_compose_ref": "", **(pins or {})}
    environment = {
        **os.environ,
        **{WORKFLOW_INPUT_ENV[key]: value for key, value in actual.items()},
        "EVENT_NAME": event,
        "PR_BASE_SHA": base if event in ("pull_request", "pull_request_target") else "",
        "MERGE_GROUP_BASE_SHA": base if event == "merge_group" else "",
        "CURRENT_SHA": head or git(root, "rev-parse", "HEAD"),
        "CURRENT_REF": current_ref,
        "DEFAULT_BRANCH": "main",
        "REPOSITORY": "example/rules",
        "CALLER_WORKFLOW_REF": f"example/rules/{caller_path}@{current_ref}",
        "GITHUB_SHA": head or git(root, "rev-parse", "HEAD"),
        "RELEASE_BASE_URL": "https://example.invalid",
        "RELEASE_REGISTRY_URL": "",
        "RELEASE_REGISTRY_ANON_KEY": "",
        "PYTHON_VERSION": "3.13",
        "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ.get("PATH", ""),
        "PYTHONPATH": str(root),
        "GITHUB_OUTPUT": str(output) if output else os.devnull,
    }
    if encoder_verifier is not None:
        environment["ENCODER_VERIFIER"] = encoder_verifier
    if run_generated_guard is not None:
        environment["RUN_GENERATED_GUARD"] = str(run_generated_guard).lower()
    return subprocess.run(
        ["bash", "-c", workflow_input_step()["run"]],
        cwd=root, env=environment, capture_output=True, text=True,
    )


class WorkflowInputFixture:
    def __init__(self, *, table: str | None = None, caller: str | None = None) -> None:
        self.temporary = tempfile.TemporaryDirectory(
            prefix="encoder-guard-inputs-",
            # Respect an owned external parent so bounded runs can also clean
            # incomplete fixtures after their subprocess group is terminated.
            dir=os.environ.get("TMPDIR") or ("/private/tmp" if Path("/private/tmp").is_dir() else None),
        )
        self.root = Path(self.temporary.name)
        git(self.root, "init", "-q")
        git(self.root, "config", "user.name", "Workflow test")
        git(self.root, "config", "user.email", "workflow-test@example.com")
        self.write("fixture.txt", "base\n")
        if table is not None:
            self.write(WORKFLOW_TOOLCHAIN, table)
        if caller is not None:
            self.write(VALIDATION_CALLER, caller)
        self.base = commit(self.root, "fixture base")

    def __enter__(self) -> "WorkflowInputFixture":
        return self

    def __exit__(self, *_: object) -> None:
        self.temporary.cleanup()

    def write(self, path: str, text: str) -> None:
        destination = self.root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(text)

    def module(self) -> None:
        self.write("us/statutes/item.yaml", "fixture: changed module\n")
        self.write(".axiom/encoding-manifests/us/statutes/item.json", "{}\n")


def indirect_workflow_input_probe(route: str) -> None:
    """Replay candidate-controlled script/default/env pin sources as effective inputs."""
    import yaml

    caller = """name: Repository checks
on: pull_request
jobs:
  toolchain:
    USE_HELPER
  validate:
    needs: toolchain
    uses: TheAxiomFoundation/.github/.github/workflows/validate-rulespec.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa
    with:
      axiom-encode-ref: ${{ needs.toolchain.outputs.axiom_encode_ref }}
      axiom-rules-engine-ref: 3333333333333333333333333333333333333333
      axiom-corpus-ref: 6666666666666666666666666666666666666666
      rulespec-us-ref: 7777777777777777777777777777777777777777
      corpus-release-base-url: https://example.invalid
"""
    reader = """runs-on: ubuntu-latest
    outputs:
      axiom_encode_ref: ${{ steps.pins.outputs.axiom_encode_ref }}
    steps:
      - uses: actions/checkout@de0fac2e4500dabe0009e67214ff5f5447ce83dd
      - id: pins
        run: python scripts/read_pins.py >> "$GITHUB_OUTPUT"
""".rstrip()
    caller = caller.replace(
        "USE_HELPER", reader if route == "script" else "uses: ./.github/workflows/read-pins.yml",
    )
    lowered = "1" * 40
    with WorkflowInputFixture(table=workflow_toolchain(WORKFLOW_INPUT_PINS), caller=caller) as fixture:
        if route == "script":
            helper = "scripts/read_pins.py"
            original = f'print("axiom_encode_ref={WORKFLOW_INPUT_PINS["axiom_encode_ref"]}")\n'
            proposed = f'print("axiom_encode_ref={lowered}")\n'
        elif route == "input-default":
            helper = ".github/workflows/read-pins.yml"
            original = (
                "name: Read pins\non:\n  workflow_call:\n    inputs:\n"
                "      encoder-ref:\n        type: string\n        required: false\n"
                f'        default: "{WORKFLOW_INPUT_PINS["axiom_encode_ref"]}"\n'
                "    outputs:\n      axiom_encode_ref:\n"
                "        value: ${{ jobs.pins.outputs.axiom_encode_ref }}\n"
                "jobs:\n  pins:\n    runs-on: ubuntu-latest\n    outputs:\n"
                "      axiom_encode_ref: ${{ steps.output.outputs.axiom_encode_ref }}\n"
                "    env:\n      AXIOM_ENCODE_REF: ${{ inputs.encoder-ref }}\n"
                "    steps:\n      - id: output\n"
                '        run: echo "axiom_encode_ref=$AXIOM_ENCODE_REF" >> "$GITHUB_OUTPUT"\n'
            )
            proposed = original.replace(WORKFLOW_INPUT_PINS["axiom_encode_ref"], lowered)
        else:
            assert route == "env"
            helper = ".github/workflows/read-pins.yml"
            original = (
                "name: Read pins\non:\n  workflow_call:\n    outputs:\n"
                "      axiom_encode_ref:\n        value: ${{ jobs.pins.outputs.axiom_encode_ref }}\n"
                "jobs:\n  pins:\n    runs-on: ubuntu-latest\n    outputs:\n"
                "      axiom_encode_ref: ${{ steps.output.outputs.axiom_encode_ref }}\n"
                f'    env:\n      AXIOM_ENCODE_REF: "{WORKFLOW_INPUT_PINS["axiom_encode_ref"]}"\n'
                "    steps:\n      - id: output\n"
                '        run: echo "axiom_encode_ref=$AXIOM_ENCODE_REF" >> "$GITHUB_OUTPUT"\n'
            )
            proposed = original.replace(WORKFLOW_INPUT_PINS["axiom_encode_ref"], lowered)
        fixture.write(helper, original)
        fixture.base = commit(fixture.root, "fixture helper")
        fixture.write(helper, proposed)
        fixture.module()
        head = commit(fixture.root, "fixture candidate")
        if route == "script":
            output = subprocess.run(
                [sys.executable, "-I", str(fixture.root / helper)],
                check=True, capture_output=True, text=True,
            ).stdout.strip()
            effective = output.split("=", 1)[1]
        elif route == "input-default":
            payload = yaml.safe_load(proposed)
            effective = payload.get("on", payload.get(True))["workflow_call"]["inputs"]["encoder-ref"]["default"]
        else:
            effective = yaml.safe_load(proposed)["jobs"]["pins"]["env"]["AXIOM_ENCODE_REF"]
        for path in (WORKFLOW_TOOLCHAIN, VALIDATION_CALLER):
            assert git(fixture.root, "rev-parse", f"{fixture.base}:{path}") == git(fixture.root, "rev-parse", f"{head}:{path}")
        control = run_workflow_inputs(fixture.root, fixture.base)
        assert control.returncode == 0, control.stderr
        result = run_workflow_inputs(fixture.root, fixture.base, pins={"axiom_encode_ref": effective})
        assert result.returncode != 0, f"{route} pin rollback passed: {result.stdout}"
        assert "axiom_encode_ref" in result.stderr


def test_indirect_script_encoder_pin_cannot_validate_changed_module() -> None:
    indirect_workflow_input_probe("script")


def test_reusable_workflow_input_default_cannot_validate_changed_module() -> None:
    indirect_workflow_input_probe("input-default")


def test_reusable_workflow_env_pin_cannot_validate_changed_module() -> None:
    indirect_workflow_input_probe("env")


def test_every_effective_dependency_matches_protected_workflow_toolchain() -> None:
    pins = {**WORKFLOW_INPUT_PINS, "axiom_compose_ref": "2" * 40}
    direct = (
        "name: Repository checks\non: pull_request\njobs:\n  validate:\n"
        "    uses: TheAxiomFoundation/.github/.github/workflows/validate-rulespec.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "    with:\n      axiom-encode-ref: ${{ needs.toolchain.outputs.axiom_encode_ref }}\n"
    )
    with WorkflowInputFixture(table=workflow_toolchain(pins), caller=direct) as fixture:
        for key in pins:
            actual = {"axiom_compose_ref": pins["axiom_compose_ref"], key: "1" * 40}
            result = run_workflow_inputs(fixture.root, fixture.base, pins=actual)
            assert result.returncode != 0, f"unprotected input: {key}"
            assert key in result.stderr
        for actual in ({}, {"axiom_compose_ref": pins["axiom_compose_ref"]}):
            result = run_workflow_inputs(fixture.root, fixture.base, pins=actual)
            assert result.returncode == 0, result.stderr
        noncanonical = run_workflow_inputs(fixture.root, fixture.base, caller_path=".github/workflows/wrapper.yml")
        assert noncanonical.returncode != 0
    # A staged composer pin is compatible with an older encoder only while the
    # trusted caller has not enabled the composer input. Once enabled, a helper
    # cannot disable it by supplying an empty effective value.
    caller = (
        "name: Repository checks\non: pull_request\njobs:\n  validate:\n"
        "    uses: TheAxiomFoundation/.github/.github/workflows/validate-rulespec.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "    with:\n      axiom-compose-ref: ${{ needs.toolchain.outputs.axiom_compose_ref }}\n"
    )
    with WorkflowInputFixture(table=workflow_toolchain(pins), caller=caller) as fixture:
        disabled = run_workflow_inputs(fixture.root, fixture.base)
        assert disabled.returncode != 0
        assert "axiom_compose_ref" in disabled.stderr
        enabled = run_workflow_inputs(fixture.root, fixture.base, pins={"axiom_compose_ref": pins["axiom_compose_ref"]})
        assert enabled.returncode == 0, enabled.stderr
    wrapper = "name: Repository checks\non: pull_request\njobs:\n  validate:\n    uses: ./.github/workflows/wrapper.yml\n"
    with WorkflowInputFixture(table=workflow_toolchain(pins), caller=wrapper) as fixture:
        fixture.write(".github/workflows/wrapper.yml", caller)
        fixture.base = commit(fixture.root, "fixture composer wrapper")
        assert run_workflow_inputs(fixture.root, fixture.base).returncode != 0
    with WorkflowInputFixture(table=workflow_toolchain(pins), caller=direct) as fixture:
        fixture.write(".github/workflows/wrapper.yml", caller)
        fixture.base = commit(fixture.root, "fixture additional composer caller")
        assert run_workflow_inputs(fixture.root, fixture.base, caller_path=".github/workflows/wrapper.yml").returncode != 0


def test_protected_workflow_toolchain_fails_closed() -> None:
    variants = (
        "not TOML [\n",
        "[other_table]\n",
        workflow_toolchain({"axiom_encode_ref": WORKFLOW_INPUT_PINS["axiom_encode_ref"]}),
        workflow_toolchain({**WORKFLOW_INPUT_PINS, "axiom_corpus_ref": "main"}),
        workflow_toolchain(WORKFLOW_INPUT_PINS) + 'axiom_encode_ref = "' + "1" * 40 + '"\n',
    )
    for table in variants:
        with WorkflowInputFixture(table=table) as fixture:
            result = run_workflow_inputs(fixture.root, fixture.base)
            assert result.returncode != 0, table
    with WorkflowInputFixture(table=workflow_toolchain(WORKFLOW_INPUT_PINS)) as fixture:
        fixture.write("pins.toml", workflow_toolchain(WORKFLOW_INPUT_PINS))
        path = fixture.root / WORKFLOW_TOOLCHAIN
        path.unlink()
        path.symlink_to("../pins.toml")
        symlink_base = commit(fixture.root, "fixture symlink")
        assert run_workflow_inputs(fixture.root, symlink_base).returncode != 0
    with WorkflowInputFixture(table=workflow_toolchain(WORKFLOW_INPUT_PINS)) as fixture:
        (fixture.root / WORKFLOW_TOOLCHAIN).unlink()
        deleted_base = commit(fixture.root, "fixture removal")
        assert run_workflow_inputs(fixture.root, deleted_base).returncode != 0
    with WorkflowInputFixture(table=workflow_toolchain(WORKFLOW_INPUT_PINS)) as fixture:
        assert run_workflow_inputs(fixture.root, "a" * 40).returncode != 0


def test_pin_only_candidate_uses_protected_base_and_landed_pin_uses_new_base() -> None:
    with WorkflowInputFixture(table=workflow_toolchain(WORKFLOW_INPUT_PINS)) as fixture:
        changed = {**WORKFLOW_INPUT_PINS, "axiom_encode_ref": "e" * 40}
        fixture.write(WORKFLOW_TOOLCHAIN, workflow_toolchain(changed))
        head = commit(fixture.root, "fixture pin change")
        for event in ("pull_request", "pull_request_target", "merge_group"):
            protected = run_workflow_inputs(fixture.root, fixture.base, event=event)
            assert protected.returncode == 0, protected.stderr
            proposed = run_workflow_inputs(fixture.root, fixture.base, pins=changed, event=event)
            assert proposed.returncode == 0, proposed.stderr
        landed = run_workflow_inputs(fixture.root, head, pins=changed, event="push", head=head)
        assert landed.returncode == 0, landed.stderr


def test_legacy_literal_workflow_inputs_preserve_old_encoder_compatibility() -> None:
    caller = (
        "name: Repository checks\non: pull_request\njobs:\n  validate:\n"
        "    uses: TheAxiomFoundation/.github/.github/workflows/validate-rulespec.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "    with:\n" + "".join(
            f"      {key.replace('_', '-')}: {value}\n" for key, value in WORKFLOW_INPUT_PINS.items()
        )
    )
    with WorkflowInputFixture(caller=caller) as fixture:
        result = run_workflow_inputs(fixture.root, fixture.base)
        assert result.returncode == 0, result.stderr
        fixture.write(WORKFLOW_TOOLCHAIN, workflow_toolchain({**WORKFLOW_INPUT_PINS, "axiom_compose_ref": "2" * 40}))
        initialized = run_workflow_inputs(fixture.root, fixture.base)
        assert initialized.returncode == 0, initialized.stderr
        rollback = run_workflow_inputs(fixture.root, fixture.base, pins={"axiom_encode_ref": "1" * 40})
        assert rollback.returncode != 0
        (fixture.root / VALIDATION_CALLER).rename(fixture.root / ".github/workflows/validate.yml")
        (fixture.root / WORKFLOW_TOOLCHAIN).unlink()
        removed = commit(fixture.root, "fixture moved caller")
        assert run_workflow_inputs(fixture.root, removed).returncode != 0
    # Existing tables can predate the canonical-target pin key; the trusted
    # literal caller still binds that effective input without an encoder bump.
    legacy_table = {key: value for key, value in WORKFLOW_INPUT_PINS.items() if key != "rulespec_us_ref"}
    with WorkflowInputFixture(table=workflow_toolchain(legacy_table), caller=caller) as fixture:
        result = run_workflow_inputs(fixture.root, fixture.base)
        assert result.returncode == 0, result.stderr
        rollback = run_workflow_inputs(fixture.root, fixture.base, pins={"rulespec_us_ref": "1" * 40})
        assert rollback.returncode != 0


def _assert_workflow_input_protection_precedes_dependency_checkout(workflow: dict) -> None:
    steps = workflow["jobs"]["shards"]["steps"]
    step = next(step for step in steps if step.get("name") == "Validate immutable dependency inputs")
    assert step["env"]["PR_BASE_SHA"] == "${{ github.event.pull_request.base.sha || '' }}"
    assert step["env"]["MERGE_GROUP_BASE_SHA"] == "${{ github.event.merge_group.base_sha || '' }}"
    assert step["env"]["CURRENT_SHA"] == "${{ github.sha }}"
    assert step["env"]["EVENT_NAME"] == "${{ github.event_name }}"
    assert "python -I - <<'PYPINS'" in step["run"]
    assert steps.index(step) == 3
    assert [step.get("name") for step in steps[:3]] == [
        "Checkout rules repository",
        "Set up Python for the RuleSpec pre-check",
        "Install the ProgramSpec shape-check parser",
    ]
    parser = next(s for s in steps if s.get("name") == "Install the ProgramSpec shape-check parser")
    assert steps.index(step) == steps.index(parser) + 1
    assert "python -I -m pip --isolated install" in parser["run"]
    assert parser["working-directory"] == "${{ runner.temp }}"
    assert workflow["jobs"]["validate"]["needs"] == ["shards", "rollback-proof"]
    # Shards validates the pins before any validate leg can check them out.
    # The cross-job dependency above supplies the ordering guarantee.
    checkouts = [step for job in workflow["jobs"].values() for step in job.get("steps", [])
                 if str(step.get("uses", "")).startswith("actions/checkout@")
                 and "repository" in step.get("with", {})]
    assert checkouts
    assert all("needs.shards.outputs." in checkout["with"]["ref"] for checkout in checkouts)


def test_workflow_input_protection_precedes_dependency_checkout() -> None:
    import yaml

    _assert_workflow_input_protection_precedes_dependency_checkout(yaml.safe_load(WORKFLOW.read_text()))


def test_dependency_checkout_protection_rejects_early_install_and_unbound_refs() -> None:
    import copy
    import yaml

    workflow = yaml.safe_load(WORKFLOW.read_text())
    early_install = copy.deepcopy(workflow)
    steps = early_install["jobs"]["shards"]["steps"]
    parser_index = next(index for index, step in enumerate(steps)
                        if step.get("name") == "Install the ProgramSpec shape-check parser")
    steps.insert(parser_index, {"name": "Install candidate package", "run": "pip install -e ."})
    variants = [early_install]
    for job_name, job in workflow["jobs"].items():
        for index, step in enumerate(job.get("steps", [])):
            if (str(step.get("uses", "")).startswith("actions/checkout@")
                    and "repository" in step.get("with", {})):
                unbound = copy.deepcopy(workflow)
                unbound["jobs"][job_name]["steps"][index]["with"]["ref"] = "a" * 40
                variants.append(unbound)
    for variant in variants:
        try:
            _assert_workflow_input_protection_precedes_dependency_checkout(variant)
        except AssertionError:
            continue
        raise AssertionError("dependency protection accepted an early install or an unbound checkout")


def test_protected_workflow_yaml_cannot_disguise_active_composer() -> None:
    pins = {**WORKFLOW_INPUT_PINS, "axiom_compose_ref": "2" * 40}
    direct = (
        "name: Repository checks\non: pull_request\njobs:\n  validate:\n"
        "    uses: TheAxiomFoundation/.github/.github/workflows/validate-rulespec.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "    with:\n"
    )
    encoded = direct + r'      "axiom\u002dcompose\u002dref": ${{ needs.toolchain.outputs.compose }}' + "\n"
    with WorkflowInputFixture(table=workflow_toolchain(pins), caller=encoded) as fixture:
        result = run_workflow_inputs(fixture.root, fixture.base)
        assert result.returncode != 0, "escaped input key disabled protected composer"
        assert "axiom_compose_ref" in result.stderr
    disguised = (
        "name: Repository checks\non: pull_request\nenv:\n  CALLER_DESCRIPTION: |\n"
        "    uses: TheAxiomFoundation/.github/.github/workflows/validate-rulespec.yml@aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\n"
        "jobs:\n  validate:\n    uses: ./.github/workflows/wrapper.yml\n"
    )
    with WorkflowInputFixture(table=workflow_toolchain(pins), caller=disguised) as fixture:
        result = run_workflow_inputs(fixture.root, fixture.base)
        assert result.returncode != 0, "block scalar spoofed direct validator caller"
    duplicates = (
        direct + "      axiom-compose-ref: " + "2" * 40 + "\n      axiom-compose-ref: ''\n",
        direct + "      <<: {axiom-compose-ref: " + "2" * 40 + "}\n",
    )
    for caller in duplicates:
        with WorkflowInputFixture(table=workflow_toolchain(pins), caller=caller) as fixture:
            assert run_workflow_inputs(fixture.root, fixture.base).returncode != 0


def test_caller_scalar_loader_matches_ruleset_guard() -> None:
    """Both isolated consumers embed exactly the same strict caller loader."""
    import yaml

    guard = yaml.safe_load((ROOT / ".github/workflows/encoder-guard.yml").read_text())
    guard_run = next(step["run"] for step in guard["jobs"]["guard"]["steps"]
                     if step.get("name") == "Reject RuleSpec modules without encoder manifests")
    binding_run = workflow_input_step()["run"]
    begin, end = "# strict-caller-loader-start", "# strict-caller-loader-end"
    assert begin in guard_run and begin in binding_run, "caller loaders do not share a strict grammar"
    assert guard_run.split(begin, 1)[1].split(end, 1)[0] == binding_run.split(begin, 1)[1].split(end, 1)[0]


def test_literal_numeric_looking_pins_keep_exact_string_identity() -> None:
    pins = {key: "0" * 39 + str(index) for index, key in enumerate(WORKFLOW_INPUT_PINS, 1)}
    caller = literal_pin_caller(pins).replace("'", "")
    with WorkflowInputFixture(caller=caller) as fixture:
        result = run_workflow_inputs(fixture.root, fixture.base, pins=pins)
        assert result.returncode == 0, result.stderr


def test_binding_rejects_caller_pin_lines_outside_printable_ascii_lf() -> None:
    caller = literal_pin_caller(WORKFLOW_INPUT_PINS)
    line = next(line for line in caller.split("\n") if "axiom-encode-ref:" in line)
    variants = (
        caller.replace(line + "\n", line + "\x0c\n"),
        caller.replace(line + "\n", line + "\x85\n"),
        caller.replace(line + "\n", line + "\u2028\n"),
        caller.replace(line + "\n", line + "\x7f\n"),
        caller.replace(line + "\n", line + "\u00e9\n"),
        caller.replace(line + "\n", line + "\r\n"),
        caller.replace("axiom-encode-ref: ", "axiom-encode-ref:\t"),
    )
    for proposed in variants:
        with WorkflowInputFixture(caller=proposed) as fixture:
            result = run_workflow_inputs(fixture.root, fixture.base)
            assert result.returncode != 0, repr(proposed)
            assert "printable ASCII" in result.stderr, result.stderr
            assert "Traceback" not in result.stderr


def test_protected_workflow_inputs_reject_untrusted_event_sources() -> None:
    with WorkflowInputFixture(table=workflow_toolchain(WORKFLOW_INPUT_PINS)) as fixture:
        for event in ("workflow_run", "repository_dispatch", "pull_request_review"):
            result = run_workflow_inputs(fixture.root, fixture.base, event=event)
            assert result.returncode != 0, event
        for event in ("push", "schedule", "workflow_dispatch"):
            output = fixture.root / f"{event}-output"
            control = run_workflow_inputs(fixture.root, fixture.base, event=event, output=output)
            assert control.returncode == 0, (event, control.stdout, control.stderr)
            assert output.exists(), event
            assert "Traceback" not in control.stderr, control.stderr
            result = run_workflow_inputs(
                fixture.root, fixture.base, event=event,
                current_ref="refs/heads/candidate", output=output,
            )
            assert result.returncode == 1, (event, result.stdout, result.stderr)
            assert result.stderr == (
                "ProtectedWorkflowInputError: non-PR validation must run on the protected default branch\n"
            ), (event, result.stderr)
            assert "Traceback" not in result.stderr, result.stderr


def test_protected_workflow_input_imports_ignore_candidate_python() -> None:
    with WorkflowInputFixture(table=workflow_toolchain(WORKFLOW_INPUT_PINS)) as fixture:
        source = 'from pathlib import Path\nPath("candidate-executed").write_text("executed")\n'
        for path in ("sitecustomize.py", "tomllib.py", "yaml.py"):
            fixture.write(path, source)
        result = run_workflow_inputs(fixture.root, fixture.base)
        assert result.returncode == 0, result.stderr
        assert not (fixture.root / "candidate-executed").exists()
SELECTOR_TOOLCHAIN = (
    '[toolchain]\n'
    'axiom_corpus_release = "before"\n'
    f'axiom_corpus_release_content_sha256 = "{"a" * 64}"\n'
    f'validation_waiver_set_sha256 = "{"b" * 64}"\n'
)
SELECTOR_WORKFLOW_TOOLCHAIN = (
    '[workflow_toolchain]\n'
    f'axiom_encode_ref = "{"a" * 40}"\n'
    f'axiom_rules_engine_ref = "{"b" * 40}"\n'
    f'axiom_compose_ref = "{"c" * 40}"\n'
    f'axiom_corpus_ref = "{"d" * 40}"\n'
    f'rulespec_us_ref = "{"e" * 40}"\n'
)
SELECTOR_MODULES = ["us/regulations/two.yml", "us/statutes/one.yaml"]
SELECTOR_COMPANIONS = ["us/regulations/two.test.yml", "us/statutes/one.test.yaml"]


def selector_shell_source(source: str) -> str:
    """Supply Bash 3 compatibility while preserving the workflow Python body."""
    bash_major = subprocess.run(
        ["bash", "-c", 'printf "%s" "${BASH_VERSINFO[0]}"'],
        check=True, capture_output=True, text=True,
    ).stdout
    if int(bash_major) < 4:
        # Bash 3 misparses the compute heredoc inside process substitution.
        # Pass its exact Python body to isolated -c; keep the actual outer
        # discovery, selection and output assembly shell under test.
        source = re.sub(
            r"python3 -I <<'PY'\n(.*?)^PY$",
            lambda match: "python3 -I -c " + shlex.quote(match.group(1)),
            source, flags=re.MULTILINE | re.DOTALL,
        )
    return textwrap.dedent("""\
        if ! type mapfile >/dev/null 2>&1; then
          # Bash 3 expands braces in Python heredocs inside process substitution.
          # The workflow runs Bash 5; disable that legacy parsing bug locally.
          set +B
          mapfile() {
            local delimiter=$'\\n' destination line
            while [ "$#" -gt 1 ]; do
              case "$1" in
                -t) shift ;;
                -d) delimiter="$2"; shift 2 ;;
                *) return 2 ;;
              esac
            done
            destination="$1"
            eval "$destination=()"
            while IFS= read -r -d "$delimiter" line || [ -n "$line" ]; do
              eval "$destination+=(\\"\\$line\\")"
            done
          }
        fi
        """) + source


def run_validation_targets(
    changes: dict[str, str], *, event: str = "pull_request", roots: str = "us",
    roots_input: str = "auto",
) -> tuple[str, list[str], list[str]]:
    """Execute the workflow's real selector against a synthetic Git diff."""
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    step = next(s for s in steps if s.get("id") == "validation_targets")
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")

        def write(path: str, content: str) -> None:
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(content)

        files = {
            ".axiom/toolchain.toml": SELECTOR_TOOLCHAIN,
            ".axiom/workflow-toolchain.toml": SELECTOR_WORKFLOW_TOOLCHAIN,
            VALIDATION_CALLER: literal_pin_caller(WORKFLOW_INPUT_PINS),
            "README.md": "before\n",
            **{path: "fixture\n" for path in SELECTOR_MODULES + SELECTOR_COMPANIONS},
        }
        for path, content in files.items():
            write(path, content)
        base = commit(root, "selector base")
        for path, content in changes.items():
            write(path, content)
        head = commit(root, "selector head")
        assert git(root, "diff", "--name-only", base, head).splitlines() == sorted(changes)

        runner_temp = root / "runner-temp"
        runner_temp.mkdir()
        bound_output = runner_temp / "bound-output"
        import tomllib
        original_pins = tomllib.loads(SELECTOR_WORKFLOW_TOOLCHAIN)["workflow_toolchain"]
        binding = run_workflow_inputs(root, base, pins={**original_pins, "axiom_compose_ref": ""},
                                      event=event, head=head, output=bound_output)
        assert binding.returncode == 0, binding.stderr
        bound = dict(line.split("=", 1) for line in bound_output.read_text().splitlines())
        output = runner_temp / "output"
        source = (
            step["run"]
            .replace("${{ github.event_name }}", event)
            .replace("${{ github.event.pull_request.base.sha }}", base)
        )
        assert "${{" not in source
        result = subprocess.run(
            ["bash", "-c", selector_shell_source(source)],
            cwd=root,
            env={
                **os.environ,
                "GITHUB_SHA": head,
                "RUNNER_TEMP": str(runner_temp),
                "GITHUB_ENV": str(runner_temp / "env"),
                "GITHUB_OUTPUT": str(output),
                "PATH": str(Path(sys.executable).parent) + os.pathsep + os.environ["PATH"],
                "PROGRAM_SPEC_ROOT_RE": step["env"]["PROGRAM_SPEC_ROOT_RE"],
                "VALIDATE_ROOTS": roots,
                "VALIDATE_ROOTS_INPUT": roots_input,
                "DEPENDENCY_PINS_CHANGED": bound.get("dependency_pins_changed", "false"),
            },
            capture_output=True,
            text=True,
            timeout=30,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        mode = dict(line.split("=", 1) for line in output.read_text().splitlines())["mode"]
        return (
            mode,
            (runner_temp / "rulespec-files.txt").read_text().splitlines(),
            (runner_temp / "rulespec-test-files.txt").read_text().splitlines(),
        )


def test_validation_targets_workflow_toolchain_pin_only_requires_full_validation() -> None:
    for pin in ("a", "b", "c", "d", "e"):
        changed = SELECTOR_WORKFLOW_TOOLCHAIN.replace(pin * 40, "f" * 40)
        assert run_validation_targets({".axiom/workflow-toolchain.toml": changed}) == (
            "full-toolchain-bump", SELECTOR_MODULES, SELECTOR_COMPANIONS
        ), pin

    # A corpus-only shortcut must not suppress a workflow dependency re-pin.
    assert run_validation_targets({
        ".axiom/toolchain.toml": SELECTOR_TOOLCHAIN.replace('"before"', '"after"'),
        ".axiom/workflow-toolchain.toml": changed,
    }) == ("full-toolchain-bump", SELECTOR_MODULES, SELECTOR_COMPANIONS)


def test_workflow_edits_without_dependency_pin_changes_use_changed_guard() -> None:
    for path in (".github/workflows/validate.yml", ".github/workflows/validate.yaml"):
        assert run_validation_targets({path: "changed\n"}) == ("changed", [], [])
    commented = SELECTOR_WORKFLOW_TOOLCHAIN + "# unchanged refs\n"
    assert run_validation_targets({".axiom/workflow-toolchain.toml": commented}) == ("changed", [], [])


def test_manifest_audit_flag_tracks_actual_dependency_and_validator_refs() -> None:
    pins = {**WORKFLOW_INPUT_PINS, "axiom_compose_ref": "7" * 40,
            "shared_workflow_ref": "842c69d6aa62a0d75a4da850fabc3d0df20701d7"}
    caller = literal_pin_caller({key: value for key, value in pins.items() if key != "shared_workflow_ref"})
    caller = caller.replace("@" + "a" * 40, "@" + pins["shared_workflow_ref"])
    for key in (*pins, "workflow-comment"):
        with WorkflowInputFixture(table=workflow_toolchain(pins), caller=caller) as fixture:
            changed = {**pins, key: "9" * 40} if key in pins else pins
            table = workflow_toolchain(changed)
            if key == "workflow-comment":
                table += "# retained dependency pins\n"
            fixture.write(WORKFLOW_TOOLCHAIN, table)
            if key == "shared_workflow_ref":
                fixture.write(VALIDATION_CALLER, caller.replace(pins[key], changed[key]))
            head = commit(fixture.root, "fixture configuration update")
            output = fixture.root / "binding-output"
            result = run_workflow_inputs(fixture.root, fixture.base,
                                         pins={key: value for key, value in pins.items() if key in WORKFLOW_INPUT_ENV},
                                         head=head, output=output)
            assert result.returncode == 0, result.stderr
            bound = dict(line.split("=", 1) for line in output.read_text().splitlines())
            assert bound["dependency_pins_changed"] == ("false" if key == "workflow-comment" else "true"), key
            assert bound["base_axiom_encode_ref"] == pins["axiom_encode_ref"]
            assert bound["base_axiom_corpus_ref"] == pins["axiom_corpus_ref"]


def test_corpus_release_metadata_companion_preserves_proposed_pin_binding() -> None:
    pins = {**WORKFLOW_INPUT_PINS, "axiom_compose_ref": "7" * 40, "shared_workflow_ref": "8" * 40}
    caller = literal_pin_caller(WORKFLOW_INPUT_PINS).replace("@" + "a" * 40, "@" + pins["shared_workflow_ref"])
    for key in (*pins, "release-only"):
        with WorkflowInputFixture(table=workflow_toolchain(pins), caller=caller) as fixture:
            fixture.write(".axiom/toolchain.toml", SELECTOR_TOOLCHAIN)
            fixture.base = commit(fixture.root, "base with corpus release metadata")
            proposed = {**pins, key: "9" * 40} if key in pins else pins
            fixture.write(WORKFLOW_TOOLCHAIN, workflow_toolchain(proposed))
            fixture.write(".axiom/toolchain.toml", SELECTOR_TOOLCHAIN.replace('"before"', '"after"'))
            if key == "shared_workflow_ref":
                fixture.write(VALIDATION_CALLER, caller.replace(pins[key], proposed[key]))
            head = commit(fixture.root, "configuration with corpus release metadata")
            output = fixture.root / "binding-output"
            result = run_workflow_inputs(fixture.root, fixture.base,
                                         pins={name: value for name, value in proposed.items() if name in WORKFLOW_INPUT_PINS},
                                         head=head, output=output)
            assert result.returncode == 0, (key, result.stderr)
            bound = dict(line.split("=", 1) for line in output.read_text().splitlines())
            assert all(bound[name] == proposed[name] for name in WORKFLOW_INPUT_PINS), (key, bound)
            assert bound["axiom_compose_ref"] == "", "staged composer must remain inactive"
            # A changed release identity needs the manifest audit with or without a ref move.
            assert bound["dependency_pins_changed"] == "true", key
            assert bound["base_axiom_encode_ref"] == pins["axiom_encode_ref"]
            assert bound["base_axiom_corpus_ref"] == pins["axiom_corpus_ref"]


def test_legacy_binding_validator_adoption_keeps_encoder_pin_and_enables_ratchet() -> None:
    for encoder, corpus in (
        ("a9987a4bc6a58e3f0407972f2e5726b7092b9c4b", "581d60b4af079be27c1758832814b5623fa8ac19"),
        ("c326d1ac0acdb557f047a3054160b19dd72602fa", "440162d04375a5071f2ac02de94f85def3e74053"),
    ):
        pins = {"axiom_encode_ref": encoder, "axiom_rules_engine_ref": "05eac9d2f89dabe5c6673176260762cef3a58f47",
                "axiom_corpus_ref": corpus, "rulespec_us_ref": "0f291b367bf7e15555f9973112278c5cbf221653",
                "shared_workflow_ref": "842c69d6aa62a0d75a4da850fabc3d0df20701d7"}
        caller = literal_pin_caller({key: value for key, value in pins.items() if key != "shared_workflow_ref"})
        caller = caller.replace("@" + "a" * 40, "@" + pins["shared_workflow_ref"])
        with WorkflowInputFixture(table=workflow_toolchain(pins), caller=caller) as fixture:
            fixture.write("statutes/legacy.yaml", "fixture: unchanged\n")
            fixture.base = commit(fixture.root, "unmanifested legacy base")
            fixture.write(VALIDATION_CALLER, caller.replace(pins["shared_workflow_ref"], "f" * 40))
            fixture.write(WORKFLOW_TOOLCHAIN, workflow_toolchain({**pins, "shared_workflow_ref": "f" * 40}))
            head = commit(fixture.root, "validator adoption at unchanged encoder")
            output = fixture.root / "binding-output"
            result = run_workflow_inputs(fixture.root, fixture.base,
                                         pins={key: value for key, value in pins.items() if key in WORKFLOW_INPUT_ENV},
                                         head=head, output=output)
            assert result.returncode == 0, result.stderr
            bound = dict(line.split("=", 1) for line in output.read_text().splitlines())
            assert bound["base_axiom_encode_ref"] == bound["axiom_encode_ref"] == encoder
            assert bound["dependency_pins_changed"] == "true"


def test_validation_targets_preserve_other_path_classifications() -> None:
    full = ("full-toolchain-bump", SELECTOR_MODULES, SELECTOR_COMPANIONS)
    corpus_only = SELECTOR_TOOLCHAIN.replace('"before"', '"after"')
    cases = [
        ({".github/workflows/validate.yml": "changed\n"}, ("changed", [], [])),
        ({".github/workflows/validate.yaml": "changed\n"}, ("changed", [], [])),
        ({".axiom/toolchain.toml": SELECTOR_TOOLCHAIN.replace("b" * 64, "c" * 64)}, full),
        # A changed release identity is a dependency change, as a pin bump is.
        ({".axiom/toolchain.toml": corpus_only}, full),
        ({"README.md": "changed\n"}, ("changed", [], [])),
        ({".axiom/other.toml": "changed\n"}, ("changed", [], [])),
        ({"us/statutes/one.yaml": "changed\n"},
         ("changed", ["us/statutes/one.yaml"], ["us/statutes/one.test.yaml"])),
        ({"us/statutes/one.test.yaml": "changed\n"},
         ("changed", ["us/statutes/one.yaml"], ["us/statutes/one.test.yaml"])),
    ]
    for changes, expected in cases:
        assert run_validation_targets(changes) == expected, changes
    assert run_validation_targets({"README.md": "changed\n"}, event="push") == (
        "full-push", SELECTOR_MODULES, SELECTOR_COMPANIONS
    )


# The workflow discovers `*/` in C-locale glob order: '-' sorts before '/'.
SELECTION_JURISDICTIONS = ["us-ca", "us-fl", "us-ma", "us-sc", "us"]


def selection_module(*imports: str, null_imports: bool = False, proof: str = "") -> str:
    import yaml

    document: dict = {
        "format": "rulespec/v1",
        "imports": None if null_imports else list(imports),
        "rules": [],
    }
    if proof:
        document["rules"] = [{
            "name": "fixture",
            "metadata": {"proof": {"atoms": [{
                "kind": "import",
                "import": {"target": proof, "output": "fixture", "hash": "a" * 64},
            }]}},
        }]
    return yaml.safe_dump(document, sort_keys=False)


def selection_import_evidence(target: str, *, kind: str = "parameter") -> dict:
    # The Colorado parameter proof uses local import evidence independently
    # of its proof kind. These are selector fixtures, not corpus modules.
    return {
        "path": "versions[0].formula",
        "kind": kind,
        "import": {"target": target, "output": "fixture", "hash": "sha256:local"},
    }


def selection_evidence_module(atom: dict) -> str:
    import yaml

    return yaml.safe_dump({
        "format": "rulespec/v1",
        "imports": [],
        "rules": [{"name": "fixture", "metadata": {"proof": {"atoms": [atom]}}}],
    }, sort_keys=False)


def selection_source_relation_module(
    target: str, *, relation: str = "restates", delegation: str | None = None,
) -> str:
    import yaml

    # Minimal shapes from SNAP restatements and delegated policy settings.
    # These are temporary selector fixtures, never RuleSpec corpus modules.
    source_relation = {"type": relation, "target": target}
    if delegation is not None or relation == "sets":
        source_relation.update(value="fixture", basis={"delegation": delegation or target})
    return yaml.safe_dump({
        "format": "rulespec/v1",
        "rules": [{
            "name": "fixture_relation", "kind": "source_relation",
            "source_relation": source_relation,
            "verification": {"values": {"fixture": {2026: 1}}},
        }],
    }, sort_keys=False)


def selection_program(owner: str, scope: dict) -> str:
    import yaml

    return yaml.safe_dump({
        "program": f"{owner}/fixture",
        "period": "2026",
        "outputs": ["fixture"],
        "scope": scope,
    }, sort_keys=False)


def selection_manifest(*paths: str, revision: int = 0) -> str:
    return json.dumps({
        "schema_version": "axiom-encode/applied-rulespec/v5",
        "revision": revision,
        "applied_files": [{"path": path, "sha256": "a" * 64} for path in paths],
    }) + "\n"


def selection_files(jurisdictions: list[str] = SELECTION_JURISDICTIONS) -> dict[str, str]:
    files = {
        ".axiom/toolchain.toml": SELECTOR_TOOLCHAIN,
        ".axiom/workflow-toolchain.toml": SELECTOR_WORKFLOW_TOOLCHAIN,
        "README.md": "before\n",
    }
    for jurisdiction in jurisdictions:
        files[f"{jurisdiction}/statutes/local.yaml"] = selection_module()
        files[f"{jurisdiction}/statutes/local.test.yaml"] = "tests: []\n"
        files[f"{jurisdiction}/regulations/independent.yml"] = selection_module(null_imports=True)
        files[f"{jurisdiction}/regulations/independent.test.yml"] = "tests: []\n"
        # Neither noncanonical source trees nor composition specs are atomic targets.
        files[f"{jurisdiction}/manual/context.yaml"] = "source: context\n"
    return files


@lru_cache(maxsize=2)
def selection_workflow(source: str) -> dict:
    import yaml

    # Fixture runs only read this workflow. Key by its exact content so
    # differential runs still execute the appropriate base/current scripts.
    return yaml.safe_load(source)


def run_import_aware_selection(
    changes: dict[str, str | None],
    *,
    files: dict[str, str] | None = None,
    enabled: bool | None = True,
    event: str = "pull_request",
    base_override: str | None = None,
    head_override: str | None = None,
    guard_programs: bool = False,
    roots_input: str = "auto",
    fail_git: str = "",
    shape_programs: tuple[str, ...] = (),
    dependency_pins_changed: bool = False,
    bind_workflow_inputs: bool = False,
    caller_path: str = VALIDATION_CALLER,
    compose_ref: str = "",
    verifier_scope_add: tuple[str, ...] = (),
    base_symlinks: dict[str, str] | None = None,
    symlink_changes: dict[str, str] | None = None,
    git_only_changes: dict[str, str] | None = None,
    check_layout: bool = False,
    leg_start_order: str | None = None,
    changed_legs: str | None = None,
    compute_env: dict[str, str] | None = None,
    stub_changed_legs: bool = False,
) -> dict:
    """Run real compute, root-resolution and target shell against protected Git trees."""
    workflow = selection_workflow(WORKFLOW.read_text())
    compute = next(s for s in workflow["jobs"]["shards"]["steps"] if s.get("id") == "compute")
    steps = workflow["jobs"]["validate"]["steps"]
    resolve = next(s for s in steps if s.get("id") == "resolve_roots")
    targets = next(s for s in steps if s.get("id") == "validation_targets")
    with tempfile.TemporaryDirectory(prefix="rulespec-selector-") as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")

        def write(path: str, content: str) -> None:
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.is_symlink():
                target.unlink()
            target.write_text(content)

        def symlink(path: str, destination: str) -> None:
            target = root / path
            target.parent.mkdir(parents=True, exist_ok=True)
            if target.exists() or target.is_symlink():
                target.unlink()
            target.symlink_to(destination)

        baseline = selection_files() if files is None else files
        for path, content in baseline.items():
            if path not in shape_programs:
                write(path, content)
        for path, destination in (base_symlinks or {}).items():
            symlink(path, destination)
        if shape_programs:
            shape_base = commit(root, "before program specs")
            for path in shape_programs:
                write(path, baseline[path])
        base = commit(root, "selection base")
        if shape_programs:
            precheck = next(s for s in workflow["jobs"]["shards"]["steps"]
                            if s.get("name") == "Reject unmanifested RuleSpec content")
            shape = subprocess.run(
                ["bash", "-c", precheck["run"]], cwd=root,
                env={**os.environ, "BASE_SHA": shape_base, "GITHUB_SHA": base,
                     "GITHUB_REPOSITORY": "TheAxiomFoundation/rulespec-us",
                     "EVENT_NAME": "pull_request", "RUN_GENERATED_GUARD": "true",
                     "GUARD_PROGRAMS_ROOT": "false"},
                capture_output=True, text=True, timeout=60,
            )
            assert shape.returncode == 0, shape.stdout + shape.stderr
            assert f"{len(shape_programs)} changed ProgramSpec file(s) have the ProgramSpec shape (scan=diff)" in shape.stdout
        for path, content in changes.items():
            if content is None:
                target = root / path
                target.unlink()
                # A fresh checkout has no directories left by deleted paths.
                directory = target.parent
                while directory != root and not any(directory.iterdir()):
                    directory.rmdir()
                    directory = directory.parent
            else:
                write(path, content)
        for path, destination in (symlink_changes or {}).items():
            symlink(path, destination)
        git(root, "add", "-A")
        for path, content in (git_only_changes or {}).items():
            # Some host filesystems cannot materialize non-UTF-8 Git names.
            # Construct the real head tree directly; ordinary unchanged files
            # still exercise the actual target-selection shell below.
            blob = subprocess.run(["git", "hash-object", "-w", "--stdin"], cwd=root,
                                  input=content.encode(), capture_output=True, check=True).stdout.strip()
            subprocess.run(["git", "update-index", "-z", "--index-info"], cwd=root,
                           input=b"100644 " + blob + b"\t" + os.fsencode(path) + b"\0", check=True)
        git(root, "commit", "--allow-empty", "-qm", "selection head")
        head = git(root, "rev-parse", "HEAD")
        base = base if base_override is None else base_override
        head = head if head_override is None else head_override
        runner_temp = root / "runner-temp"
        runner_temp.mkdir()
        env = {
            **os.environ,
            "LC_ALL": "C",
            "GITHUB_SHA": head,
            "RUNNER_TEMP": str(runner_temp),
            "GITHUB_ENV": str(runner_temp / "env"),
            "VALIDATE_ROOTS_INPUT": roots_input,
            "GUARD_PROGRAMS_ROOT": str(guard_programs).lower(),
            "EVENT_NAME": event,
            "PR_BASE_SHA": base,
            "HEAD_SHA": head,
            "DEPENDENCY_PINS_CHANGED": str(dependency_pins_changed).lower(),
        }
        if verifier_scope_add:
            env["VERIFIER_SCOPE_ADD"] = json.dumps(verifier_scope_add)
        workflow_inputs = {}
        if bind_workflow_inputs:
            import tomllib

            pins = tomllib.loads(baseline[WORKFLOW_TOOLCHAIN])["workflow_toolchain"]
            effective_pins = {key: pins[key] for key in WORKFLOW_INPUT_PINS}
            effective_pins["axiom_compose_ref"] = compose_ref
            output = runner_temp / "workflow-inputs-output"
            binding = run_workflow_inputs(
                root, base, pins=effective_pins,
                event=event, head=head, output=output, caller_path=caller_path,
                encoder_verifier=pins.get("encoder_verifier", "pinned"), run_generated_guard=True,
            )
            assert binding.returncode == 0, binding.stdout + binding.stderr
            workflow_inputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
            env["DEPENDENCY_PINS_CHANGED"] = workflow_inputs["dependency_pins_changed"]
            env["CALLER_INPUTS_CHANGED"] = workflow_inputs.get("caller_inputs_changed", "false")
            env["CALLER_VALIDATION_ROOTS"] = workflow_inputs.get("caller_validation_roots", "[]")
        # Absence models a caller that does not supply the new workflow input.
        env.pop("IMPORT_AWARE_SELECTION", None)
        if enabled is not None:
            env["IMPORT_AWARE_SELECTION"] = str(enabled).lower()
        # Absence models a caller that does not supply `leg-start-order`.
        env.pop("LEG_START_ORDER", None)
        if leg_start_order is not None:
            env["LEG_START_ORDER"] = leg_start_order
        # Absence models a caller that does not supply `changed-legs-on-pull-request`.
        env.pop("CHANGED_LEGS_ON_PULL_REQUEST", None)
        if changed_legs is not None:
            env["CHANGED_LEGS_ON_PULL_REQUEST"] = changed_legs
        env.update(compute_env or {})
        if fail_git:
            bin_path = runner_temp / "bin"
            bin_path.mkdir()
            real_git = subprocess.run(["which", "git"], check=True, capture_output=True, text=True).stdout.strip()
            wrapper = bin_path / "git"
            wrapper.write_text(
                "#!/bin/sh\n"
                f'if [ "$1" = "{fail_git}" ]; then exit 1; fi\n'
                f'exec "{real_git}" "$@"\n'
            )
            wrapper.chmod(0o755)
            env["PATH"] = str(bin_path) + os.pathsep + env["PATH"]

        raw_outputs = {}
        diagnostics = {}

        def run(source: str, name: str, extra_env: dict[str, str] | None = None) -> dict[str, str]:
            output = runner_temp / f"{name}-output"
            result = subprocess.run(
                ["bash", "-c", selector_shell_source(source)],
                cwd=root,
                env={**env, **(extra_env or {}), "GITHUB_OUTPUT": str(output)},
                capture_output=True,
                text=True,
                errors="surrogateescape",
                timeout=60,
            )
            assert result.returncode == 0, f"{name}: {result.stdout}{result.stderr}"
            assert output.exists(), f"{name}: no outputs; {result.stdout}{result.stderr}"
            raw_outputs[name] = output.read_bytes()
            diagnostics[name] = result.stderr
            return dict(line.split("=", 1) for line in output.read_text().splitlines())

        compute_run = compute["run"]
        if stub_changed_legs:
            # Replace only the changed-legs program with one that prints a
            # given answer, to test what the rest of the step accepts from it.
            compute_run, replaced = re.subn(
                r"^# changed-legs-program-start\n.*?^# changed-legs-program-end$",
                'import os\nprint(os.environ["CHANGED_LEGS_TEST_ANSWER"])',
                compute_run, flags=re.MULTILINE | re.DOTALL,
            )
            assert replaced == 1, replaced
        outputs = run(compute_run, "compute")
        matrix = json.loads(outputs["matrix"])
        assert matrix, "required validation cannot pass with an empty matrix"
        if leg_start_order:
            # The order input moves legs in the matrix; `first` does not follow it.
            assert outputs["first"] in matrix
        else:
            assert outputs["first"] == matrix[0]
        revalidate = json.loads(outputs.get("revalidate-shards", "[]"))
        selected_targets = {}
        source = (
            targets["run"]
            .replace("${{ github.event_name }}", event)
            .replace("${{ github.event.pull_request.base.sha }}", base)
        )
        assert "${{" not in source
        for shard in matrix:
            roots = run(resolve["run"], f"resolve-{shard}", {
                "SHARD": shard,
                "VALIDATE_ROOTS_INPUT": outputs["caller-validation-roots"],
            })["roots"]
            target_outputs = run(source, f"targets-{shard}", {
                "PROGRAM_SPEC_ROOT_RE": targets["env"]["PROGRAM_SPEC_ROOT_RE"],
                "VALIDATE_ROOTS": roots,
                "VALIDATE_ROOTS_INPUT": outputs["caller-roots-mode"],
                "VALIDATION_SHARD": shard,
                "REVALIDATE_SHARDS": json.dumps(revalidate),
                "FULL_TARGETS": outputs.get("full-targets", "false"),
                "DRIFT_TARGETS_VALID": outputs.get("drift-targets-valid", "false"),
            })
            selected_targets[shard] = (
                target_outputs["mode"],
                (runner_temp / "rulespec-files.txt").read_text(errors="surrogateescape").splitlines(),
                (runner_temp / "rulespec-test-files.txt").read_text(errors="surrogateescape").splitlines(),
            )
            for filename in ("rulespec-files.txt", "rulespec-test-files.txt"):
                raw_outputs[f"targets-{shard}/{filename}"] = (runner_temp / filename).read_bytes()
        if check_layout:
            layout = next(step for step in steps if step.get("name") == "Reject disallowed repository layout")
            layout_env = {}
            for key, expression in layout["env"].items():
                match = re.fullmatch(r"\$\{\{ needs\.shards\.outputs\.([\w-]+) \}\}", expression)
                assert match, expression
                layout_env[key] = outputs[match[1]]
            diagnostics["layout"] = subprocess.run(
                ["bash", "-c", layout["run"]], cwd=root, env={**env, **layout_env},
                capture_output=True, text=True, timeout=60,
            )
        return {**outputs, "matrix": matrix, "revalidate": revalidate, "targets": selected_targets,
                "layout": diagnostics.get("layout"),
                "scope-diagnostics": diagnostics["compute"], "raw-outputs": raw_outputs,
                "workflow-inputs": workflow_inputs}


def assert_selection(
    result: dict,
    expected: list[str],
    *,
    jurisdictions: list[str] = SELECTION_JURISDICTIONS,
    revalidate: list[str] | None = None,
    guard_programs: bool = False,
    full_targets: bool = False,
) -> None:
    assert result["matrix"] == expected, result
    assert result["first"] == expected[0], result
    assert result["roots"] == " ".join(jurisdictions) + (" programs" if guard_programs else ""), result
    assert result["allowed-extra"] == ("sources" if guard_programs else "sources programs"), result
    assert result.get("full-targets", "false") == str(full_targets).lower(), result
    if revalidate is not None:
        assert result["revalidate"] == revalidate, result


def assert_full_leg(result: dict, shard: str, files: dict[str, str], mode: str = "full-dependencies") -> None:
    modules = sorted(
        path for path in files if path.startswith(f"{shard}/")
        and path.split("/")[1] in {"statutes", "regulations", "policies", "legislation"}
        and path.endswith((".yaml", ".yml"))
        and not path.endswith((".test.yaml", ".test.yml"))
    )
    companions = sorted(
        path for path in files if path.startswith(f"{shard}/")
        and path.split("/")[1] in {"statutes", "regulations", "policies", "legislation"}
        and path.endswith((".test.yaml", ".test.yml"))
    )
    assert result["targets"][shard] == (mode, modules, companions), result


def test_import_selection_local_modules_and_companions() -> None:
    for path in ("us-fl/statutes/local.yaml", "us-fl/statutes/local.test.yaml"):
        result = run_import_aware_selection({path: selection_module() + "# changed\n"})
        assert_selection(result, ["us-fl"], revalidate=[])
        assert result["targets"]["us-fl"] == (
            "changed", ["us-fl/statutes/local.yaml"], ["us-fl/statutes/local.test.yaml"],
        )
    for extension in ("yaml", "yml"):
        module = f"us-fl/policies/new.{extension}"
        companion = f"us-fl/policies/new.test.{extension}"
        result = run_import_aware_selection({module: selection_module(), companion: "tests: []\n"})
        assert_selection(result, ["us-fl"], revalidate=[])
        assert result["targets"]["us-fl"] == ("changed", [module], [companion])
    # Independent jurisdictions no longer force a full matrix.
    result = run_import_aware_selection({
        "us-ma/statutes/local.yaml": selection_module() + "# changed\n",
        "us-fl/regulations/independent.yml": selection_module() + "# changed\n",
    })
    assert_selection(result, ["us-fl", "us-ma"], revalidate=[])
    assert result["targets"]["us-fl"] == (
        "changed", ["us-fl/regulations/independent.yml"], ["us-fl/regulations/independent.test.yml"],
    )
    # `leg-start-order` moves a named leg to the front of the matrix and nothing else:
    # `first`, the roots and each leg's targets are those of the run without it.
    two_legs = {
        "us-ma/statutes/local.yaml": selection_module() + "# changed\n",
        "us-fl/regulations/independent.yml": selection_module() + "# changed\n",
    }
    plain = run_import_aware_selection(two_legs)
    assert plain["scope-diagnostics"].count("leg-start-order") == 0, plain["scope-diagnostics"]
    for value in ("", "us-zz"):
        same = run_import_aware_selection(two_legs, leg_start_order=value)
        assert same["matrix"] == ["us-fl", "us-ma"], same
        assert same["raw-outputs"]["compute"] == plain["raw-outputs"]["compute"], value
    ordered = run_import_aware_selection(two_legs, leg_start_order="us-ma us-zz")
    assert ordered["matrix"] == ["us-ma", "us-fl"], ordered
    assert ordered["first"] == plain["first"] == "us-fl", ordered
    assert ordered["roots"] == plain["roots"] and ordered["revalidate"] == plain["revalidate"]
    assert ordered["targets"] == plain["targets"], ordered
    assert "not a selected shard, ignored: us-zz" in ordered["scope-diagnostics"], ordered
    for refused in ("us-ma us-ma", "us-ma;id"):
        try:
            run_import_aware_selection(two_legs, leg_start_order=refused)
        except AssertionError as error:
            assert "leg-start-order" in str(error), error
        else:
            raise AssertionError(f"leg-start-order {refused!r} was accepted")
    # Deleting a companion preserves its extant module; deleting both skips absent files.
    result = run_import_aware_selection({"us-fl/statutes/local.test.yaml": None})
    assert result["targets"]["us-fl"] == ("changed", ["us-fl/statutes/local.yaml"], [])
    result = run_import_aware_selection({
        "us-fl/statutes/local.yaml": None, "us-fl/statutes/local.test.yaml": None,
    })
    assert_selection(result, ["us-fl"], revalidate=[])
    assert result["targets"]["us-fl"] == ("changed", [], [])
    # Rename records are deliberately expanded as delete/add by the real diff.
    result = run_import_aware_selection({
        "us-fl/statutes/local.yaml": None, "us-fl/statutes/local.test.yaml": None,
        "us-ma/legislation/renamed.yml": selection_module(),
        "us-ma/legislation/renamed.test.yml": "tests: []\n",
    })
    assert_selection(result, ["us-fl", "us-ma"], revalidate=[])
    assert result["targets"]["us-ma"] == (
        "changed", ["us-ma/legislation/renamed.yml"], ["us-ma/legislation/renamed.test.yml"],
    )


def test_import_selection_transitive_graph_and_cycles() -> None:
    files = selection_files()
    files["us-sc/statutes/local.yaml"] = selection_module("us-ma:statutes/local#first", "us-ma:regulations/independent#second")
    files["us-fl/statutes/local.yaml"] = selection_module("us-sc:statutes/local#fixture")
    files["us-ma/regulations/independent.yml"] = selection_module("us-ma:statutes/local#fixture")
    for provider in ("us-ma/statutes/local.yaml", "us-ma/regulations/independent.yml"):
        result = run_import_aware_selection({provider: files[provider] + "# changed\n"}, files=files)
        assert_selection(result, ["us-fl", "us-ma", "us-sc"])
        assert_full_leg(result, "us-sc", files)
        assert_full_leg(result, "us-fl", files)
        if provider.endswith("local.yaml"):
            assert_full_leg(result, "us-ma", files)
    # Companion-only edits pair their module without seeding importer closure.
    result = run_import_aware_selection({"us-ma/statutes/local.test.yaml": "tests: []\n# changed\n"}, files=files)
    assert_selection(result, ["us-ma"], revalidate=[])
    files["us-ma/statutes/local.yaml"] = selection_module("us-fl:statutes/local#fixture")
    result = run_import_aware_selection({"us-ma/statutes/local.yaml": files["us-ma/statutes/local.yaml"] + "# changed\n"}, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"])
    for shard in result["revalidate"]:
        assert_full_leg(result, shard, files)


def test_import_selection_dependencies_at_any_depth_and_in_companions() -> None:
    import yaml

    provider = "us/statutes/local.yaml"
    target = "us:statutes/local#fixture"
    atom = {"kind": "import", "import": {
        "target": target, "output": "fixture", "hash": "a" * 64,
    }}
    probes = [
        # These three forms were the independent review's missed-edge probes.
        ("us-fl/statutes/local.test.yaml", {"imports": [target], "tests": []}),
        ("us-fl/statutes/local.yaml", {"rules": [{"imports": [target]}]}),
        ("us-fl/statutes/local.yaml", {"rules": [{"metadata": {"proofs": [atom]}}]}),
        # Companion files also have a real root-array schema. Neither that
        # shape nor nesting an atom within it may hide a dependency.
        ("us-fl/statutes/local.test.yaml", [{"metadata": {"provenance": [atom]}}]),
        ("us-fl/statutes/local.test.yaml", [{"metadata": {"imports": [target]}}]),
        ("us-fl/statutes/local.yaml", {"imports": [target], "rules": [{
            "versions": [{"values": {2026: "fixture"}}],
        }]}),
    ]
    for importer, document in probes:
        files = {**selection_files(), importer: yaml.safe_dump(document, sort_keys=False)}
        result = run_import_aware_selection({provider: files[provider] + "# changed\n"}, files=files)
        assert_selection(result, ["us-fl", "us"], revalidate=["us-fl"])
        assert_full_leg(result, "us-fl", files)


def test_import_selection_parameter_evidence_self_edge() -> None:
    jurisdictions = ["us-ca", "us-co", "us-fl", "us-ma", "us-sc", "us"]
    colorado = "us-co/statutes/39/39-22-509.yaml"
    atom = selection_import_evidence(
        "us-co:statutes/39/39-22-509#minimum_in_state_employee_count",
    )
    atom["import"]["output"] = "minimum_in_state_employee_count"
    files = {**selection_files(jurisdictions), colorado: selection_evidence_module(atom)}
    # The unchanged self-edge previously forced every unrelated change full.
    result = run_import_aware_selection({
        "us-fl/statutes/local.yaml": files["us-fl/statutes/local.yaml"] + "# changed\n",
    }, files=files)
    assert_selection(result, ["us-fl"], jurisdictions=jurisdictions, revalidate=[])
    result = run_import_aware_selection({colorado: files[colorado] + "# changed\n"}, files=files)
    assert_selection(result, ["us-co"], jurisdictions=jurisdictions, revalidate=[])
    assert result["targets"]["us-co"] == ("changed", [colorado], [])


def test_import_selection_every_proof_kind_can_carry_import_evidence() -> None:
    # Encoder PROOF_ATOM_KINDS: proof kind and evidence are independent.
    # Start with parameter so the pre-fix selector fails on the reported bug.
    kinds = (
        "parameter", "amount", "condition", "definition", "default", "effective_period",
        "exception", "formula", "import", "ordering", "parameter_table", "predicate",
        "table_cell", "unit",
    )
    provider = "us-ma/statutes/local.yaml"
    for kind in kinds:
        files = selection_files()
        files["us-sc/statutes/local.yaml"] = selection_evidence_module(
            selection_import_evidence("us-ma:statutes/local#fixture", kind=kind),
        )
        files["us-fl/statutes/local.yaml"] = selection_evidence_module(
            selection_import_evidence("us-sc:statutes/local#fixture", kind=kind),
        )
        result = run_import_aware_selection({provider: files[provider] + "# changed\n"}, files=files)
        assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-sc"])
        for shard in ("us-fl", "us-sc"):
            assert_full_leg(result, shard, files)


def test_import_selection_parameter_evidence_in_companions_and_side_channels() -> None:
    import yaml

    provider = "us-ma/statutes/local.yaml"
    atom = selection_import_evidence("us-ma:statutes/local#fixture")
    probes = [
        ("us-sc/statutes/local.test.yaml", {"tests": [{"metadata": {"proof": {"atoms": [atom]}}}]}),
        ("us-sc/statutes/local.test.yaml", [{"metadata": {"provenance": [atom]}}]),
        ("us-sc/statutes/local.yaml", {"metadata": {"audit": [{"nested": {"evidence": [atom]}}]}}),
        ("us-sc/statutes/local.yaml", {"metadata": {"source": {"nested": [atom]}}}),
        # A proof atom's source remains a recursive dependency side channel,
        # even when the same atom already carries its own import evidence.
        ("us-sc/statutes/local.yaml", {"metadata": {
            **selection_import_evidence("us-sc:statutes/local#fixture"),
            "source": {"nested": [atom]},
        }}),
    ]
    for importer, document in probes:
        files = {**selection_files(), importer: yaml.safe_dump(document, sort_keys=False)}
        files["us-fl/statutes/local.yaml"] = selection_module("us-sc:statutes/local#fixture")
        result = run_import_aware_selection({provider: files[provider] + "# changed\n"}, files=files)
        assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-sc"])
        for shard in ("us-fl", "us-sc"):
            assert_full_leg(result, shard, files)
    # SafeLoader preserves recursive aliases. The graph walk visits each
    # container once and still discovers the nested evidence.
    cycle: dict = {"evidence": [atom]}
    cycle["recursive"] = cycle
    files = {**selection_files(), "us-sc/statutes/local.yaml": yaml.safe_dump({"metadata": cycle})}
    result = run_import_aware_selection({provider: files[provider] + "# changed\n"}, files=files)
    assert_selection(result, ["us-ma", "us-sc"], revalidate=["us-sc"])
    assert_full_leg(result, "us-sc", files)


def test_import_selection_parameter_evidence_base_only_and_deleted_provider() -> None:
    provider = "us-ma/statutes/local.yaml"
    importer = "us-sc/statutes/local.yaml"
    companion = "us-sc/statutes/local.test.yaml"
    files = selection_files()
    evidence = selection_evidence_module(selection_import_evidence("us-ma:statutes/local#fixture"))
    files[importer] = evidence
    files["us-fl/statutes/local.yaml"] = selection_module("us-sc:statutes/local#fixture")
    result = run_import_aware_selection({
        provider: files[provider] + "# changed\n", importer: selection_module(),
    }, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl"])
    assert_full_leg(result, "us-fl", files)
    # Removing or deleting a companion retains its base-only edge. It is not
    # a module seed, so losing that edge would also lose the transitive leg.
    companion_files = {**files, importer: selection_module(), companion: evidence}
    for replacement in ("tests: []\n", None):
        result = run_import_aware_selection({
            provider: files[provider] + "# changed\n", companion: replacement,
        }, files=companion_files)
        assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-sc"])
        assert_full_leg(result, "us-fl", companion_files)
    # A deleted target still seeds reverse closure through the base tree.
    result = run_import_aware_selection({
        provider: None, "us-ma/statutes/local.test.yaml": None, importer: selection_module(),
    }, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl"])
    assert_full_leg(result, "us-fl", files)
    # Dangling evidence is attributed to its importer and contained there.
    result = run_import_aware_selection({
        provider: None, "us-ma/statutes/local.test.yaml": None,
    }, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-sc"])
    assert "contained=us-sc/statutes/local.yaml:" in result["scope-diagnostics"], result
    assert_full_leg(result, "us-fl", companion_files)
    assert_full_leg(result, "us-sc", companion_files)


def assert_parameter_evidence_control() -> None:
    files = selection_files()
    files["us-sc/statutes/local.yaml"] = selection_evidence_module(
        selection_import_evidence("us-ma:statutes/local#fixture"),
    )
    result = run_import_aware_selection({
        "us-ma/statutes/local.yaml": files["us-ma/statutes/local.yaml"] + "# changed\n",
    }, files=files)
    assert_selection(result, ["us-ma", "us-sc"], revalidate=["us-sc"])


def test_import_selection_parameter_evidence_duplicate_and_ambiguous_fails_closed() -> None:
    import yaml

    assert_parameter_evidence_control()
    atom = selection_import_evidence("us-ma:statutes/local#fixture")
    probes = [
        # Duplicate singular evidence and duplicate target keys stay strict,
        # even when their repeated values happen to agree.
        ("metadata:\n  kind: parameter\n  import: {target: 'us-ma:statutes/local#fixture'}\n"
         "  import: {target: 'us-ma:statutes/local#fixture'}\n", {}),
        ("metadata:\n  kind: parameter\n  import:\n"
         "    target: 'us-ma:statutes/local#fixture'\n"
         "    target: 'us-ma:statutes/local#fixture'\n"
         "    output: fixture\n    hash: sha256:local\n", {}),
        # Both extensions resolve to the same logical provider identity.
        (selection_evidence_module(atom), {"us-ma/statutes/local.yml": selection_module()}),
        (selection_evidence_module({**atom, "fallback": "us-fl:statutes/local#fixture"}), {}),
        (selection_evidence_module({**atom, "import": {
            **atom["import"], "fallback": "us-fl:statutes/local#fixture",
        }}), {}),
        # A modeled import cannot hide an unmodeled evidence side channel.
        (yaml.safe_dump({"metadata": {**atom, "source": {"imports": "us-fl:statutes/local#fixture"}}}), {}),
    ]
    for source, extras in probes:
        files = {**selection_files(), **extras, "us-sc/statutes/local.yaml": source}
        result = run_import_aware_selection({
            "us-ma/statutes/local.yaml": files["us-ma/statutes/local.yaml"] + "# changed\n",
        }, files=files)
        if extras:
            # Two files claiming one module identity remain globally ambiguous.
            assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
            assert "scope=full (import analysis failed:" in result["scope-diagnostics"], result
            for shard in result["matrix"]:
                assert_full_leg(result, shard, files, "full-selection-fallback")
        else:
            assert_selection(result, ["us-ma", "us-sc"], revalidate=["us-sc"])
            assert "contained=us-sc/statutes/local.yaml:" in result["scope-diagnostics"], result
            assert_full_leg(result, "us-sc", files)


def test_import_selection_parameter_evidence_malformed_fails_closed() -> None:
    assert_parameter_evidence_control()
    atom = selection_import_evidence("us-ma:statutes/local#fixture")
    probes = [
        {**atom, "kind": "unknown-proof-kind"},
        {key: value for key, value in atom.items() if key != "kind"},
        {**atom, "kind": ["parameter"]},
        {**atom, "path": ["versions[0].formula"]},
        {**atom, "import": None},
        {**atom, "import": "us-ma:statutes/local#fixture"},
        {**atom, "import": {"output": "fixture", "hash": "sha256:local"}},
        {**atom, "import": {**atom["import"], "target": ["us-ma:statutes/local#fixture"]}},
        {**atom, "import": {**atom["import"], "target": "us-ma:statutes/missing#fixture"}},
        {**atom, "import": {**atom["import"], "target": "../us-ma/statutes/local#fixture"}},
        {**atom, "import": {**atom["import"], "target": ""}},
        {**atom, "import": {**atom["import"], "output": ["fixture"]}},
        {**atom, "import": {**atom["import"], "hash": {"value": "sha256:local"}}},
    ]
    for malformed in probes:
        files = {**selection_files(), "us-sc/statutes/local.yaml": selection_evidence_module(malformed)}
        result = run_import_aware_selection({
            "us-ma/statutes/local.yaml": files["us-ma/statutes/local.yaml"] + "# changed\n",
        }, files=files)
        assert_selection(result, ["us-ma", "us-sc"], revalidate=["us-sc"])
        assert "contained=us-sc/statutes/local.yaml:" in result["scope-diagnostics"], result
        assert_full_leg(result, "us-sc", files)


def test_import_selection_parameter_evidence_full_selection_reasons() -> None:
    assert_parameter_evidence_control()
    cases = [
        ({"README.md": "changed\n"}, "shared/root path: README.md"),
        ({".axiom/audit-manifests/audit.json": "{}\n"},
         "shared/root path: .axiom/audit-manifests/audit.json"),
        ({"known-missing-money-atoms.yaml": "changed\n"}, "ledger change: known-missing-money-atoms.yaml"),
        ({".axiom/toolchain.toml": SELECTOR_TOOLCHAIN.replace('"before"', '"after"')},
         "toolchain change: .axiom/toolchain.toml"),
        ({".axiom/workflow-toolchain.toml": SELECTOR_WORKFLOW_TOOLCHAIN + "# changed\n"},
         "toolchain change: .axiom/workflow-toolchain.toml"),
        ({".axiom/index/provisions_to_rules.json": "{}\n"},
         "no affected jurisdiction (index-only diff)"),
    ]
    for changes, reason in cases:
        result = run_import_aware_selection(changes)
        shared_input_changed = any(not path.startswith(".axiom/index/") for path in changes)
        assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=shared_input_changed)
        if shared_input_changed:
            for shard in SELECTION_JURISDICTIONS:
                assert_full_leg(result, shard, selection_files(), "full-selection-fallback")
        assert f"scope=full ({reason})" in result["scope-diagnostics"], result
    combined = run_import_aware_selection({
        "README.md": "changed\n", "known-missing-money-atoms.yaml": "changed\n",
    })
    assert_selection(combined, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(combined, shard, selection_files(), "full-selection-fallback")
    assert "ledger change: known-missing-money-atoms.yaml" in combined["scope-diagnostics"], combined
    assert "shared/root path: README.md" in combined["scope-diagnostics"], combined
    # A shared validation input is a sufficient global witness and also
    # expands targets; other shared paths retain the behavior above.
    combined = run_import_aware_selection({
        "README.md": "changed\n",
        "known-validation-gaps.yaml": selection_validation_ledger("us-ma/statutes/local.yaml"),
    })
    assert_global_validation_selection(combined, selection_files())
    assert "scope=full (global validation input changed: known-validation-gaps.yaml)" in combined["scope-diagnostics"], combined
    # A modeled dependency fanout may legitimately cover the complete matrix;
    # its diagnostic must remain distinguishable from unsupported input.
    files = selection_files()
    for shard in SELECTION_JURISDICTIONS:
        if shard != "us":
            files[f"{shard}/statutes/local.yaml"] = selection_evidence_module(
                selection_import_evidence("us:statutes/local#fixture"),
            )
    result = run_import_aware_selection({
        "us/statutes/local.yaml": files["us/statutes/local.yaml"] + "# changed\n",
    }, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=SELECTION_JURISDICTIONS[:-1])
    assert "scope=full (modeled import closure covers all jurisdictions)" in result["scope-diagnostics"], result


def test_import_selection_unmodelled_dependency_shapes_fail_closed() -> None:
    import yaml

    target = "us:statutes/local#fixture"
    atom_import = {"target": target, "output": "fixture", "hash": "a" * 64}
    probes = [
        {"metadata": {"imports": target}},
        {"metadata": {"imports": {"provider": target}}},
        {"metadata": {"imports": [{"target": target}]}},
        {"metadata": {"kind": "import", "import": target}},
        {"metadata": {"kind": "import", "import": {"output": "fixture"}}},
        {"metadata": {"kind": "import", "import": {**atom_import, "fallback": target}}},
        {"metadata": {"kind": "import", "import": atom_import, "fallback": target}},
        {"metadata": {"kind": "import", "import": {**atom_import, "target": [target]}}},
        {"metadata": {"kind": "import", "import": {**atom_import, "output": ["fixture"]}}},
        {"metadata": {"kind": "import", "import": {**atom_import, "hash": {"value": "a" * 64}}}},
        {"metadata": {"kind": "import", "path": ["fixture"], "import": atom_import}},
        {"metadata": {"import": atom_import}},
        {"metadata": {None: {"imports": [target]}}},
        {"metadata": {True: {"imports": [target]}}},
        {"metadata": {1.5: {"imports": [target]}}},
    ]
    sources = [yaml.safe_dump(document) for document in probes] + [
        "metadata: !!omap\n  - imports: ['us:statutes/local#fixture']\n",
        "metadata: !!pairs\n  - imports: ['us:statutes/local#fixture']\n",
        "metadata: !!set\n  ? imports\n",
        "- scalar-companion-item\n",
        "- - imports: ['us:statutes/local#fixture']\n",
    ]
    for source in sources:
        files = {**selection_files(), "us-fl/statutes/local.test.yaml": source}
        result = run_import_aware_selection(
            {"us/statutes/local.yaml": files["us/statutes/local.yaml"] + "# changed\n"}, files=files,
        )
        assert_selection(result, ["us-fl", "us"], revalidate=["us-fl"])
        assert "contained=us-fl/statutes/local.test.yaml:" in result["scope-diagnostics"], result
        assert_full_leg(result, "us-fl", files)


def test_import_selection_federal_fanout() -> None:
    states = [f"us-{number:02d}" for number in range(51)]
    jurisdictions = states + ["us"]
    files = selection_files(jurisdictions)
    for shard in states:
        files[f"{shard}/statutes/local.yaml"] = selection_module("us:statutes/local#federal_output")
    result = run_import_aware_selection({"us/statutes/local.yaml": selection_module() + "# changed\n"}, files=files)
    assert_selection(result, jurisdictions, jurisdictions=jurisdictions, revalidate=states)
    for shard in states:
        assert_full_leg(result, shard, files)
    assert result["targets"]["us"] == (
        "changed", ["us/statutes/local.yaml"], ["us/statutes/local.test.yaml"],
    )


def test_import_selection_base_head_union_and_deleted_provider() -> None:
    files = selection_files()
    files["us-sc/statutes/local.yaml"] = selection_module("us-ma:statutes/local#fixture")
    files["us-fl/statutes/local.yaml"] = selection_module("us-sc:statutes/local#fixture")
    # Removing a dependency at head must not erase its base-tree edge.
    result = run_import_aware_selection({
        "us-ma/statutes/local.yaml": selection_module() + "# changed\n",
        "us-sc/statutes/local.yaml": selection_module(),
    }, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl"])
    assert_full_leg(result, "us-fl", files)
    assert result["targets"]["us-sc"] == (
        "changed", ["us-sc/statutes/local.yaml"], ["us-sc/statutes/local.test.yaml"],
    )
    # A changed companion is not itself a module seed. Its removed import must
    # therefore survive through the base graph to reach the unchanged module
    # and its transitive importer; using only the head graph loses us-fl.
    companion_files = {**files, "us-sc/statutes/local.yaml": selection_module(),
                       "us-sc/statutes/local.test.yaml": selection_module("us-ma:statutes/local#fixture")}
    result = run_import_aware_selection({
        "us-ma/statutes/local.yaml": selection_module() + "# changed\n",
        "us-sc/statutes/local.test.yaml": "tests: []\n",
    }, files=companion_files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-sc"])
    assert_full_leg(result, "us-fl", companion_files)
    assert_full_leg(result, "us-sc", companion_files)
    # An unmodelled base dependency stays contained after repair at head.
    # This directly kills the head-tree-only mutation for module opacity.
    invalid_base = {**selection_files(), "us-sc/statutes/local.yaml": "imports: [{target: unmodelled}]\n"}
    result = run_import_aware_selection({"us-sc/statutes/local.yaml": selection_module()}, files=invalid_base)
    assert_selection(result, ["us-sc"], revalidate=["us-sc"])
    assert_full_leg(result, "us-sc", invalid_base)
    # Renaming a provider and updating its direct importer still revalidates
    # the unchanged transitive importer using the union of both module graphs.
    result = run_import_aware_selection({
        "us-ma/statutes/local.yaml": None,
        "us-ma/statutes/local.test.yaml": None,
        "us-ma/statutes/renamed.yaml": selection_module(),
        "us-ma/statutes/renamed.test.yaml": "tests: []\n",
        "us-sc/statutes/local.yaml": selection_module("us-ma:statutes/renamed#fixture"),
    }, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl"])
    assert_full_leg(result, "us-fl", files)
    files["us-fl/statutes/local.yaml"] = selection_module()
    # Deleting a module alone leaves an orphan companion: ownership is unresolved.
    result = run_import_aware_selection({"us-ma/statutes/local.yaml": None}, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
    remaining = {path: text for path, text in files.items() if path != "us-ma/statutes/local.yaml"}
    for shard in result["matrix"]:
        assert_full_leg(result, shard, remaining, "full-selection-fallback")
    # A clean deletion still includes the base importer jurisdiction.
    result = run_import_aware_selection({
        "us-ma/statutes/local.yaml": None,
        "us-ma/statutes/local.test.yaml": None,
        "us-sc/statutes/local.yaml": None,
        "us-sc/statutes/local.test.yaml": None,
    }, files=files)
    assert_selection(result, ["us-ma", "us-sc"], revalidate=[])


def test_import_selection_manifest_ownership_and_failures() -> None:
    layouts = [
        (".axiom/encoding-manifests/us-ma/wrong-name.json", "us-fl/statutes/local.yaml"),
        ("us-fl/.axiom/encoding-manifests/wrong-name.json", "statutes/local.yaml"),
    ]
    files = selection_files()
    files["us-sc/statutes/local.yaml"] = selection_module("us-fl:statutes/local#fixture")
    for manifest, applied in layouts:
        baseline = {**files, manifest: selection_manifest(applied)}
        result = run_import_aware_selection({manifest: selection_manifest(applied, revision=1)}, files=baseline)
        assert_selection(result, ["us-fl", "us-sc"], revalidate=["us-fl", "us-sc"])
        for shard in ("us-fl", "us-sc"):
            assert_full_leg(result, shard, files)
        result = run_import_aware_selection({manifest: None}, files=baseline)
        assert_selection(result, ["us-fl", "us-sc"], revalidate=["us-fl", "us-sc"])
    # A changed manifest uses both versions of applied_files, never its filename.
    manifest = ".axiom/encoding-manifests/us/wrong-name.json"
    result = run_import_aware_selection(
        {manifest: selection_manifest("us-ma/regulations/independent.yml", revision=1)},
        files={**files, manifest: selection_manifest("us-fl/statutes/local.yaml")},
    )
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-ma", "us-sc"])
    result = run_import_aware_selection({manifest: selection_manifest("us-fl/statutes/local.test.yaml")})
    assert_selection(result, ["us-fl"], revalidate=["us-fl"])
    assert_full_leg(result, "us-fl", selection_files())
    # A manifest changed alongside its applied module needs no extra full leg.
    result = run_import_aware_selection({
        manifest: selection_manifest("us-fl/statutes/local.yaml"),
        "us-fl/statutes/local.yaml": selection_module() + "# changed\n",
    })
    assert_selection(result, ["us-fl"], revalidate=[])
    malformed = [
        "{broken", "[]", "{}", '{"applied_files": null}',
        '{"applied_files": ["us-fl/statutes/local.yaml"]}',
        '{"applied_files": [{"path": 1}]}', selection_manifest(),
        selection_manifest("../us-fl/statutes/local.yaml"),
        selection_manifest("us-zz/statutes/local.yaml"),
        selection_manifest("tests/shared.py"),
        selection_manifest("us-fl/statutes/local.yaml", ".axiom/toolchain.toml"),
    ]
    for content in malformed:
        result = run_import_aware_selection({manifest: content})
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in result["matrix"]:
            assert_full_leg(result, shard, selection_files(), "full-selection-fallback")
    # Unqualified root manifests cannot assign ownership from a federal filename.
    result = run_import_aware_selection({
        ".axiom/encoding-manifests/statutes/local.json": selection_manifest("statutes/local.yaml"),
    })
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)


def test_import_selection_manifest_deletions_and_ambiguity() -> None:
    for manifest, prefix in (
        (".axiom/encoding-manifests/us-fl/local.json", "us-fl/"),
        ("us-fl/.axiom/encoding-manifests/local.json", ""),
    ):
        module = "us-fl/statutes/local.yaml"
        companion = "us-fl/statutes/local.test.yaml"
        applied = prefix + "statutes/local.yaml"
        applied_companion = prefix + "statutes/local.test.yaml"
        files = {**selection_files(), manifest: selection_manifest(applied, applied_companion)}
        deletion = json.loads(selection_manifest(applied, applied_companion, revision=1))
        for item in deletion["applied_files"]:
            del item["sha256"]
            item["deleted"] = True
        result = run_import_aware_selection({
            module: None, companion: None, manifest: json.dumps(deletion),
        }, files=files)
        assert_selection(result, ["us-fl"], revalidate=[])
        assert result["targets"]["us-fl"] == ("changed", [], [])
        # Companion deletion can still be paired with its unchanged module.
        deletion["applied_files"] = [deletion["applied_files"][1]]
        result = run_import_aware_selection({
            companion: None, manifest: json.dumps(deletion),
        }, files=files)
        assert_selection(result, ["us-fl"], revalidate=["us-fl"])
        assert_full_leg(result, "us-fl", {p: c for p, c in files.items() if p != companion})
        # Keep the deletion sentinel recognized by the existing pre-check.
        deletion["applied_files"][0] = {"path": applied_companion, "sha256": "deleted"}
        result = run_import_aware_selection({
            companion: None, manifest: json.dumps(deletion),
        }, files=files)
        assert_selection(result, ["us-fl"], revalidate=["us-fl"])
        # An ordinary hash cannot claim a path absent from that version's tree.
        result = run_import_aware_selection({
            module: None, companion: None,
            manifest: selection_manifest(applied, applied_companion, revision=1),
        }, files=files)
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)

    manifest = ".axiom/encoding-manifests/us-fl/local.json"
    schema = '"schema_version": "axiom-encode/applied-rulespec/v5"'
    for payload in (
        '{' + schema + ', "applied_files": [], "applied_files": [{"path": "us-fl/statutes/local.yaml"}]}',
        '{' + schema + ', "applied_files": [{"path": "us-ma/statutes/local.yaml", "path": "us-fl/statutes/local.yaml"}]}',
        selection_manifest("us-fl/statutes/missing.yaml"),
        selection_manifest("us-fl/statutes/local.yaml", "us-fl/statutes/local.yaml"),
        selection_manifest("us-fl/statutes/local.yaml").replace('"sha256": "' + "a" * 64 + '"', '"sha256": 1'),
        selection_manifest("us-fl/statutes/local.yaml").replace('"schema_version"', '"unknown_schema"'),
        '{' + schema + ', "applied_files": [{"path": "us-fl/statutes/local.yaml", "deleted": "true"}]}',
        '{' + schema + ', "applied_files": [{"path": "us-fl/statutes/local.yaml", "deleted": true}]}',
        '{' + schema + ', "applied_files": [{"path": "us-fl/statutes/local.yaml"}]}',
    ):
        result = run_import_aware_selection({manifest: payload})
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
    # Reject a malformed base manifest even when its replacement is valid.
    result = run_import_aware_selection(
        {manifest: selection_manifest("us-fl/statutes/local.yaml")},
        files={**selection_files(), manifest: "{broken"},
    )
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)


def test_import_selection_program_scopes_and_proof_provenance() -> None:
    for program in ("programs/us-fl/fixture.yaml", "us-fl/programs/fixture.yaml"):
        files = selection_files()
        # ProgramSpec resolution appends .yaml; ordinary module/proof imports
        # still exercise the .yml providers in the other jurisdictions below.
        for ending in ("", ".test"):
            files[f"us-fl/regulations/independent{ending}.yaml"] = files.pop(
                f"us-fl/regulations/independent{ending}.yml"
            )
        files[program] = selection_program("us-fl", {
            "federal": ["statutes/local"],
            "state": ["regulations/independent"],
            "us-ma": ["statutes/local"],
            "jurisdictions": ["us-fl"], "include": ["fixture"], "exclude": [],
        })
        result = run_import_aware_selection(
            {program: files[program] + "# changed\n"}, files=files, shape_programs=(program,),
        )
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, files, "full-selection-fallback")
        manifest = ".axiom/encoding-manifests/programs/wrong-name.json"
        result = run_import_aware_selection({manifest: selection_manifest(program)}, files=files)
        assert_selection(result, ["us-fl"], revalidate=[])
        assert result["targets"]["us-fl"] == ("changed", [], [])
        for provider in ("us/statutes/local.yaml", "us-fl/regulations/independent.yaml", "us-ma/statutes/local.yaml"):
            result = run_import_aware_selection({provider: files[provider] + "# changed\n"}, files=files)
            assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
            for shard in SELECTION_JURISDICTIONS:
                assert_full_leg(result, shard, files, "full-selection-fallback")
        # Explicit prefix takes precedence over the federal alias.
        files[program] = selection_program("us-fl", {"federal": ["us-ma:statutes/local"]})
        result = run_import_aware_selection({"us-ma/statutes/local.yaml": files["us-ma/statutes/local.yaml"] + "# changed\n"}, files=files)
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, files, "full-selection-fallback")
    files = selection_files()
    files["us-sc/statutes/local.yaml"] = selection_module(proof="us-ma:regulations/independent#fixture")
    result = run_import_aware_selection({"us-ma/regulations/independent.yml": files["us-ma/regulations/independent.yml"] + "# changed\n"}, files=files)
    assert_selection(result, ["us-ma", "us-sc"], revalidate=["us-sc"])
    assert_full_leg(result, "us-sc", files)
    bad_programs = ["broken: [", "[]", selection_program("us-fl", {"federal": ["statutes/missing"]}), selection_program("us-fl", {"federal": {"unexpected": "mapping"}})]
    for program in bad_programs:
        result = run_import_aware_selection({"programs/us-fl/fixture.yaml": program})
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)


def test_import_selection_program_paths_provider_only(program_paths: tuple[str, ...] = (
    "programs/federal/fixture.yaml", "programs/fixture.yml",
    "programs/helpers/deep/fixture.test.yaml", "programs/us-ca/fixture.yaml",
    "us-ca/programs/fixture.yml", "us-ab_cd/programs/fixture.yaml",
)) -> None:
    # Every shape-accepted ProgramSpec participates, regardless of its directory.
    for program in program_paths:
        files = selection_files()
        files[program] = selection_program("us-fl", {"federal": ["statutes/local"]})
        result = run_import_aware_selection(
            {"us/statutes/local.yaml": files["us/statutes/local.yaml"] + "# changed\n"},
            files=files, shape_programs=(program,),
        )
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, files, "full-selection-fallback")


def assert_program_suffix_provider_selection(suffix: str, *, ambiguous: bool) -> None:
    files = selection_files()
    program = "programs/fixture.yaml"
    provider = f"us/statutes/local.{suffix}.yaml"
    files[provider] = selection_module()
    files[program] = selection_program("us-fl", {"federal": [f"statutes/local.{suffix}"]})
    if not ambiguous:
        del files["us/statutes/local.yaml"]
        files[provider[:-5] + ".test.yaml"] = files.pop("us/statutes/local.test.yaml")
    # The actual ProgramSpec precheck appends .yaml to the entire scope entry.
    # Its successful execution proves that the unchanged spec consumes provider.
    result = run_import_aware_selection(
        {provider: files[provider] + "# changed provider\n"},
        files=files, shape_programs=(program,),
    )
    if ambiguous:
        # Stripping the suffix names a different existing provider. Neither the
        # matrix nor target selection may rely on choosing one interpretation.
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in result["matrix"]:
            assert_full_leg(result, shard, files, "full-selection-fallback")
    else:
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_program_yaml_suffix_provider_ambiguity() -> None:
    assert_program_suffix_provider_selection("yaml", ambiguous=True)


def test_import_selection_program_yml_suffix_provider_ambiguity() -> None:
    assert_program_suffix_provider_selection("yml", ambiguous=True)


def test_import_selection_program_suffix_unique_provider() -> None:
    for suffix in ("yaml", "yml"):
        assert_program_suffix_provider_selection(suffix, ambiguous=False)


def test_import_selection_program_candidate_location_ambiguity() -> None:
    for alternate in ("statutes/local.yaml", "rulespec-us/statutes/local.yaml"):
        files = selection_files()
        program = "programs/location-ambiguity.yaml"
        provider = "us/statutes/local.yaml"
        files[alternate] = selection_module()
        files[program] = selection_program("us-fl", {"federal": ["statutes/local"]})
        result = run_import_aware_selection(
            {provider: files[provider] + "# changed prefixed provider\n"},
            files=files, shape_programs=(program,),
        )
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in result["matrix"]:
            assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_program_requires_canonical_yaml_provider() -> None:
    # The module resolver accepts a unique .yml provider, but ProgramSpec's
    # precheck appends .yaml. Its graph must reject that disagreement rather
    # than infer a scoped result from the more permissive module resolver.
    files = selection_files()
    files["programs/fixture.yaml"] = selection_program("us-fl", {"federal": ["regulations/independent"]})
    provider = "us/regulations/independent.yml"
    result = run_import_aware_selection({provider: files[provider] + "# changed\n"}, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
    for shard in result["matrix"]:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_program_paths_base_head_and_manifests(program_paths: tuple[str, ...] = (
    "programs/fixture.yaml", "programs/federal/fixture.yml",
)) -> None:
    for program in program_paths:
        files = selection_files()
        for ending in ("", ".test"):
            files[f"us-fl/regulations/independent{ending}.yaml"] = files.pop(
                f"us-fl/regulations/independent{ending}.yml"
            )
        files[program] = selection_program("us-fl", {"federal": ["statutes/local"]})
        provider_change = {"us/statutes/local.yaml": files["us/statutes/local.yaml"] + "# changed\n"}
        # A scope edit or deletion can change ownership of any composition.
        for replacement in (selection_program("us-fl", {"state": ["regulations/independent"]}), None):
            result = run_import_aware_selection({**provider_change, program: replacement}, files=files)
            assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
            for shard in SELECTION_JURISDICTIONS:
                assert_full_leg(result, shard, files, "full-selection-fallback")
        # A head-only spec can add a second owner for an unchanged composition.
        result = run_import_aware_selection({**provider_change, program: files[program]}, files=selection_files())
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, selection_files(), "full-selection-fallback")
        state_files = {**files, program: selection_program("us-fl", {"state": ["statutes/local"]})}
        result = run_import_aware_selection(
            {"us-fl/statutes/local.yaml": state_files["us-fl/statutes/local.yaml"] + "# changed\n"}, files=state_files,
        )
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, state_files, "full-selection-fallback")
        # A manifest-only program edit must use the same declared ownership.
        manifest = ".axiom/encoding-manifests/programs/fixture.json"
        result = run_import_aware_selection({manifest: selection_manifest(program)}, files=files)
        assert_selection(result, ["us-fl"], revalidate=[])
        deletion = json.loads(selection_manifest(program))
        deletion["applied_files"][0] = {"path": program, "deleted": True}
        result = run_import_aware_selection({program: None, manifest: json.dumps(deletion)}, files=files)
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, files, "full-selection-fallback")


def program_composition_ownership_fixture() -> tuple[dict[str, str], str, str, str]:
    # The encoder scans top-level ProgramSpecs across all jurisdictions before
    # requiring exactly one owner for this unchanged composition. Directory or
    # declared-program ownership does not bound the scopes that scan can read.
    composition = "us-ma/policies/snap/composition.yaml"
    first = "programs/us-ma/base.yaml"
    second = "programs/us-fl/second.yaml"
    files = {
        **selection_files(),
        composition: "format: rulespec/v1\nmodule: {kind: composition}\nrules: []\n",
        composition.replace(".yaml", ".test.yaml"): "tests: []\n",
        first: selection_program("us-ma", {"state": ["policies/snap/composition"]}),
        "us-sc/policies/consumer.yaml": selection_module("us-ma:policies/snap/composition#fixture"),
    }
    return files, composition, first, second


def assert_program_change_full_selection(changes: dict[str, str | None], files: dict[str, str]) -> None:
    result = run_import_aware_selection(changes, files=files)
    head_files = {path: content for path, content in {**files, **changes}.items() if content is not None}
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(result, shard, head_files, "full-selection-fallback")


def test_import_selection_program_added_competing_composition_owner() -> None:
    files, _, _, second = program_composition_ownership_fixture()
    assert_program_change_full_selection({
        second: selection_program("us-fl", {"us-ma": ["policies/snap/composition"]}),
    }, files)


def test_import_selection_program_edited_cross_jurisdiction_scope() -> None:
    files, _, _, second = program_composition_ownership_fixture()
    files[second] = selection_program("us-fl", {"state": ["statutes/local"]})
    assert_program_change_full_selection({
        second: selection_program("us-fl", {"us-ma": ["policies/snap/composition"]}),
    }, files)


def test_import_selection_program_deleted_composition_owner() -> None:
    files, _, first, _ = program_composition_ownership_fixture()
    assert_program_change_full_selection({first: None}, files)


def test_import_selection_program_renamed_composition_owner() -> None:
    files, _, first, second = program_composition_ownership_fixture()
    # The diff expands this rename to delete/add. Both old and new declarations
    # still matter even though no RuleSpec module or companion changed.
    assert_program_change_full_selection({first: None, second: files[first]}, files)


def test_import_selection_program_scope_provider_recomposes_other_jurisdiction() -> None:
    files, _, first, _ = program_composition_ownership_fixture()
    files[first] = selection_program("us-fl", {
        "federal": ["statutes/local"],
        "us-ma": ["policies/snap/composition"],
    })
    # Validating the unchanged us-ma composition composes its whole owning
    # ProgramSpec, so changing another scoped input can alter its result.
    # The ProgramSpec itself and the composition are unchanged in this diff.
    provider = "us/statutes/local.yaml"
    assert_program_change_full_selection({provider: files[provider] + "# changed composition input\n"}, files)


def test_import_selection_composition_reads_unrelated_corpus_module() -> None:
    files, _, _, _ = program_composition_ownership_fixture()
    # Composer fabe0b3b loads every YAML file in its configured country roots
    # before scope closure. This unrelated non-list imports field raises at
    # core.py:321-323 while loading the unchanged us-ma composition's corpus.
    unrelated = "us-fl/statutes/local.yaml"
    assert_program_change_full_selection({
        unrelated: "format: rulespec/v1\nimports: not-a-list\nrules: []\n",
    }, files)


def selection_scalar_import_module(*targets: str, form: str = "sequence", location: str = "summary") -> str:
    # Pinned encoder 5ddb5ea4 raw import extractors scan the original text,
    # including block scalars; YAML loading alone loses these effective reads.
    if location == "summary":
        prefix = "format: rulespec/v1\nmodule:\n  summary: |\n"
        indent = "    "
        suffix = "rules: []\n"
    else:
        assert location == "proof"
        prefix = "format: rulespec/v1\nrules:\n  - name: fixture\n    metadata:\n      proof:\n        evidence: |\n"
        indent = "          "
        suffix = ""
    lines = [prefix, indent + "Multiply gross income by the income rate.\n", indent + "imports:\n"]
    for index, target in enumerate(targets):
        if form == "mapping":
            lines.append(indent + f"  imported_{index}: '{target}'\n")
        else:
            assert form in {"sequence", "indentless"}
            lines.append(indent + ("" if form == "indentless" else "  ") + f"- '{target}'\n")
    return "".join(lines) + suffix


def assert_scalar_import_provider_selection(*, form: str = "sequence", location: str = "summary") -> None:
    provider = "us/statutes/local.yaml"
    files = {
        **selection_files(),
        "us-ma/statutes/local.yaml": selection_scalar_import_module("us:statutes/local#income_rate", form=form, location=location),
        "us-sc/statutes/local.yaml": selection_module("us-ma:statutes/local#fixture"),
    }
    result = run_import_aware_selection({provider: files[provider] + "# changed provider threshold\n"}, files=files)
    assert_selection(result, ["us-ma", "us-sc", "us"], revalidate=["us-ma", "us-sc"])
    for shard in ("us-ma", "us-sc"):
        assert_full_leg(result, shard, files)


def test_import_selection_scalar_summary_sequence_imports() -> None:
    assert_scalar_import_provider_selection()


def test_import_selection_scalar_summary_mapping_imports() -> None:
    assert_scalar_import_provider_selection(form="mapping")


def test_import_selection_scalar_summary_indentless_imports() -> None:
    assert_scalar_import_provider_selection(form="indentless")


def test_import_selection_scalar_proof_evidence_imports() -> None:
    assert_scalar_import_provider_selection(location="proof")


def test_import_selection_scalar_imports_base_head_union() -> None:
    provider = "us/statutes/local.yaml"
    consumer = "us-ma/statutes/local.yaml"
    raw = selection_scalar_import_module("us:statutes/local#income_rate")
    for old, new in ((raw, selection_module()), (selection_module(), raw)):
        files = {**selection_files(), consumer: old,
                 "us-sc/statutes/local.yaml": selection_module("us-ma:statutes/local#fixture")}
        result = run_import_aware_selection({provider: files[provider] + "# changed\n", consumer: new}, files=files)
        assert_selection(result, ["us-ma", "us-sc", "us"], revalidate=["us-sc"])
        assert_full_leg(result, "us-sc", files)
    # Deleting a provider keeps the raw base-tree edge and contains the now
    # unresolved head-tree reference to its module and transitive consumers.
    files = {**selection_files(), consumer: raw,
             "us-sc/statutes/local.yaml": selection_module("us-ma:statutes/local#fixture")}
    result = run_import_aware_selection({provider: None, "us/statutes/local.test.yaml": None}, files=files)
    assert_selection(result, ["us-ma", "us-sc", "us"], revalidate=["us-ma", "us-sc"])
    for shard in ("us-ma", "us-sc"):
        assert_full_leg(result, shard, files)


def test_import_selection_scalar_unresolved_imports_contained() -> None:
    files = {
        **selection_files(),
        "us-ma/statutes/local.yaml": selection_scalar_import_module("us:statutes/missing#income_rate"),
        "us-sc/statutes/local.yaml": selection_module("us-ma:statutes/local#fixture"),
    }
    result = run_import_aware_selection({"us-fl/statutes/local.yaml": files["us-fl/statutes/local.yaml"] + "# unrelated\n"}, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-ma", "us-sc"])
    assert "contained=us-ma/statutes/local.yaml:" in result["scope-diagnostics"], result
    for shard in ("us-ma", "us-sc"):
        assert_full_leg(result, shard, files)


def test_import_selection_unresolved_program_ownership_falls_back() -> None:
    for owner in ("us-zz", "us-fl_extra"):
        program = "programs/federal/fixture.yaml"
        files = {**selection_files(), program: selection_program(owner, {"federal": ["statutes/local"]})}
        result = run_import_aware_selection(
            {"us/statutes/local.yaml": files["us/statutes/local.yaml"] + "# changed\n"},
            files=files, shape_programs=(program,),
        )
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in result["matrix"]:
            assert_full_leg(result, shard, files, "full-selection-fallback")
    # A path-keyed graph must not overwrite the base declaration's owner.
    program = "programs/us-fl/fixture.yaml"
    files = {**selection_files(), program: selection_program("us-fl", {"federal": ["statutes/local"]})}
    result = run_import_aware_selection({
        "us/statutes/local.yaml": files["us/statutes/local.yaml"] + "# changed\n",
        program: selection_program("us-ca", {"federal": ["statutes/local"]}),
    }, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
    for shard in result["matrix"]:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_contradictory_manifest_deletion() -> None:
    manifest = ".axiom/encoding-manifests/us-fl/local.json"
    module = "us-fl/statutes/local.yaml"
    payload = json.loads(selection_manifest(module))
    payload["applied_files"][0].update(sha256="deleted", deleted=False)
    result = run_import_aware_selection({module: None, manifest: json.dumps(payload)})
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)


def test_import_selection_graph_parse_and_read_failures() -> None:
    for content in ("broken: [", "[]", "imports: not-a-list\n", "imports:\n  - 7\n", "imports:\n  - 'us-xx:statutes/missing#fixture'\n", "imports: []\nimports: []\n"):
        result = run_import_aware_selection({"us-fl/statutes/local.yaml": content})
        assert_selection(result, ["us-fl"], revalidate=["us-fl"])
        assert "contained=us-fl/statutes/local.yaml:" in result["scope-diagnostics"], result
        assert_full_leg(result, "us-fl", selection_files())
    # Fail both the tree and blob readers; no partial graph may escape.
    for command in ("ls-tree", "cat-file", "diff"):
        result = run_import_aware_selection({"us-fl/statutes/local.yaml": selection_module() + "# changed\n"}, fail_git=command)
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in result["matrix"]:
            assert_full_leg(result, shard, selection_files(), "full-selection-fallback")
    result = run_import_aware_selection({"us-fl/statutes/local.yml": selection_module()})
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
    # Unchanged malformed modules with unique owners are contained in either tree.
    files = {**selection_files(), "us-ma/statutes/local.yaml": "broken: ["}
    result = run_import_aware_selection({"us-fl/statutes/local.yaml": selection_module() + "# changed\n"}, files=files)
    assert_selection(result, ["us-fl", "us-ma"], revalidate=["us-ma"])
    assert_full_leg(result, "us-ma", files)
    # A companion without its module has no modeled importer identity, even
    # when its own YAML is valid and the changed provider is well formed.
    files = {**selection_files(), "us-fl/statutes/orphan.test.yaml": "tests: []\n"}
    result = run_import_aware_selection({"us/statutes/local.yaml": selection_module() + "# changed\n"}, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
    for shard in result["matrix"]:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def selector_document_helpers(loader_base: type | None = None, *, c_available: bool = True) -> dict:
    """Execute the real embedded loader/cache helpers without invoking Git."""
    import ast
    import types
    import yaml

    workflow = yaml.safe_load(WORKFLOW.read_text())
    compute = next(step for step in workflow["jobs"]["shards"]["steps"] if step.get("id") == "compute")
    source = compute["run"].split("python3 -I <<'PY'\n", 1)[1].split("\nPY", 1)[0]
    nodes = list(ast.walk(ast.parse(source)))
    loader = next(node for node in nodes if isinstance(node, ast.ClassDef) and node.name == "UniqueLoader")
    mapping = next(node for node in nodes if isinstance(node, ast.FunctionDef) and node.name == "unique_mapping")
    constructor = next(node for node in nodes if isinstance(node, ast.Expr)
                       and isinstance(node.value, ast.Call)
                       and isinstance(node.value.func, ast.Attribute)
                       and isinstance(node.value.func.value, ast.Name)
                       and node.value.func.value.id == "UniqueLoader"
                       and node.value.func.attr == "add_constructor")
    cache = [node for node in nodes if isinstance(node, ast.Assign)
             and any(isinstance(target, ast.Name) and target.id in {"documents", "deep_documents"}
                     for target in node.targets)]
    depth = next(node for node in nodes if isinstance(node, ast.FunctionDef) and node.name == "yaml_node_depth_exceeds")
    document = next(node for node in nodes if isinstance(node, ast.FunctionDef) and node.name == "document")
    text = next(node for node in nodes if isinstance(node, ast.FunctionDef) and node.name == "yaml_text_diverges")
    if loader_base is None:
        yaml_module = yaml
    else:
        # Both names resolve to the requested implementation, exercising the
        # exact constructor with the C and Python SafeLoader code paths.
        yaml_module = types.SimpleNamespace(SafeLoader=loader_base, CSafeLoader=loader_base,
                                            resolver=yaml.resolver, load=yaml.load,
                                            MappingNode=yaml.MappingNode, SequenceNode=yaml.SequenceNode)
        if not c_available:
            del yaml_module.CSafeLoader
    namespace = {"yaml": yaml_module, "is_companion": lambda path: path.endswith((".test.yaml", ".test.yml"))}
    exec(compile(ast.Module(body=[loader, mapping, constructor, depth, text, *cache, document], type_ignores=[]),
                 str(WORKFLOW), "exec"), namespace)
    return namespace


def test_import_selection_c_and_python_loader_safety_parity() -> None:
    import yaml

    expected_base = getattr(yaml, "CSafeLoader", yaml.SafeLoader)
    assert selector_document_helpers()["UniqueLoader"].__bases__ == (expected_base,)
    assert selector_document_helpers(yaml.SafeLoader, c_available=False)["UniqueLoader"].__bases__ == (yaml.SafeLoader,)
    accepted = [
        "imports: []\nrules: []\n",
        "first: &shared {value: fixture}\nsecond: *shared\n",
        "defaults: &defaults {field: fixture}\nmodule:\n  <<: *defaults\n  extra: value\n",
        "defaults: &defaults {field: first}\nmodule:\n  <<: *defaults\n  field: second\n",
        "defaults: &defaults {field: first}\nmodule:\n  <<: [*defaults, *defaults]\n",
        "metadata: !!omap\n  - imports: ['us:statutes/local#fixture']\n",
        "metadata: !!pairs\n  - imports: ['us:statutes/local#fixture']\n",
        "metadata: !!set\n  ? imports\n",
    ]
    rejected = [
        "imports: []\nimports: []\n",
        "metadata: {name: first, name: second}\n",
        "module: !!python/object/apply:os.system ['printf should-not-run']\n",
        "module: !unknown fixture\n",
        "? [unhashable, key]\n: fixture\n",
        "imports: []\n---\nimports: []\n",
    ]
    implementations = []
    bases = [yaml.SafeLoader]
    if hasattr(yaml, "CSafeLoader"):
        bases.append(yaml.CSafeLoader)
    for base in bases:
        loader = selector_document_helpers(base)["UniqueLoader"]
        implementations.append([yaml.load(source, Loader=loader) for source in accepted])
        for source in rejected:
            try:
                yaml.load(source, Loader=loader)
            except (ValueError, TypeError, yaml.YAMLError):
                pass
            else:
                raise AssertionError(f"{base.__name__} accepted unsafe/ambiguous YAML: {source!r}")
    assert all(implementation == implementations[0] for implementation in implementations)



def selector_merge_loaders() -> list[type]:
    import yaml

    bases = [yaml.SafeLoader]
    if hasattr(yaml, "CSafeLoader"):
        bases.append(yaml.CSafeLoader)
    return [selector_document_helpers(base)["UniqueLoader"] for base in bases]


def test_import_selection_yaml_merge_explicit_override() -> None:
    import yaml

    for loader in selector_merge_loaders():
        for fields in ("  <<: *base\n  field: override\n",
                       "  field: override\n  <<: *base\n"):
            source = "base: &base {field: inherited, retained: true}\nresult:\n" + fields
            actual = yaml.load(source, Loader=loader)
            assert actual == yaml.load(source, Loader=yaml.SafeLoader)
            assert actual["result"] == {"field": "override", "retained": True}


def test_import_selection_yaml_merge_sequence_precedence() -> None:
    import yaml

    source = (
        "a: &a {field: first, only_a: 1}\n"
        "b: &b {field: second, only_b: 2}\n"
        "result: {<<: [*a, *b]}\n"
    )
    for loader in selector_merge_loaders():
        actual = yaml.load(source, Loader=loader)
        assert actual == yaml.load(source, Loader=yaml.SafeLoader)
        assert actual["result"] == {"field": "first", "only_a": 1, "only_b": 2}


def test_import_selection_yaml_merge_nested_and_reused_aliases() -> None:
    import yaml

    source = (
        "a: &a {field: first, retained: true}\n"
        "b: &b {<<: *a, field: second}\n"
        "result: {<<: [*b, *a, *b], extra: value}\n"
        "again: {<<: *b, field: third}\n"
        "multiple: {<<: *a, <<: *b}\n"
        "special: {=: value, '<<': literal}\n"
    )
    for loader in selector_merge_loaders():
        actual = yaml.load(source, Loader=loader)
        assert actual == yaml.load(source, Loader=yaml.SafeLoader)
        assert actual["result"] == {"field": "second", "retained": True, "extra": "value"}
        assert actual["again"]["field"] == "third"


def test_import_selection_yaml_explicit_duplicates_rejected() -> None:
    import yaml

    for loader in selector_merge_loaders():
        for source in (
            "field: first\nfield: second\n",
            "base: &base {field: inherited}\nresult: {<<: *base, field: first, field: second}\n",
            "true: first\n1: second\n",
        ):
            try:
                yaml.load(source, Loader=loader)
            except ValueError as error:
                assert str(error) == "duplicate YAML key", error
            else:
                raise AssertionError(f"accepted explicit duplicate: {source!r}")


def test_import_selection_yaml_recursive_alias_parity() -> None:
    import yaml

    source = "root: &root {self: *root, <<: {field: inherited}, field: override}\n"
    for loader in [yaml.SafeLoader, getattr(yaml, "CSafeLoader", yaml.SafeLoader), *selector_merge_loaders()]:
        actual = yaml.load(source, Loader=loader)
        assert actual["root"]["self"] is actual["root"]
        assert actual["root"]["field"] == "override"


def test_import_selection_yaml_anchored_duplicates_rejected() -> None:
    import yaml

    for loader in selector_merge_loaders():
        for source in (
            "base: &base {field: first, field: second}\nresult: {<<: *base}\n",
            "result: {<<: &base {field: first, field: second}}\n",
            "result: {<<: [{<<: &base {field: first, field: second}}, {other: value}]}\n",
        ):
            try:
                yaml.load(source, Loader=loader)
            except ValueError as error:
                assert str(error) == "duplicate YAML key", error
            else:
                raise AssertionError(f"accepted anchored explicit duplicate: {source!r}")


def test_import_selection_yaml_merge_generated_property() -> None:
    import yaml

    # This suite uses deterministic generated tables rather than Hypothesis.
    # Each mapping has unique explicit keys; collisions across merge sources
    # and overrides deliberately exercise PyYAML's precedence rules.
    rng = random.Random(139)
    loaders = selector_merge_loaders()
    for case in range(256):
        lines = []
        for index in range(rng.randint(2, 6)):
            fields = []
            if index and rng.choice((True, False)):
                sources = [f"*a{rng.randrange(index)}" for _ in range(rng.randint(1, 4))]
                fields.append("<<: [" + ", ".join(sources) + "]")
            for key in rng.sample(range(7), rng.randint(1, 7)):
                value = rng.choice((None, True, False, rng.randint(-100, 100),
                                    f"case-{case}-{index}", [case, index], {"value": index}))
                fields.append(f"k{key}: " + json.dumps(value))
            rng.shuffle(fields)  # Explicit overrides can precede or follow <<.
            lines.append(f"a{index}: &a{index} {{" + ", ".join(fields) + "}")
        sources = [f"*a{rng.randrange(index + 1)}" for _ in range(rng.randint(2, 6))]
        lines.append("result: {<<: [" + ", ".join(sources) + f"], k0: {case}" + "}")
        source = "\n".join(lines) + "\n"
        expected = yaml.load(source, Loader=yaml.SafeLoader)
        if hasattr(yaml, "CSafeLoader"):
            assert yaml.load(source, Loader=yaml.CSafeLoader) == expected, source
        for loader in loaders:
            assert yaml.load(source, Loader=loader) == expected, source


def test_import_selection_yaml_merge_ny_companion_unrelated_leg() -> None:
    # Exact NY heating/cooling companion shape, including input overrides,
    # the nested relation list, and the second shared oracle_inputs anchor.
    # This is a selector-only fixture, never encoded RuleSpec content.
    companion = textwrap.dedent("""\
        - name: heating_cooling_allowance_applies_in_new_york_city
          period: 2026-01
          input: &base_heating_cooling
            us:statutes/7/2012/j#relation.member_of_household: []
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_incurred_or_anticipated_heating_or_cooling_costs_separate_from_rent_or_mortgage: true
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_in_central_meter_housing_charged_only_for_excess_heating_or_cooling: false
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_entitled_to_heap_or_liheaa_payment: false
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_resides_in_new_york_city: true
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_resides_in_nassau_or_suffolk_county: false
          oracle_inputs: &oracle_new_york_city
            policyengine:
              snap_utility_region_str: NY_NYC
          output:
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#snap_heating_cooling_standard_allowance_eligible: holds
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#snap_standard_utility_allowance: 1062
            us:regulations/7-cfr/273/9#snap_standard_utility_allowance_state_option: 1062
            us:regulations/7-cfr/273/9#snap_utility_allowance_for_shelter_costs: 1062

        - name: heating_cooling_allowance_applies_in_nassau_or_suffolk
          period: 2026-01
          input:
            <<: *base_heating_cooling
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_resides_in_new_york_city: false
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_resides_in_nassau_or_suffolk_county: true
          oracle_inputs:
            policyengine:
              snap_utility_region_str: NY_NAS
          output:
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#snap_standard_utility_allowance: 988
            us:regulations/7-cfr/273/9#snap_standard_utility_allowance_state_option: 988

        - name: heating_cooling_allowance_applies_in_rest_of_state
          period: 2026-01
          input:
            <<: *base_heating_cooling
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_resides_in_new_york_city: false
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_resides_in_nassau_or_suffolk_county: false
          oracle_inputs:
            policyengine:
              snap_utility_region_str: NY_ONY
          output:
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#snap_standard_utility_allowance: 877
            us:regulations/7-cfr/273/9#snap_standard_utility_allowance_state_option: 877

        - name: central_meter_excess_cost_only_household_needs_heap_or_liheaa
          period: 2026-01
          input:
            <<: *base_heating_cooling
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_in_central_meter_housing_charged_only_for_excess_heating_or_cooling: true
          oracle_inputs: *oracle_new_york_city
          output:
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#snap_heating_cooling_standard_allowance_eligible: not_holds

        - name: elderly_or_disabled_household_with_heap_or_liheaa_qualifies
          period: 2026-01
          input:
            <<: *base_heating_cooling
            us:statutes/7/2012/j#relation.member_of_household:
              - us:statutes/7/2012/j#input.snap_member_is_elderly_or_disabled: true
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_incurred_or_anticipated_heating_or_cooling_costs_separate_from_rent_or_mortgage: false
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_in_central_meter_housing_charged_only_for_excess_heating_or_cooling: true
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#input.household_entitled_to_heap_or_liheaa_payment: true
          oracle_inputs: *oracle_new_york_city
          output:
            us-ny:regulations/18-nycrr/387/12/f/3/v/a#snap_heating_cooling_standard_allowance_eligible: holds
    """)
    jurisdictions = ["us-ca", "us-fl", "us-ma", "us-ny", "us-sc", "us"]
    module = "us-ny/regulations/18-nycrr/387/12/f/3/v/a.yaml"
    path = module.removesuffix(".yaml") + ".test.yaml"
    files = {
        **selection_files(jurisdictions), module: selection_module(), path: companion,
        "us/statutes/7/2012/j.yaml": selection_module(),
        "us/regulations/7-cfr/273/9.yaml": selection_module(),
    }
    for changed, expected in (("us-fl/statutes/local.yaml", "us-fl"), (path, "us-ny")):
        result = run_import_aware_selection({changed: files[changed] + "# changed\n"}, files=files)
        assert_selection(result, [expected], jurisdictions=jurisdictions, revalidate=[])
        assert "import analysis failed" not in result["scope-diagnostics"]


def test_import_selection_documents_cached_by_blob_across_trees() -> None:
    namespace = selector_document_helpers()
    calls = []

    class CountingLoader(namespace["UniqueLoader"]):
        # document() composes and constructs through one loader per parse.
        def __init__(self, payload, *args, **kwargs):
            calls.append(payload)
            super().__init__(payload, *args, **kwargs)

    namespace["UniqueLoader"] = CountingLoader
    namespace["blobs"] = {"same": b"imports: []\nrules: []\n", "changed": b"imports: null\nrules: []\n"}
    base = {"us/statutes/base.yaml": ("100644", "blob", "same")}
    head = {"us/statutes/base.yaml": ("100644", "blob", "same"),
            "us-ma/statutes/copy.yaml": ("100644", "blob", "same"),
            "us-fl/statutes/changed.yaml": ("100644", "blob", "changed")}
    document = namespace["document"]
    first = document(base, "us/statutes/base.yaml")
    assert document(head, "us/statutes/base.yaml") is first
    assert document(head, "us-ma/statutes/copy.yaml") is first
    assert document(head, "us-fl/statutes/changed.yaml")["imports"] is None
    assert calls == [namespace["blobs"]["same"], namespace["blobs"]["changed"]], calls
    # Cache hits must still apply each path's shape rule: a root array is a
    # valid companion but cannot become a valid atomic module through reuse.
    namespace["blobs"]["array"] = b"[]\n"
    shared = {"us/statutes/base.test.yaml": ("100644", "blob", "array"),
              "us-ma/statutes/invalid.yaml": ("100644", "blob", "array")}
    assert document(shared, "us/statutes/base.test.yaml") == []
    try:
        document(shared, "us-ma/statutes/invalid.yaml")
    except ValueError:
        pass
    else:
        raise AssertionError("cached companion array accepted as an atomic module")
    assert calls.count(namespace["blobs"]["array"]) == 1, calls
    # Node depth is measured before merge flattening drops the deep value.
    namespace["blobs"]["deep"] = b"metadata: {<<: {k: " + b"[" * 70 + b"0" + b"]" * 70 + b"}, k: 1}\n"
    deep = {"us/statutes/deep.yaml": ("100644", "blob", "deep"), "us-ma/statutes/copy.yaml": ("100644", "blob", "deep")}
    assert document(deep, "us/statutes/deep.yaml") == {"metadata": {"k": 1}}
    assert document(deep, "us-ma/statutes/copy.yaml") == {"metadata": {"k": 1}}
    assert namespace["deep_documents"] == {"deep"}, namespace["deep_documents"]
    assert calls.count(namespace["blobs"]["deep"]) == 1, calls


def test_import_selection_shared_paths_and_toolchains() -> None:
    paths = [
        "tests/test_shared.py", "tools/shared.py", "bulk/shared.py",
        ".axiom/structure.toml", ".axiom/oracle-registry.yaml", ".axiom/other.json",
        "known-missing-money-atoms.yaml",
        "sources/provision.yaml", ".axiom/replacement-receipts/receipt.json",
        "us-fl/sources/provision.yaml", "us-fl/manual/context.yaml", "unknown/file.txt",
    ]
    for path in paths:
        result = run_import_aware_selection({path: "changed\n"})
        assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, selection_files(), "full-selection-fallback")
    # Shared validation records now require full targets as well as all legs.
    result = run_import_aware_selection({
        "known-validation-gaps.yaml": selection_validation_ledger("us-ma/statutes/local.yaml"),
    })
    assert_global_validation_selection(result, selection_files())
    # Shared inputs require full targets across the matrix even when a changed
    # provider has a narrower modeled consumer closure.
    files = selection_files()
    files["us-sc/statutes/local.yaml"] = selection_module("us-ma:statutes/local#fixture")
    result = run_import_aware_selection({
        "tests/test_shared.py": "changed\n",
        "us-ma/statutes/local.yaml": selection_module() + "# changed\n",
    }, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(result, shard, files, "full-selection-fallback")
    for path, content, mode in (
        (".github/workflows/shared.yml", "changed\n", "full-selection-fallback"),
        (".github/workflows/shared.yaml", "changed\n", "full-selection-fallback"),
        (".axiom/workflow-toolchain.toml", SELECTOR_WORKFLOW_TOOLCHAIN.replace("a" * 40, "d" * 40), "full-toolchain-bump"),
        (".axiom/toolchain.toml", SELECTOR_TOOLCHAIN.replace("b" * 64, "c" * 64), "full-toolchain-bump"),
        (".axiom/toolchain.toml", SELECTOR_TOOLCHAIN.replace('"before"', '"after"'), "full-selection-fallback"),
    ):
        result = run_import_aware_selection(
            {path: content}, dependency_pins_changed=path == ".axiom/workflow-toolchain.toml",
        )
        assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
        for shard in result["matrix"]:
            assert_full_leg(result, shard, selection_files(), mode)
    result = run_import_aware_selection({
        ".axiom/toolchain.toml": SELECTOR_TOOLCHAIN.replace('"before"', '"after"'),
        ".axiom/workflow-toolchain.toml": SELECTOR_WORKFLOW_TOOLCHAIN.replace("a" * 40, "d" * 40),
    }, dependency_pins_changed=True)
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    for shard in result["matrix"]:
        assert_full_leg(result, shard, selection_files(), "full-toolchain-bump")
    # Full-toolchain priority also wins over module containment.
    result = run_import_aware_selection({
        ".axiom/workflow-toolchain.toml": SELECTOR_WORKFLOW_TOOLCHAIN.replace("a" * 40, "d" * 40),
        "us-fl/statutes/local.yaml": "imports: broken\n",
    }, dependency_pins_changed=True)
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    for shard in result["matrix"]:
        assert_full_leg(result, shard, selection_files(), "full-toolchain-bump")


def test_import_selection_corpus_only_toolchain_change_revalidates_all_modules() -> None:
    files = selection_files()
    # The release pin controls corpus proof/source grounding for unchanged
    # modules in every jurisdiction. A full matrix with empty targets omits
    # those live checks even though no module blob changed in this diff.
    result = run_import_aware_selection({
        ".axiom/toolchain.toml": SELECTOR_TOOLCHAIN.replace('"before"', '"after"'),
    }, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    assert "scope=full (toolchain change: .axiom/toolchain.toml)" in result["scope-diagnostics"], result
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def nested_toolchain_fixture() -> dict[str, str]:
    return {
        **selection_files(),
        "us-ma/policies/snap/benefit.yaml": selection_module(),
        "us-ma/policies/snap/benefit.test.yaml": "tests: []\n",
    }


def nested_toolchain_paths() -> tuple[str, ...]:
    return (
        "us-ma/.axiom/toolchain.toml", "us-ma/policies/.axiom/toolchain.toml",
        "us-ma/.axiom/workflow-toolchain.toml", "us-ma/policies/.axiom/workflow-toolchain.toml",
    )


def assert_nested_toolchain_full_selection(path: str, replacement: str | None, files: dict[str, str]) -> None:
    result = run_import_aware_selection({path: replacement}, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    assert f"scope=full (toolchain change: {path})" in result["scope-diagnostics"], result
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_nested_toolchain_added_revalidates_all_modules() -> None:
    # toolchain._canonical_rulespec_root scans a validated module's ancestors.
    # A nested toolchain can therefore change or invalidate the context of an
    # unchanged module even when the checkout-root toolchain is unchanged.
    for path in nested_toolchain_paths():
        payload = SELECTOR_WORKFLOW_TOOLCHAIN if path.endswith("workflow-toolchain.toml") else SELECTOR_TOOLCHAIN
        assert_nested_toolchain_full_selection(path, payload, nested_toolchain_fixture())


def test_import_selection_nested_toolchain_edited_revalidates_all_modules() -> None:
    for path in nested_toolchain_paths():
        payload = SELECTOR_WORKFLOW_TOOLCHAIN if path.endswith("workflow-toolchain.toml") else SELECTOR_TOOLCHAIN
        files = {**nested_toolchain_fixture(), path: payload}
        assert_nested_toolchain_full_selection(path, payload + "# changed nested context\n", files)


def test_import_selection_nested_toolchain_deleted_revalidates_all_modules() -> None:
    for path in nested_toolchain_paths():
        payload = SELECTOR_WORKFLOW_TOOLCHAIN if path.endswith("workflow-toolchain.toml") else SELECTOR_TOOLCHAIN
        files = {**nested_toolchain_fixture(), path: payload}
        assert_nested_toolchain_full_selection(path, None, files)


def outside_graph_symlinks() -> tuple[tuple[str, str], ...]:
    return (
        (".axiom/index/reference.yaml", "../../us/statutes/local.yaml"),
        ("sources/reference.yaml", "../us/statutes/local.yaml"),
    )


def assert_nonregular_full_selection(result: dict, files: dict[str, str]) -> None:
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    assert "scope=full (non-regular checkout input:" in result["scope-diagnostics"], result
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_symlink_outside_graph_added() -> None:
    files = selection_files()
    for path, destination in outside_graph_symlinks():
        result = run_import_aware_selection({}, files=files, symlink_changes={path: destination})
        assert_nonregular_full_selection(result, files)


def test_import_selection_unchanged_symlink_outside_graph_revalidates_all() -> None:
    files = selection_files()
    changed = "us-fl/statutes/local.yaml"
    for path, destination in outside_graph_symlinks():
        # Checkout admission walks every path, including unchanged sources and
        # index paths that have no module dependency identity in the graph.
        result = run_import_aware_selection({changed: files[changed] + "# changed\n"}, files=files,
                                            base_symlinks={path: destination})
        assert_nonregular_full_selection(result, files)


def test_import_selection_symlink_outside_graph_base_head_union() -> None:
    files = selection_files()
    for path, destination in outside_graph_symlinks():
        for replacement in (None, "source: repaired regular file\n"):
            # A head repair or deletion must retain the protected base's
            # nonregular checkout admission dependency.
            result = run_import_aware_selection({path: replacement}, files=files,
                                                base_symlinks={path: destination})
            assert_nonregular_full_selection(result, files)


def test_import_selection_shared_admission_paths_revalidate_all_modules() -> None:
    files = selection_files()
    for path, content in (
        ("US-ZZ/policies/fixture.yaml", selection_module()),
        ("us-ma/Policies/fixture.yaml", selection_module()),
        ("sources/context.yaml", "source: updated context\n"),
    ):
        # Shared paths can affect checkout admission or source grounding for
        # unchanged modules. Selecting all legs with no targets skips them.
        result = run_import_aware_selection({path: content}, files=files)
        assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
        assert f"scope=full (shared/root path: {path})" in result["scope-diagnostics"], result
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_mixed_country_admission_revalidates_all_modules() -> None:
    files = selection_files()
    changes = {
        "ca/statutes/foreign.yaml": selection_module(),
        "ca/statutes/foreign.test.yaml": "tests: []\n",
    }
    # Atomic paths still participate in the engine's country-root admission.
    # Adding a second country can invalidate unchanged modules in every leg.
    result = run_import_aware_selection(changes, files=files)
    jurisdictions = ["ca", *SELECTION_JURISDICTIONS]
    assert_selection(result, jurisdictions, jurisdictions=jurisdictions, revalidate=[], full_targets=True)
    for shard in jurisdictions:
        assert_full_leg(result, shard, {**files, **changes}, "full-selection-fallback")


def test_import_selection_non_utf8_checkout_admission_revalidates_all_modules() -> None:
    files = selection_files()
    # Engine content-tree admission rejects invalid UTF-8 names. The selector
    # conservatively extends that rule even to otherwise exempt index paths.
    for path in ("us-ma/statutes/bad-\udcff.yaml", ".axiom/index/bad-\udcff.txt"):
        result = run_import_aware_selection({}, files=files, git_only_changes={path: selection_module()})
        assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
        assert "non-UTF-8 checkout input" in result["scope-diagnostics"], result
        for shard in SELECTION_JURISDICTIONS:
            assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_events_refs_index_and_opt_in_default() -> None:
    result = run_import_aware_selection({".axiom/index/provisions_to_rules.json": "{}\n"})
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[])
    result = run_import_aware_selection({
        ".axiom/index/provisions_to_rules.json": "{}\n",
        "us-fl/statutes/local.yaml": selection_module() + "# changed\n",
    }, guard_programs=True)
    assert_selection(result, ["us-fl"], revalidate=[], guard_programs=True)
    result = run_import_aware_selection({})
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[])
    for event in ("push", "schedule", "workflow_dispatch"):
        result = run_import_aware_selection({"us-fl/statutes/local.yaml": selection_module() + "# changed\n"}, event=event)
        assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[])
        for shard in result["matrix"]:
            assert_full_leg(result, shard, selection_files(), "full-push")
    for override in ({"base_override": ""}, {"head_override": ""}, {"base_override": "f" * 40}, {"head_override": "e" * 40}):
        result = run_import_aware_selection({"us-fl/statutes/local.yaml": selection_module() + "# changed\n"}, **override)
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for shard in result["matrix"]:
            assert_full_leg(result, shard, selection_files(), "full-selection-fallback")
    files = selection_files()
    files["us-sc/statutes/local.yaml"] = selection_module("us-ma:statutes/local#fixture")
    for enabled in (False, None):
        # Legacy callers scope solely by first path component and do not expand imports.
        result = run_import_aware_selection({"us-ma/statutes/local.yaml": files["us-ma/statutes/local.yaml"] + "# changed\n"}, files=files, enabled=enabled)
        assert_selection(result, ["us-ma"], revalidate=[])
        assert result["targets"]["us-ma"] == ("changed", ["us-ma/statutes/local.yaml"], ["us-ma/statutes/local.test.yaml"])
        result = run_import_aware_selection({".axiom/encoding-manifests/us-fl/local.json": selection_manifest("us-fl/statutes/local.yaml")}, enabled=enabled)
        assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[])
        result = run_import_aware_selection({
            "us-fl/statutes/local.yaml": selection_module() + "# changed\n",
            "us-ma/statutes/local.yaml": selection_module() + "# changed\n",
        }, enabled=enabled)
        assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[])
        # A malformed graph was never parsed for callers who have not opted in.
        result = run_import_aware_selection({"us-fl/statutes/local.yaml": "broken: ["}, enabled=enabled)
        assert_selection(result, ["us-fl"], revalidate=[])
    result = run_import_aware_selection({"us-fl/statutes/local.yaml": selection_module() + "# changed\n"}, roots_input="us-fl", enabled=True)
    assert result["matrix"] == ["__all__"]
    assert result["roots"] == "us-fl"
    assert result["targets"]["__all__"] == ("changed", ["us-fl/statutes/local.yaml"], ["us-fl/statutes/local.test.yaml"])


def test_import_selection_oregon_descriptive_float_keys() -> None:
    # Exact descriptive input lines from the Oregon composition, including
    # the unquoted commas that SafeLoader turns into null-valued float keys.
    inputs = textwrap.dedent("""\
      - {name: or_pit_2026_federal_bonus_depreciation_deduction_december_1_2017_law, entity: TaxUnit, dtype: Money, period: Year, unit: USD, description: Section 168(k) deduction for the same property under the Internal Revenue Code as in effect December 1, 2017.}
      - {name: or_pit_2026_has_held_nol_basis_or_fiduciary_modification, entity: TaxUnit, dtype: Judgment, period: Year, description: Whether ORS 316.028-.031, .047, .159, .697, or .707-.749 requires a held NOL, basis, transition, retirement-basis, or fiduciary adjustment.}
      - {name: or_pit_2026_has_held_savings_pension_or_indexed_modification, entity: TaxUnit, dtype: Judgment, period: Year, description: Whether ORS 316.680's unencoded federal-pension, Roth-conversion, memorial-fund, or cross-title withdrawal branches, or ORS 316.681-.683, .690, .699, .778, or .797-.801, requires a held pension, savings, foreign-tax, or indexed modification.}
      - {name: or_pit_2026_has_held_cross_title_or_other_oregon_modification, entity: TaxUnit, dtype: Judgment, period: Year, description: Whether any other Chapter 314/315 or unencoded ORS 316.680, .687, .693, .695(6), .836, .838, .844, .850, .856, .866, or .867 transaction is present. ORS 316.698 film labor rebates are encoded directly and do not trigger this hold.}
    """)
    jurisdictions = ["us-ca", "us-fl", "us-ma", "us-or", "us-sc", "us"]
    oregon = "us-or/policies/income_tax/resident_core_liability_pipeline.yaml"
    source = selection_module() + "module: {kind: composition, deferred_outputs: []}\ninputs:\n" + inputs
    files = {**selection_files(jurisdictions), oregon: source}
    result = run_import_aware_selection({"us-fl/statutes/local.yaml": files["us-fl/statutes/local.yaml"] + "# changed\n"}, files=files)
    assert_selection(result, ["us-fl", "us-or"], jurisdictions=jurisdictions, revalidate=["us-or"])
    assert_full_leg(result, "us-or", files)
    assert "contained=" not in result["scope-diagnostics"], result
    result = run_import_aware_selection({oregon: source + "# changed\n"}, files=files)
    assert_selection(result, ["us-or"], jurisdictions=jurisdictions, revalidate=[])


def test_import_selection_descriptive_float_keys_preserve_dependencies() -> None:
    import yaml

    # Ignoring a descriptive null key must not skip the rest of the mapping,
    # its nested evidence, or a companion containing the same input shape.
    evidence = {"inputs": [{0.687: None, "metadata": {"imports": ["us-ma:statutes/local#fixture"]}}]}
    for path in ("us-sc/statutes/local.yaml", "us-sc/statutes/local.test.yaml"):
        files = {**selection_files(), path: yaml.safe_dump(evidence),
                 "us-fl/statutes/local.yaml": selection_module("us-sc:statutes/local#fixture")}
        result = run_import_aware_selection({"us-ma/statutes/local.yaml": files["us-ma/statutes/local.yaml"] + "# changed\n"}, files=files)
        assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-sc"])
        assert "contained=" not in result["scope-diagnostics"], result
        for shard in ("us-fl", "us-sc"):
            assert_full_leg(result, shard, files)


def selection_opaque_module(*known_imports: str, hidden_imports: tuple[str, ...] = ()) -> str:
    import yaml

    document = yaml.safe_load(selection_module(*known_imports))
    # A simulated future dependency form. The independent property oracle
    # knows its true providers, while today's selector must treat it as opaque.
    document["metadata"] = {"imports": {"future_providers": list(hidden_imports)}}
    return yaml.safe_dump(document, sort_keys=False)


def test_import_selection_opaque_module_unrelated_change() -> None:
    opaque = "us-fl/statutes/local.yaml"
    changed = "us-ma/statutes/local.yaml"
    files = {**selection_files(), opaque: selection_opaque_module()}
    result = run_import_aware_selection({changed: files[changed] + "# changed\n"}, files=files)
    assert_selection(result, ["us-fl", "us-ma"], revalidate=["us-fl"])
    assert_full_leg(result, "us-fl", files)
    # The raw extractor also sees this future mapping form. Either parser
    # rejects it before publishing the same contained dependency closure.
    assert any(f"contained={opaque}: {reason}" in result["scope-diagnostics"]
               for reason in ("imports is not a list", "invalid import: []", "unsupported local import: []")), result
    assert "scope=full" not in result["scope-diagnostics"], result


def test_import_selection_opaque_module_change_and_known_dependents() -> None:
    opaque = "us-fl/statutes/local.yaml"
    files = {
        **selection_files(),
        opaque: selection_opaque_module(),
        "us-sc/statutes/local.yaml": selection_module("us-fl:statutes/local#fixture"),
        "us-ca/statutes/local.yaml": selection_module("us-sc:statutes/local#fixture"),
    }
    result = run_import_aware_selection({opaque: files[opaque] + "# changed\n"}, files=files)
    assert_selection(result, ["us-ca", "us-fl", "us-sc"], revalidate=["us-ca", "us-fl", "us-sc"])
    for shard in ("us-ca", "us-fl", "us-sc"):
        assert_full_leg(result, shard, files)


def test_import_selection_opaque_module_seeds_known_dependents() -> None:
    # Merely adding the opaque owner's leg after closure misses both us-sc
    # and us-ca. The opaque identity must seed reverse traversal itself.
    opaque = "us-fl/statutes/local.yaml"
    changed = "us/statutes/local.yaml"
    files = {
        **selection_files(),
        opaque: selection_opaque_module(hidden_imports=("us:statutes/local#fixture",)),
        "us-sc/statutes/local.yaml": selection_module("us-fl:statutes/local#fixture"),
        "us-ca/statutes/local.yaml": selection_module("us-sc:statutes/local#fixture"),
    }
    result = run_import_aware_selection({changed: files[changed] + "# changed\n"}, files=files)
    assert_selection(result, ["us-ca", "us-fl", "us-sc", "us"], revalidate=["us-ca", "us-fl", "us-sc"])
    for shard in ("us-ca", "us-fl", "us-sc"):
        assert_full_leg(result, shard, files)


def test_import_selection_two_opaque_modules_and_shared_change() -> None:
    files = selection_files()
    for shard in ("us-fl", "us-sc"):
        files[f"{shard}/statutes/local.yaml"] = selection_opaque_module()
    changed = "us-ma/statutes/local.yaml"
    result = run_import_aware_selection({changed: files[changed] + "# changed\n"}, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-sc"])
    for shard in ("us-fl", "us-sc"):
        assert_full_leg(result, shard, files)
        assert f"contained={shard}/statutes/local.yaml:" in result["scope-diagnostics"], result
    result = run_import_aware_selection({"README.md": "changed\n"}, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    assert "scope=full (shared/root path: README.md)" in result["scope-diagnostics"], result
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_opaque_base_head_and_companion_union() -> None:
    opaque = "us-fl/statutes/local.yaml"
    companion = "us-fl/statutes/local.test.yaml"
    changed = "us-ma/statutes/local.yaml"
    baseline = {
        **selection_files(),
        "us-sc/statutes/local.yaml": selection_module("us-fl:statutes/local#fixture"),
    }
    # Both module and companion opacity are unioned over protected trees.
    # A repaired base-only companion is especially useful: its changed path
    # does not independently seed a module, so head-only opacity loses us-sc.
    for path, clean in ((opaque, selection_module()), (companion, "tests: []\n")):
        for base_opaque in (False, True):
            files = {**baseline, path: selection_opaque_module() if base_opaque else clean}
            replacement = clean if base_opaque else selection_opaque_module()
            result = run_import_aware_selection({
                changed: files[changed] + "# changed\n", path: replacement,
            }, files=files)
            assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-sc"])
            head_files = {**files, path: replacement}
            for shard in ("us-fl", "us-sc"):
                assert_full_leg(result, shard, head_files)
            assert f"contained={path}:" in result["scope-diagnostics"], result


def test_import_selection_generated_opaque_graph_property(cases: range = range(24)) -> None:
    for case in cases:
        rng = random.Random(20261016 + case)
        files = selection_files()
        modules = [
            f"{shard}/statutes/{name}.yaml"
            for shard in SELECTION_JURISDICTIONS for name in ("local", "generated")
        ]
        owners = {node: node.split("/", 1)[0] for node in modules}
        density = 0.035 if case % 2 == 0 else 0.20
        true_base = {
            node: {provider for provider in modules if rng.random() < density}
            for node in modules
        }
        changed = set(rng.sample(modules, rng.randint(1, 3)))
        opaque_base = set(rng.sample(modules, rng.randrange(len(modules) + 1)))
        opaque_head = (opaque_base - changed) | {node for node in sorted(changed) if rng.random() < 0.5}
        true_head = {
            node: ({provider for provider in modules if rng.random() < density}
                   if node in changed else set(providers))
            for node, providers in true_base.items()
        }
        if case == 0:
            # Deterministic sparse witness. The changed us provider reaches
            # us-fl only through its hidden edge; two known reverse edges
            # then require us-sc and us-ca, while us-ma must stay unselected.
            true_base = {node: set() for node in modules}
            true_base["us-fl/statutes/local.yaml"] = {"us/statutes/local.yaml"}
            true_base["us-sc/statutes/local.yaml"] = {"us-fl/statutes/local.yaml"}
            true_base["us-ca/statutes/local.yaml"] = {"us-sc/statutes/local.yaml"}
            true_head = {node: set(providers) for node, providers in true_base.items()}
            changed = {"us/statutes/local.yaml"}
            opaque_base = opaque_head = {"us-fl/statutes/local.yaml"}

        def target(node: str) -> str:
            return owners[node] + ":" + node.split("/", 1)[1].removesuffix(".yaml") + "#fixture"

        known_base = {}
        known_head = {}
        hidden_base = {}
        hidden_head = {}
        for node in modules:
            # Opaque modules can hide any subset of their true dependencies.
            # All visible imports remain before metadata in the document so
            # the selector can retain them when the unknown shape is met.
            hidden_base[node] = (
                {provider for provider in sorted(true_base[node]) if rng.random() < 0.7}
                if node in opaque_base else set()
            )
            if case == 0 and node == "us-fl/statutes/local.yaml":
                hidden_base[node] = set(true_base[node])
            known_base[node] = true_base[node] - hidden_base[node]
            if node not in changed:
                hidden_head[node] = set(hidden_base[node])
            else:
                hidden_head[node] = (
                    {provider for provider in sorted(true_head[node]) if rng.random() < 0.7}
                    if node in opaque_head else set()
                )
            known_head[node] = true_head[node] - hidden_head[node]

        def render(node: str, known: dict, hidden: dict, opaque: set) -> str:
            providers = [target(provider) for provider in sorted(known[node])]
            if node in opaque:
                return selection_opaque_module(
                    *providers, hidden_imports=tuple(target(provider) for provider in sorted(hidden[node])),
                )
            return selection_module(*providers)

        for node in modules:
            files[node] = render(node, known_base, hidden_base, opaque_base)
        changes = {
            node: render(node, known_head, hidden_head, opaque_head) + f"# changed {case}\n"
            for node in sorted(changed)
        }

        def closure(seeds: set, base_edges: dict, head_edges: dict) -> set:
            affected = set(seeds)
            while True:
                expanded = affected | {
                    node for node in modules if (base_edges[node] | head_edges[node]) & affected
                }
                affected_parents = {Path(node).parent for node in affected}
                expanded.update(node for node in modules if Path(node).parent in affected_parents)
                if expanded == affected:
                    return affected
                affected = expanded

        opaque = opaque_base | opaque_head
        true_affected = closure(changed, true_base, true_head)
        required = {owners[node] for node in true_affected | opaque}
        # The independent conservative oracle preserves every visible reverse
        # edge and treats each opaque module as dependent on every change.
        conservative = closure(changed | opaque, known_base, known_head)
        expected = [shard for shard in SELECTION_JURISDICTIONS if any(owners[node] == shard for node in conservative)]
        revalidate = [
            shard for shard in SELECTION_JURISDICTIONS
            if any(owners[node] == shard for node in (conservative - changed) | opaque)
        ]
        result = run_import_aware_selection(changes, files=files)
        assert required <= set(result["matrix"]), (case, true_base, true_head, opaque, changed, result)
        assert_selection(result, expected, revalidate=revalidate)
        head_files = {**files, **changes}
        for shard in revalidate:
            assert_full_leg(result, shard, head_files)
        for node in opaque:
            assert owners[node] in result["matrix"], (case, node, result)
            assert owners[node] in result["revalidate"], (case, node, result)
            assert f"contained={node}:" in result["scope-diagnostics"], (case, node, result)


def selection_validation_ledger(*providers: str, status: str = "pending") -> str:
    import yaml

    # Minimal shared-ledger shape from the NY validation waiver in US PR #1307.
    # These are selector inputs in a temporary hub fixture, not corpus modules.
    return yaml.safe_dump({
        "validate_failures": {
            provider: {status: {
                "fingerprint": "sha256:" + "a" * 64,
                "owner": "@owner",
                "issue": "https://github.com/TheAxiomFoundation/rulespec-us/issues/1",
                "expires": "2026-11-01",
            }} for provider in providers
        },
    }, sort_keys=False)


def selection_validation_evidence(*providers: str, target_passes: bool = False) -> str:
    return json.dumps({
        "schema_version": 1,
        "evidence_type": ("rulespec-target-validation-passes/v1" if target_passes
                          else "rulespec-validation-fingerprints/v1"),
        "modules": {
            provider: {
                "fingerprint": "sha256:" + "a" * 64,
                "module_sha256": "sha256:" + "b" * 64,
                "passed": target_passes,
            } for provider in providers
        },
    }) + "\n"


def assert_global_validation_selection(result: dict, files: dict[str, str]) -> None:
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=[], full_targets=True)
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_global_validation_ledger_dependencies() -> None:
    provider = "us-ma/statutes/local.yaml"
    for status in ("pending", "active"):
        files = {
            **selection_files(),
            "known-validation-gaps.yaml": selection_validation_ledger(provider, status=status),
        }
        changes = {provider: files[provider] + "# validation fingerprint changed\n"}
        result = run_import_aware_selection(changes, files=files)
        assert_global_validation_selection(result, {**files, **changes})
        assert "global validation dependency:" in result["scope-diagnostics"], result
        # A shared ledger is not itself a reason to select every leg when none
        # of its provider modules is affected by an otherwise local change.
        unrelated = "us-fl/statutes/local.yaml"
        result = run_import_aware_selection({unrelated: files[unrelated] + "# unrelated\n"}, files=files)
        assert_selection(result, ["us-fl"], revalidate=[])


def test_import_selection_global_validation_base_head_and_removed_provider() -> None:
    provider = "us-ma/statutes/local.yaml"
    ledger = "known-validation-gaps.yaml"
    files = {**selection_files(), ledger: selection_validation_ledger(provider)}
    # Begin with an unchanged shared file, so this is a scoped red witness on
    # the round-3 selector even before the deletion and rename cases below.
    changes = {provider: files[provider] + "# changed\n"}
    assert_global_validation_selection(run_import_aware_selection(changes, files=files), {**files, **changes})

    deletions = {provider: None, provider.removesuffix(".yaml") + ".test.yaml": None}
    result = run_import_aware_selection(deletions, files=files)
    remaining = {path: content for path, content in files.items() if path not in deletions}
    assert_global_validation_selection(result, remaining)

    renamed = "us-fl/statutes/renamed.yaml"
    changes = {**deletions, renamed: selection_module(), renamed.removesuffix(".yaml") + ".test.yaml": "tests: []\n"}
    result = run_import_aware_selection(changes, files=files)
    after_rename = {**remaining, **{path: content for path, content in changes.items() if content is not None}}
    assert_global_validation_selection(result, after_rename)

    for updated_ledger in (selection_validation_ledger("us-fl/statutes/local.yaml"), None):
        changes = {provider: files[provider] + "# changed\n", ledger: updated_ledger}
        result = run_import_aware_selection(changes, files=files)
        head_files = {path: content for path, content in {**files, **changes}.items() if content is not None}
        assert_global_validation_selection(result, head_files)
    # A head-only ledger contributes the same global edge as a base ledger.
    baseline = selection_files()
    changes = {provider: baseline[provider] + "# changed\n", ledger: selection_validation_ledger(provider)}
    assert_global_validation_selection(run_import_aware_selection(changes, files=baseline), {**baseline, **changes})


def test_import_selection_global_validation_transitive_provider() -> None:
    provider = "us-ma/statutes/local.yaml"
    watched = "us-sc/statutes/local.yaml"
    for consumer in (
        selection_module("us-ma:statutes/local#fixture"),
        selection_evidence_module(selection_import_evidence("us-ma:statutes/local#fixture")),
    ):
        files = {
            **selection_files(),
            watched: consumer,
            "known-validation-gaps.yaml": selection_validation_ledger(watched),
        }
        changes = {provider: files[provider] + "# upstream fingerprint changed\n"}
        result = run_import_aware_selection(changes, files=files)
        assert_global_validation_selection(result, {**files, **changes})
        assert "global validation dependency:" in result["scope-diagnostics"], result


def test_import_selection_global_validation_evidence_without_ledger() -> None:
    provider = "us-ma/statutes/local.yaml"
    for evidence in (".axiom/pending-validation-fingerprints.json", ".axiom/target-validation-passes.json"):
        files = {**selection_files(), evidence: selection_validation_evidence(
            provider, target_passes=evidence.endswith("target-validation-passes.json"),
        )}
        assert "known-validation-gaps.yaml" not in files
        changes = {provider: files[provider] + "# evidence digest changed\n"}
        result = run_import_aware_selection(changes, files=files)
        assert_global_validation_selection(result, {**files, **changes})
        assert "global validation dependency:" in result["scope-diagnostics"], result
        unrelated = "us-fl/statutes/local.yaml"
        result = run_import_aware_selection({unrelated: files[unrelated] + "# unrelated\n"}, files=files)
        assert_selection(result, ["us-fl"], revalidate=[])


def test_import_selection_global_validation_malformed_shared_inputs() -> None:
    provider = "us-ma/statutes/local.yaml"
    ledger = "known-validation-gaps.yaml"
    evidence = ".axiom/pending-validation-fingerprints.json"
    probes = [
        (ledger, "validate_failures: [unfinished\n"),
        (ledger, "- not-a-shared-ledger\n"),
        (ledger, "validate_failures: []\n"),
        (ledger, "validate_failures: null\n"),
        (ledger, "validate_failures:\n  us-ma/statutes/local.yaml: {}\n  us-ma/statutes/local.yaml: {}\n"),
        (ledger, "validate_failures:\n  ../us-ma/statutes/local.yaml: {}\n"),
        (ledger, "validate_failures:\n  README.md: {}\n"),
        (ledger, "validate_failures:\n  us-ma/statutes/missing.yaml: {}\n"),
        (ledger, "validate_failures:\n  us-ma/statutes/local.yaml: []\n"),
        (evidence, "{invalid-json\n"),
        (evidence, "[]\n"),
        (evidence, '{"modules": []}\n'),
        (evidence, '{"modules": {"us-ma/statutes/local.yaml": {}, "us-ma/statutes/local.yaml": {}}}\n'),
        (evidence, '{"modules": {"us-ma/statutes/missing.yaml": {}}}\n'),
        (evidence, '{"modules": {"us-ma/statutes/local.yaml": []}}\n'),
    ]
    for path, content in probes:
        files = {**selection_files(), path: content}
        changes = {provider: files[provider] + "# changed\n"}
        result = run_import_aware_selection(changes, files=files)
        assert_global_validation_selection(result, {**files, **changes})
        assert "scope=full (import analysis failed:" in result["scope-diagnostics"], result
    # A shared reference must not choose between duplicate module identities.
    files = {
        **selection_files(),
        ledger: selection_validation_ledger(provider),
        "us-ma/statutes/local.yml": selection_module(),
    }
    changes = {provider: files[provider] + "# changed\n"}
    assert_global_validation_selection(run_import_aware_selection(changes, files=files), {**files, **changes})


def test_import_selection_opaque_global_validation_dependency() -> None:
    opaque = "us-ma/statutes/local.yaml"
    bridge = "us-sc/statutes/local.yaml"
    watched = "us-ca/statutes/local.yaml"
    unrelated = "us-fl/statutes/local.yaml"
    for companion_opacity in (False, True):
        files = {
            **selection_files(),
            bridge: selection_module("us-ma:statutes/local#fixture"),
            watched: selection_evidence_module(selection_import_evidence("us-sc:statutes/local#fixture")),
            "known-validation-gaps.yaml": selection_validation_ledger(watched),
        }
        opaque_path = opaque.removesuffix(".yaml") + ".test.yaml" if companion_opacity else opaque
        files[opaque_path] = selection_opaque_module(hidden_imports=("us:statutes/local#fixture",))
        changes = {unrelated: files[unrelated] + "# unrelated provider change\n"}
        if companion_opacity:
            # Removing the unsupported companion shape at head cannot remove
            # the base opacity seed or its path through both ordinary and proof
            # imports into the shared validation check.
            changes[opaque_path] = "tests: []\n"
        result = run_import_aware_selection(changes, files=files)
        assert_global_validation_selection(result, {**files, **changes})
        assert "global validation dependency:" in result["scope-diagnostics"], result


def test_import_selection_source_relation_restates_without_imports() -> None:
    provider = "us/policies/usda/snap/fy-2026-cola/deductions.yaml"
    restater = "us-ma/policies/dta/snap/cola.yaml"
    files = {
        **selection_files(), provider: selection_module(),
        restater: selection_source_relation_module(
            "us:policies/usda/snap/fy-2026-cola/deductions#snap_standard_deduction",
        ),
    }
    assert "imports:" not in files[restater]
    result = run_import_aware_selection({provider: files[provider] + "# changed value\n"}, files=files)
    assert_selection(result, ["us-ma", "us"], revalidate=["us-ma"])
    assert_full_leg(result, "us-ma", files)
    assert "contained=" not in result["scope-diagnostics"], result


def test_import_selection_source_relation_delegation() -> None:
    provider = "us/policies/usda/snap/delegation.yaml"
    setting = "us-ma/policies/dta/snap/local-setting.yaml"
    files = {
        **selection_files(), provider: selection_module(),
        setting: selection_source_relation_module(
            "us-ma:policies/dta/snap/local-setting#fixture", relation="sets",
            delegation="us:policies/usda/snap/delegation#authority",
        ),
    }
    result = run_import_aware_selection({provider: files[provider] + "# changed authority\n"}, files=files)
    assert_selection(result, ["us-ma", "us"], revalidate=["us-ma"])
    assert_full_leg(result, "us-ma", files)
    assert "contained=" not in result["scope-diagnostics"], result


def test_import_selection_source_relation_transitive_import_chain() -> None:
    provider = "us/policies/usda/snap/fy-2026-cola/deductions.yaml"
    restater = "us-ma/policies/dta/snap/cola.yaml"
    importer = "us-fl/statutes/local.yaml"
    files = {
        **selection_files(), provider: selection_module(),
        restater: selection_source_relation_module(
            "us:policies/usda/snap/fy-2026-cola/deductions#snap_standard_deduction",
        ),
        importer: selection_module("us-ma:policies/dta/snap/cola#fixture_relation"),
    }
    for restates_first in (True, False):
        if not restates_first:
            # Value extraction from a restated module follows that module's
            # ordinary imports, so the opposite ordering is required too.
            files[restater] = selection_module(
                "us:policies/usda/snap/fy-2026-cola/deductions#snap_standard_deduction",
            )
            files[importer] = selection_source_relation_module("us-ma:policies/dta/snap/cola#fixture")
        result = run_import_aware_selection({provider: files[provider] + "# changed value\n"}, files=files)
        assert_selection(result, ["us-fl", "us-ma", "us"], revalidate=["us-fl", "us-ma"])
        for owner in ("us-fl", "us-ma"):
            assert_full_leg(result, owner, files)


def selection_same_section_fixture() -> tuple[dict[str, str], str]:
    import yaml

    cited = "us-ma/statutes/39/39-22-104/1.5.yaml"
    payload = yaml.safe_load(selection_module())
    payload["source"] = {
        "citation": "C.R.S. 39-22-104(1.5)",
        "text": "Net income is determined except as provided in subsection (2) of this section.",
    }
    payload["rules"] = [{"name": "fixture", "kind": "parameter"}]
    files = {
        **selection_files(), cited: yaml.safe_dump(payload, sort_keys=False),
        "us-fl/statutes/local.yaml": selection_module("us-ma:statutes/39/39-22-104/1.5#fixture"),
    }
    return files, cited


def test_import_selection_same_section_sibling_added() -> None:
    files, _ = selection_same_section_fixture()
    sibling = "us-ma/statutes/39/39-22-104/2.yaml"
    changes = {sibling: selection_module()}
    result = run_import_aware_selection(changes, files=files)
    assert_selection(result, ["us-fl", "us-ma"], revalidate=["us-fl", "us-ma"])
    for owner in ("us-fl", "us-ma"):
        assert_full_leg(result, owner, {**files, **changes})


def test_import_selection_same_section_sibling_removed() -> None:
    files, _ = selection_same_section_fixture()
    sibling = "us-ma/statutes/39/39-22-104/2.yaml"
    files[sibling] = selection_module()
    result = run_import_aware_selection({sibling: None}, files=files)
    assert_selection(result, ["us-fl", "us-ma"], revalidate=["us-fl", "us-ma"])
    remaining = {path: content for path, content in files.items() if path != sibling}
    for owner in ("us-fl", "us-ma"):
        assert_full_leg(result, owner, remaining)


def test_import_selection_same_section_descendants_and_rename() -> None:
    # The encoder's 30164/30207 helpers use the entire legal section and the
    # existence of directories, rather than only a module's immediate parent.
    files, _ = selection_same_section_fixture()
    for added in (
        "us-ma/statutes/39/39-22-104/2/a.yaml",
        "us-ma/statutes/39/39-22-104.yaml",
    ):
        changes = {added: selection_module()}
        result = run_import_aware_selection(changes, files=files)
        assert_selection(result, ["us-fl", "us-ma"], revalidate=["us-fl", "us-ma"])
        for owner in ("us-fl", "us-ma"):
            assert_full_leg(result, owner, {**files, **changes})
    removed = "us-ma/statutes/39/39-22-104/2/a.yaml"
    renamed = "us-sc/statutes/39/39-22-104/2/a.yaml"
    files[removed] = selection_module()
    changes = {removed: None, renamed: files[removed]}
    result = run_import_aware_selection(changes, files=files)
    assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-ma"])
    remaining = {path: content for path, content in {**files, **changes}.items() if content is not None}
    for owner in ("us-fl", "us-ma"):
        assert_full_leg(result, owner, remaining)


def test_import_selection_same_section_sibling_content_changed() -> None:
    files, _ = selection_same_section_fixture()
    sibling = "us-ma/statutes/39/39-22-104/2/a.yaml"
    files[sibling] = selection_module()
    changes = {sibling: files[sibling] + "# exported rule or value changed\n"}
    result = run_import_aware_selection(changes, files=files)
    assert_selection(result, ["us-fl", "us-ma"], revalidate=["us-fl", "us-ma"])
    for owner in ("us-fl", "us-ma"):
        assert_full_leg(result, owner, {**files, **changes})


def test_import_selection_parent_child_fragment_dependency() -> None:
    parent = "us-ma/policies/snap/allowance.yaml"
    child = "us-ma/policies/snap/allowance/exceptions/a.yaml"
    files = {
        **selection_files(), parent: selection_module(), child: selection_module(),
        "us-fl/statutes/local.yaml": selection_module("us-ma:policies/snap/allowance#fixture"),
    }
    changes = {child: files[child] + "# changed child numeric output\n"}
    result = run_import_aware_selection(changes, files=files)
    assert_selection(result, ["us-fl", "us-ma"], revalidate=["us-fl", "us-ma"])
    for owner in ("us-fl", "us-ma"):
        assert_full_leg(result, owner, {**files, **changes})


def selection_path_probe_module(summary: str, name: str, formula=1, *imports: str) -> str:
    """Minimal data for the real encoder predicate counterexamples (pin 5ddb5ea4)."""
    import yaml

    return yaml.safe_dump({
        "format": "rulespec/v1", "module": {"summary": summary},
        "imports": list(imports), "rules": [{
            "name": name, "kind": "parameter" if isinstance(formula, int) else "derived",
            "entity": "TaxUnit", "dtype": "money",
            "versions": [{"effective_from": "2024-01-01", "formula": formula}],
        }],
    }, sort_keys=False)


def selection_local_read_fixture(kind: str, prefix: str = "us:") -> tuple[dict, dict, str]:
    make = selection_path_probe_module
    provider = "us-ca/statutes/26/1.yaml"
    parent = "us-ca/statutes/17/24.yaml"
    child = "us-ca/statutes/17/24/a.yaml"
    reference = prefix + "statutes/26/1#foo"
    files = {
        "us/statutes/26/1.yaml": make("Federal provider.", "foo", 100),
        provider: make("Local provider.", "shared_input", 5),
        parent: make("Parent provision.", "m_out", "foo + shared_input", reference),
        child: make("Child provision.", "c_out", "shared_input * 2"),
    }
    changes = {provider: make("Local provider.", "unrelated_rate", 5)}
    if kind == "child-import":
        files[parent] = make("Parent provision.", "m_out", "shared_input + 1")
        files[child] = make("Child provision.", "c_out", "shared_input * 2 + foo", reference)
    elif kind == "transitive":
        del files[parent]
        parent = "us-ca/statutes/17/24/b.yaml"
        files[parent] = make("Except as provided in subsection (c), the amount is the federal amount.",
                             "b_out", "foo", reference)
        files["us-ca/statutes/17/24/c.yaml"] = make("Subsection c.", "c_out", 3)
        files[provider] = make("Local provider.", "x_out", 1, "us-ca:statutes/17/24/c#c_out")
        changes[provider] = make("Local provider.", "x_out", 1)
    return files, changes, parent


def assert_path_probe_target(files: dict, changes: dict, consumer: str) -> None:
    result = run_import_aware_selection(changes, files=files)
    owner = consumer.split("/", 1)[0]
    assert owner in result["matrix"], (consumer, result)
    assert consumer in result["targets"][owner][1], (consumer, result)


def test_import_selection_prefix_stripped_child_fragment_provider() -> None:
    assert_path_probe_target(*selection_local_read_fixture("parent-import"))


def test_import_selection_prefix_stripped_child_import_provider() -> None:
    assert_path_probe_target(*selection_local_read_fixture("child-import"))


def test_import_selection_prefix_stripped_transitive_provider() -> None:
    assert_path_probe_target(*selection_local_read_fixture("transitive"))


def selection_dotted_read_fixture(section="3.606.1", *, directory=True) -> tuple[dict, dict, str]:
    make = selection_path_probe_module
    consumer = f"us-co/regulations/9-ccr-2503-6/{section}/E.yaml"
    normalized = Path(section).stem
    provider = f"us-co/regulations/9-ccr-2503-6/{normalized}/2" + ("/A.yaml" if directory else ".yaml")
    return ({consumer: make("Except as provided in paragraph (2), the allowance is one.", "e_out")},
            {provider: make("Paragraph 2.", "p2_out", 2)}, consumer)


def test_import_selection_multidot_directory_existence() -> None:
    files, changes, consumer = selection_dotted_read_fixture()
    assert_path_probe_target(files, changes, consumer)
    # First-descendant addition and last-descendant deletion both change is_dir.
    assert_path_probe_target({**files, **changes}, dict.fromkeys(changes), consumer)


def test_import_selection_path_control_same_jurisdiction() -> None:
    assert_path_probe_target(*selection_local_read_fixture("parent-import", "us-ca:"))


def test_import_selection_path_control_no_dot() -> None:
    for directory in (False, True):
        assert_path_probe_target(*selection_dotted_read_fixture("3606", directory=directory))


def test_import_selection_path_control_direct_file() -> None:
    assert_path_probe_target(*selection_dotted_read_fixture(directory=False))


def test_import_selection_local_resolution_parent_fallback_and_suffix() -> None:
    # A non-statutes root ("policies/...") is not under a nested statutes path,
    # so only the local-provider edge targets it (the nested cases are contained).
    for reference in ("statutes/26/1", "us:statutes/26/1", "us:statutes/26/1.yml",
                      "policies/26/1", "us:policies/26/1"):
        files, changes, consumer = selection_local_read_fixture("parent-import")
        old_provider = "us-ca/statutes/26/1.yaml"
        normalized = reference.partition(":")[-1]
        provider = f"us-ca/statutes/17/{normalized}.yaml"
        files[provider] = files.pop(old_provider)
        # Prefix-preserving target remains valid, independently of the local read.
        files["us/" + normalized + ".yaml"] = files["us/statutes/26/1.yaml"]
        files[consumer] = files[consumer].replace("us:statutes/26/1#foo", reference + "#foo")
        assert_path_probe_target(files, {provider: changes[old_provider]}, consumer)


def test_import_selection_nested_statutes_fallback_containment() -> None:
    consumer = "us-ca/policies/pilot/statutes/17/24/b.yaml"
    files = {consumer: selection_path_probe_module("Except for eligible resources.", "allowance")}
    changes = {"us-ca/statutes/17/24/c.yaml": selection_path_probe_module("Resource definition.", "eligible_resources")}
    assert_path_probe_target(files, changes, consumer)


def test_import_selection_directory_valued_import_candidate() -> None:
    consumer = "us-ca/policies/consumer/out.yaml"
    files = {consumer: selection_module("us:policies/provider#fixture"),
             "us/policies/provider.yaml": selection_module()}
    for directory in ("us-ca/policies/provider.yaml", "us-ca/policies/consumer/policies/provider.yaml"):
        # Encoder Path.exists succeeds, then file admission raises. It cannot
        # silently fall back to a different file when the candidate is a dir.
        assert_path_probe_target(files, {directory + "/leaf.yaml": selection_module()}, consumer)


def test_import_selection_literal_dotted_statutory_terms() -> None:
    # _same_section_output_terms uses literal directory components, while the
    # separate sibling-citation check stems each component once.
    consumer = "us-ca/statutes/17/24.1/a/b.yaml"
    provider = "us-ca/statutes/17/24.1/c/d.yaml"
    files = {consumer: selection_module(), provider: selection_module()}
    assert_path_probe_target(files, {provider: selection_module() + "# changed term\n"}, consumer)


def test_import_selection_index_failure_contains_empty_rule_consumers() -> None:
    # Pure SafeLoader and signature construction can recurse even after the
    # selector's C loader succeeds. Index construction precedes the rule loop.
    for hazard in (
        "format: rulespec/v1\nrules: [{name: cyclic, kind: parameter, versions: [{values: &cycle {self: *cycle}}]}]\n",
        "format: rulespec/v1\nrules: []\nmetadata: " + "[" * 150 + "0" + "]" * 150 + "\n",
        "format: rulespec/v1\nrules: []\nrules: [{name: cyclic, kind: parameter, versions: [{values: &cycle {self: *cycle}}]}]\n",
    ):
        consumer = "us-ca/policies/empty.yaml"
        files = {consumer: selection_module(), "us/statutes/provider.yaml": selection_module()}
        assert_path_probe_target(files, {"us/statutes/provider.yaml": hazard}, consumer)


def test_import_selection_index_failure_inside_yaml_wrappers() -> None:
    # SafeConstructor builds tuples for !!omap/!!pairs entries and sets for
    # !!set. At depth 500 inside either wrapper, the C loader succeeds while
    # the encoder index's pure SafeLoader (:21255) raises an uncaught
    # RecursionError for every consumer (encoder 5ddb5ea4). Keys and set
    # members are str()-expanded by _canonical_yaml_value (:21973).
    nest = "[" * 500 + "0" + "]" * 500
    levels = ["&l0 [" + ", ".join(["x"] * 9) + "]"]
    levels += [f"&l{i} [" + ", ".join([f"*l{i - 1}"] * 9) + "]" for i in range(1, 9)]
    expansion = ", ".join(f"{{l{i}: {level}}}" for i, level in enumerate(levels))
    long_key = "k" * 2000
    for hazard in (
        f"format: rulespec/v1\nrules: []\nmetadata: !!omap [{{wrapped: {nest}}}]\n",
        f"format: rulespec/v1\nrules: []\nmetadata: !!pairs [{{wrapped: {nest}}}]\n",
        "format: rulespec/v1\nrules: [{name: wrapped, kind: parameter, versions: "
        f"[{{effective_from: '2024-01-01', values: {{a: !!omap [{expansion}]}}}}]}}]\n",
        "format: rulespec/v1\nrules: []\nmetadata: [&k {? " + long_key + " : 1}" + ", *k" * 599 + "]\n",
        "format: rulespec/v1\nrules: []\nmetadata: [&s !!set {? " + long_key + "}" + ", *s" * 599 + "]\n",
    ):
        consumer = "us-ca/policies/empty.yaml"
        files = {consumer: selection_module(), "us/statutes/provider.yaml": selection_module()}
        assert_path_probe_target(files, {"us/statutes/provider.yaml": hazard}, consumer)


def test_import_selection_index_failure_hidden_by_merge_or_big_int() -> None:
    # Construction drops an overridden or shadowed merge value, but the
    # encoder index's pure composer still recursed through it. Non-decimal
    # ints load past the 4300-digit limit, then str()/json.dumps raise
    # ValueError in the index (:21950/:21956). Each fails every consumer.
    nest = "[" * 500 + "0" + "]" * 500
    executable = ("format: rulespec/v1\nrules: [{{name: big, kind: parameter, dtype: {dtype}, "
                  "versions: [{{effective_from: '2024-01-01', values: {{2024: {value}}}}}]}}]\n")
    for hazard in (
        f"format: rulespec/v1\nrules: []\nmetadata: {{<<: {{a: {nest}}}, a: 1}}\n",
        f"format: rulespec/v1\nrules: []\nmetadata: {{<<: [{{a: 1}}, {{a: {nest}}}]}}\n",
        executable.format(dtype="money", value="0x" + "f" * 4000),
        executable.format(dtype="0b" + "1" * 15000, value="12.5"),
        executable.format(dtype="money", value="1" + ":0" * 2500),
    ):
        consumer = "us-ca/policies/empty.yaml"
        files = {consumer: selection_module(), "us/statutes/provider.yaml": selection_module()}
        assert_path_probe_target(files, {"us/statutes/provider.yaml": hazard}, consumer)


def test_import_selection_index_failure_from_digit_free_formula() -> None:
    # _formula_signature_is_substantive -> _numeric_rule_value (:21963,
    # :10018): the pattern (:1393) matches a digit-free formula, then
    # float("") raises ValueError in the index for every consumer.
    for kind, formula in (("derived", "','"), ("parameter", "'-,,'"), ("derived_relation", "' , '")):
        hazard = ("format: rulespec/v1\nrules: [{name: commas, kind: " + kind + ", versions: "
                  "[{effective_from: '2024-01-01', values: {}, formula: " + formula + "}]}]\n")
        consumer = "us-ca/policies/empty.yaml"
        files = {consumer: selection_module(), "us/statutes/provider.yaml": selection_module()}
        assert_path_probe_target(files, {"us/statutes/provider.yaml": hazard}, consumer)


def test_import_selection_index_failure_hidden_by_a_line_start_bom() -> None:
    # libyaml skips U+FEFF at the start of a line; the encoder index's
    # pure-Python safe_load (:21255) keeps it, so there the BOM line becomes its
    # own key and the version is formula-only: float("") raises (:21963,
    # :10018) for every consumer, while the selector's parse sees values.
    for kind in ("parameter", "derived", "derived_relation"):
        for values in ("{a: 1}", "{2024: 12.5}"):
            hazard = ("format: rulespec/v1\nrules:\n- name: x\n  kind: " + kind + "\n  versions:\n"
                      "  - formula: ','\n\ufeff   values: " + values + "\n")
            consumer = "us-ca/policies/empty.yaml"
            files = {consumer: selection_module(), "us/statutes/provider.yaml": selection_module()}
            assert_path_probe_target(files, {"us/statutes/provider.yaml": hazard}, consumer)


def test_import_selection_bom_hidden_consumer_import_is_contained() -> None:
    # Inside a flow mapping, a line that starts with U+FEFF and then "#" is a
    # comment to libyaml but live content to the encoder's pure-Python
    # safe_load, so there the consumer imports us:statutes/26/1 and an added
    # rule there changes its validation (find_current_year_final_amount_table_
    # issues). The selector must not read the consumer as import-free.
    consumer = "us-ca/policies/benefit.yaml"
    files = {
        "us/statutes/local.yaml": "format: rulespec/v1\nimports: []\nrules: []\n",
        "us-ca/statutes/local.yaml": "format: rulespec/v1\nimports: []\nrules: []\n",
        consumer: ("{format: rulespec/v1,\n\ufeff# note: 1, imports: ['us:statutes/26/1#ca_benefit_rate'],\n"
                   "rules: [{name: ca_benefit_maximum, kind: derived, dtype: money, versions: "
                   "[{effective_from: '2024-01-01', formula: ca_benefit_rate * ca_benefit_amount}]}]}\n"),
        "us/statutes/26/1.yaml": ("format: rulespec/v1\nrules:\n- name: ca_benefit_rate\n  kind: parameter\n"
                                  "  dtype: rate\n  versions:\n  - effective_from: '2024-01-01'\n"
                                  "    values: {2024: 0.5}\n"),
    }
    changed = files["us/statutes/26/1.yaml"] + ("- name: ca_benefit_maximum_amounts\n  kind: parameter\n"
                                                "  dtype: money\n  versions:\n  - effective_from: '2024-01-01'\n"
                                                "    values: {2024: 1250}\n")
    assert_path_probe_target(files, {"us/statutes/26/1.yaml": changed}, consumer)


def test_import_selection_bom_only_at_the_start_is_not_a_hazard() -> None:
    # A byte-order mark that opens the file is read alike by both parsers.
    import ast
    compute = next(s for s in selection_workflow(WORKFLOW.read_text())["jobs"]["shards"]["steps"] if s.get("id") == "compute")["run"]
    body = compute.split("python3 -I <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    scan = next(node for node in ast.walk(ast.parse(body)) if isinstance(node, ast.FunctionDef) and node.name == "yaml_text_diverges")
    context = {}
    exec(compile(ast.Module(body=[scan], type_ignores=[]), "<selector-bom-scan>", "exec"), context)
    diverges = context["yaml_text_diverges"]
    assert not diverges("\ufeffformat: rulespec/v1\n") and not diverges("\ufeffa: 1\n".encode())
    assert diverges("a: 1\n\ufeffb: 2\n") and diverges("a: 1\n\ufeffb: 2\n".encode())
    assert diverges("\ufeffa: 1\n\ufeffb: 2\n".encode()) and not diverges("a: 1\nb: 2\n")


def generated_index_document(rng: random.Random) -> str:
    """One provider mixing every SafeConstructor shape, merges and aliases."""
    wrappers = ("[@]", "{k: @}", "!!omap [{k: @}]", "!!pairs [{k: @}]", "{<<: {k: @}, k: 1}",
                "{<<: [{k: 1}, {k: @}]}", "{<<: {k: @}}", "[&w# @, *w#]")
    leaves = (lambda: "0x" + "f" * rng.choice((8, 1000, 1024, 1025, 3600, 4000)),
              lambda: "0b" + "1" * rng.choice((10, 4096, 4097, 15000)),
              lambda: "0" + "7" * rng.choice((5, 1365, 1366, 5000)),
              lambda: "1" + ":0" * rng.choice((3, 600, 693, 694, 2500)),
              lambda: "!!set {? a, ? " + "s" * rng.choice((1, 900)) + "}",
              lambda: "!!binary aGVsbG8=", lambda: "2024-01-0" + str(rng.randrange(1, 10)),
              lambda: "'" + "s" * rng.choice((1, 900)) + "'", lambda: ".inf", lambda: "*top")
    width, levels = rng.randrange(2, 7), rng.randrange(1, 9)
    anchors = "{a0: &a0 [" + ", ".join(["x"] * width) + "]" + "".join(
        f", a{i}: &a{i} [" + ", ".join([f"*a{i - 1}"] * width) + "]" for i in range(1, levels)
    ) + f", top: &top [*a{levels - 1}]}}"
    text = rng.choice(leaves)()
    for level in range(rng.choice((0, 1, 3, 10, 21, 32, 40, 63, 64, 65, 70, 150, 300, 500))):
        text = rng.choice(wrappers).replace("#", str(level)).replace("@", text)
    field = rng.choice(("values", "dtype", "unit", "name", "kind", "effective_from", "metadata"))
    rule = {"name": "generated", "kind": rng.choice(("parameter", "derived")), "dtype": "money", "unit": "USD",
            "effective_from": "'2024-01-01'", "values": rng.choice(("{2024: 12.5}", "{}")), "metadata": "{}",
            "formula": rng.choice(("'12.5'", "'a + 1'", "','", "'-,'", "' , '", "'1,'", "',.5'", "'-1,000.5'"))}
    rule[field] = text if field != "values" else "{2024: " + text + "}"
    lines = [f"format: rulespec/v1", f"metadata: {anchors}", "rules:", f"- name: {rule['name']}",
             f"  kind: {rule['kind']}", f"  dtype: {rule['dtype']}", f"  unit: {rule['unit']}",
             f"  metadata: {rule['metadata']}", "  versions:", f"  - effective_from: {rule['effective_from']}",
             f"    values: {rule['values']}", f"    formula: {rule['formula']}"]
    # A byte-order mark at the start of a line: libyaml skips it, the pure-Python
    # index keeps it (see test_import_selection_index_failure_hidden_by_a_line_start_bom).
    swapped = rng.random() < 0.5
    if swapped:
        # formula before values: a BOM on the values line then yields a
        # formula-only version in the pure-Python index (the round-4 hazard).
        lines[-2], lines[-1] = lines[-1], lines[-2]
    if rng.random() < 0.25:
        index = len(lines) - 1 if swapped and rng.random() < 0.7 else rng.randrange(len(lines))
        # libyaml counts the skipped mark as a column, so it takes the place of
        # one indent space: both parsers then succeed and read different payloads.
        line = lines[index]
        lines[index] = "\ufeff" + (line[1:] if line.startswith(" ") else line)
    return "\n".join(lines) + "\n"


def test_import_selection_index_scanner_covers_pinned_index_failures(cases: range = range(400)) -> None:
    # Property: whenever the selector neither contains a provider nor flags
    # it as an index hazard, the verbatim pinned index (encoder 5ddb5ea4
    # :21235) loads and signs it with only 300 free Python frames, well
    # inside CPython's default limit of 1000. Otherwise the selector's
    # owner/descendant consumer closure covers the failure.
    import ast
    import datetime
    import importlib.util
    import yaml

    spec = importlib.util.spec_from_file_location("pinned_index", ROOT / "tests/fixtures/selector_encoder_index.py")
    pinned = importlib.util.module_from_spec(spec)
    sys.modules[spec.name] = pinned
    spec.loader.exec_module(pinned)
    compute = next(s for s in selection_workflow(WORKFLOW.read_text())["jobs"]["shards"]["steps"] if s.get("id") == "compute")["run"]
    body = compute.split("python3 -I <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    tree = ast.parse(body)
    names = {"UniqueLoader", "unique_mapping", "index_payload_is_opaque", "yaml_node_depth_exceeds",
             "index_formula_is_opaque", "yaml_text_diverges"}
    definitions = [node for node in ast.walk(tree) if isinstance(node, (ast.FunctionDef, ast.ClassDef)) and node.name in names]
    registrations = [node for node in ast.walk(tree) if isinstance(node, ast.Expr) and isinstance(node.value, ast.Call)
                     and getattr(node.value.func, "attr", "") == "add_constructor"
                     and getattr(node.value.func.value, "id", "") == "UniqueLoader"]
    context = {"yaml": yaml, "datetime": datetime, "re": re}
    exec(compile(ast.Module(body=definitions + registrations, type_ignores=[]), "<selector-index-scan>", "exec"), context)
    # Earlier selectors lack some scanners; a missing one counts as "safe".
    object_scan = context.get("index_payload_is_opaque", lambda payload: False)
    node_scan = context.get("yaml_node_depth_exceeds", lambda node: False)
    formula_scan = context.get("index_formula_is_opaque", lambda payload: False)
    text_scan = context.get("yaml_text_diverges", lambda text: False)

    def selector_flags(text: str) -> bool:
        if text_scan(text.encode("utf-8")):
            return True
        loader = context["UniqueLoader"](text)
        try:
            node = loader.get_single_node()
            deep = node is not None and node_scan(node)
            payload = None if node is None else loader.construct_document(node)
        except Exception:
            return True  # document() fails: an opaque export, same closure
        finally:
            loader.dispose()
        return not isinstance(payload, dict) or deep or object_scan(payload) or formula_scan(payload)

    def frame_depth() -> int:
        frame, depth = sys._getframe(), 0
        while frame is not None:
            frame, depth = frame.f_back, depth + 1
        return depth

    unflagged = flagged = 0
    with tempfile.TemporaryDirectory(prefix="selector-index-property-") as temporary:
        root = Path(temporary) / "us"
        (root / "statutes").mkdir(parents=True)
        provider = root / "statutes/provider.yaml"
        for case in cases:
            text = generated_index_document(random.Random(20261018 + case))
            if selector_flags(text):
                flagged += 1
                continue
            unflagged += 1
            provider.write_text(text)
            limit = sys.getrecursionlimit()
            sys.setrecursionlimit(frame_depth() + 300)
            try:
                pinned._rulespec_executable_index_for_roots((str(root),))
            except BaseException as error:
                raise AssertionError((case, type(error).__name__, text[:400])) from None
            finally:
                sys.setrecursionlimit(limit)
    if len(cases) >= 100:
        # Both sides of the implication must be exercised.
        assert flagged and unflagged, (flagged, unflagged)


def test_import_selection_pinned_path_helpers_agree() -> None:
    import ast
    import importlib.util

    spec = importlib.util.spec_from_file_location("pinned_paths", ROOT / "tests/fixtures/selector_encoder_paths.py")
    pinned = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(pinned)
    compute = next(s for s in selection_workflow(WORKFLOW.read_text())["jobs"]["shards"]["steps"] if s.get("id") == "compute")["run"]
    body = compute.split("python3 -I <<'PY'\n", 1)[1].split("\nPY\n", 1)[0]
    functions = {node.name: node for node in ast.walk(ast.parse(body)) if isinstance(node, ast.FunctionDef)}
    original = ast.parse((ROOT / "tests/fixtures/selector_encoder_paths.py").read_text())
    original_normalizer = next(node for node in original.body if isinstance(node, ast.FunctionDef)
                               and node.name == "_normalize_rulespec_import_path_static")
    assert ast.dump(original_normalizer) == ast.dump(functions[original_normalizer.name])
    context = {"PurePosixPath": __import__("pathlib").PurePosixPath}
    for name in ("sections", "literal_directories", "_normalize_rulespec_import_path_static", "local_import_provider"):
        exec(compile(ast.Module(body=[functions[name]], type_ignores=[]), "<selector-path-helper>", "exec"), context)
    context.update(atomic_roots=pinned.RULESPEC_ATOMIC_MODULE_ROOTS, clean_path=lambda p: p,
                   identity=lambda p: p.split("/", 1)[0] + ":" + p.split("/", 1)[1].removesuffix(".yaml"))
    pinned.validate_rulespec_context_file = lambda candidate, _root: candidate
    # Run the unmodified pinned filesystem resolver, then the Git-tree mirror.
    with tempfile.TemporaryDirectory(prefix="selector-path-agreement-") as temporary:
        checkout = Path(temporary)
        policy = checkout / "us-ca"
        importer = "us-ca:statutes/17/24"
        module = "us-ca/statutes/17/24.yaml"
        current = checkout / module
        current.parent.mkdir(parents=True)
        current.touch()
        context.update(node_owners={importer: "us-ca"}, modules={importer: module})
        for spelling in ("statutes/26/1", "statutes/26/1.yaml", "statutes/26/1.yml"):
            for relative_parent in ("", "statutes/17/"):
                candidate = "us-ca/" + relative_parent + spelling + ".yaml"
                path = checkout / candidate
                path.parent.mkdir(parents=True, exist_ok=True)
                path.touch()
                key = context["identity"](candidate)
                context["modules"][key] = candidate
                context["entries"] = {candidate: None}
                context["directories"] = set()
                for prefix in ("", "us:", "us-ca:"):
                    raw = " '" + prefix + spelling + "#fixture' "
                    normalized = pinned._normalize_rulespec_import_path_static(raw)
                    actual = pinned._resolve_rulespec_import_file_static(normalized, rules_file=current, policy_repo_path=policy)
                    assert actual == path
                    assert context["local_import_provider"](raw, importer) == key
                path.unlink()
        for relative in ("statutes/17/24/b.yaml", "regulations/42-cfr/435/1.2/A.yaml",
                         "regulations/9-ccr-2503-6/3.606.1/E.yaml", "policies/test/a.yaml"):
            result = pinned._same_section_path_parts_for_file(policy / relative, policy)
            if result is not None:
                root, section, _fragments = result
                group = ("us-ca", root, *section)
                assert group in context["sections"]("us-ca/" + relative)
                # The encoder probes a literal directory below this exact group.
                provider = "/".join((*group, "2", "A.yaml"))
                assert group in context["literal_directories"](provider)
                import_base = "/".join((root, *section, "2"))
                assert not pinned._rulespec_path_or_child_exists_static(policy, import_base)
                descendant = checkout / provider
                descendant.parent.mkdir(parents=True, exist_ok=True)
                descendant.touch()
                assert pinned._rulespec_path_or_child_exists_static(policy, import_base)
                descendant.unlink()
                descendant.parent.rmdir()
                assert not pinned._rulespec_path_or_child_exists_static(policy, import_base)


def test_import_selection_bare_import_overlay_preserves_waiver() -> None:
    overlay = "us/policies/usitc/us-tariff-duty/overlays/ieepa/reciprocal-japan-9903-02-73.yaml"
    tariff = "us/policies/usitc/us-tariff-duty/base.yaml"
    files = {
        **selection_files(), tariff: selection_module(),
        overlay: selection_evidence_module(selection_import_evidence(
            "reciprocal_japan_duty_rate", kind="import",
        )),
        "known-validation-gaps.yaml": selection_validation_ledger(overlay, status="active"),
    }
    result = run_import_aware_selection({tariff: files[tariff] + "# changed tariff\n"}, files=files)
    assert_selection(result, ["us"], revalidate=[])
    assert result["targets"]["us"] == ("changed", [tariff], []), result
    assert "contained=" not in result["scope-diagnostics"], result
    assert "global validation dependency:" not in result["scope-diagnostics"], result
    # A direct waiver fingerprint change retains round 4's global effect.
    changes = {overlay: files[overlay] + "# changed overlay\n"}
    result = run_import_aware_selection(changes, files=files)
    assert_global_validation_selection(result, {**files, **changes})
    assert "global validation dependency:" in result["scope-diagnostics"], result


def test_import_selection_source_relation_unresolved_contained() -> None:
    opaque = "us-ma/policies/dta/snap/cola.yaml"
    dependent = "us-fl/statutes/local.yaml"
    changed = "us-sc/statutes/local.yaml"
    for content in (
        selection_source_relation_module("us:policies/missing#fixture"),
        selection_source_relation_module("dynamic_provider"),
        selection_source_relation_module(
            "us-ma:policies/dta/snap/cola#fixture", relation="sets", delegation="dynamic_authority",
        ),
    ):
        files = {
            **selection_files(), opaque: content,
            dependent: selection_module("us-ma:policies/dta/snap/cola#fixture"),
        }
        result = run_import_aware_selection({changed: files[changed] + "# unrelated\n"}, files=files)
        assert_selection(result, ["us-fl", "us-ma", "us-sc"], revalidate=["us-fl", "us-ma"])
        for owner in ("us-fl", "us-ma"):
            assert_full_leg(result, owner, files)
        assert f"contained={opaque}:" in result["scope-diagnostics"], result
        assert "scope=full" not in result["scope-diagnostics"], result


def test_import_selection_source_relation_types_and_exact_target_resolution() -> None:
    restater = "us-ma/policies/snap/relation.yaml"
    for relation in ("amends", "delegates", "implements", "restates", "sets"):
        for provider, target in (
            ("us/policies/snap/provider.yaml", '  "us:policies/snap/provider#fixture"  '),
            # _parse_rulespec_target appends .yaml to .yml rather than using
            # the import resolver's suffix normalization.
            ("us/policies/snap/provider.yml.yaml", "us:policies/snap/provider.yml#fixture"),
        ):
            files = {
                **selection_files(), provider: selection_module(),
                restater: selection_source_relation_module(target, relation=relation),
            }
            result = run_import_aware_selection({provider: files[provider] + "# changed\n"}, files=files)
            assert_selection(result, ["us-ma", "us"], revalidate=["us-ma"])
            assert_full_leg(result, "us-ma", files)
            assert "contained=" not in result["scope-diagnostics"], (relation, target, result)


def test_import_selection_absolute_companion_input_key_dependency() -> None:
    import yaml

    provider = "us/policies/snap/allowance.yaml"
    companion = "us-ma/statutes/local.test.yaml"
    files = {
        **selection_files(), provider: selection_module(),
        companion: yaml.safe_dump({"tests": [{
            "name": "absolute_input", "inputs": {"us:policies/snap/allowance#input.gross_income": 1},
        }]}, sort_keys=False),
    }
    result = run_import_aware_selection({provider: files[provider] + "# input slot removed\n"}, files=files)
    assert_selection(result, ["us-ma", "us"], revalidate=["us-ma"])
    assert_full_leg(result, "us-ma", files)
    assert "contained=" not in result["scope-diagnostics"], result


def test_import_selection_executable_upstream_symbol_added() -> None:
    import yaml

    provider = "us/policies/snap/standard-deduction.yaml"
    duplicate = "us-ma/policies/snap/local-standard-deduction.yaml"
    module = yaml.safe_dump({
        "format": "rulespec/v1", "rules": [{
            "name": "snap_standard_deduction", "kind": "parameter", "dtype": "Money",
            "entity": "Household", "period": "Month",
            "versions": [{"from": "2026-01-01", "values": {2026: 1}}],
        }],
    }, sort_keys=False)
    files = {**selection_files(), duplicate: module}
    changes = {provider: module}
    result = run_import_aware_selection(changes, files=files)
    assert_selection(result, ["us-ma", "us"], revalidate=["us-ma"])
    assert_full_leg(result, "us-ma", {**files, **changes})
    assert "contained=" not in result["scope-diagnostics"], result


def test_import_selection_deferred_output_blocker_dependency() -> None:
    import yaml

    provider = "us/policies/snap/definition.yaml"
    deferred = "us-ma/policies/snap/definition-pipeline.yaml"
    files = {
        **selection_files(), provider: selection_module(),
        deferred: yaml.safe_dump({
            "format": "rulespec/v1", "rules": [],
            "module": {"kind": "composition", "deferred_outputs": [{
                "name": "deferred_definition",
                "blocked_by": ["us:policies/snap/definition#fixture"],
            }]},
        }, sort_keys=False),
    }
    result = run_import_aware_selection({provider: files[provider] + "# changed export\n"}, files=files)
    assert_selection(result, ["us-ma", "us"], revalidate=["us-ma"])
    assert_full_leg(result, "us-ma", files)
    assert "contained=" not in result["scope-diagnostics"], result


def test_import_selection_cross_statute_existence_dependency() -> None:
    import yaml

    consumer = "us-ma/statutes/39/39-22-104/1.yaml"
    provider = "us-ma/statutes/26/2.yaml"
    files = {
        **selection_files(),
        consumer: yaml.safe_dump({
            "format": "rulespec/v1", "source": {
                "text": "Qualified income has the meaning given in section 2 of title 26.",
            },
            "rules": [{
                "name": "local_income_definition", "kind": "derived",
                "versions": [{"from": "2026-01-01", "formula": "section_2_exception"}],
            }],
        }, sort_keys=False),
        "us-fl/statutes/local.yaml": selection_module("us-ma:statutes/39/39-22-104/1#local_income_definition"),
    }
    changes = {provider: selection_module()}
    result = run_import_aware_selection(changes, files=files)
    assert_selection(result, ["us-fl", "us-ma"], revalidate=["us-fl", "us-ma"])
    for owner in ("us-fl", "us-ma"):
        assert_full_leg(result, owner, {**files, **changes})


def test_import_selection_opaque_executable_provider_symbol_containment() -> None:
    import yaml

    provider = "us/policies/snap/standard-deduction.yaml"
    duplicate = "us-ma/policies/snap/local-standard-deduction.yaml"
    module = yaml.safe_dump({
        "format": "rulespec/v1", "rules": [{
            "name": "snap_standard_deduction", "kind": "parameter", "dtype": "Money",
            "entity": "Household", "period": "Month",
            "versions": [{"from": "2026-01-01", "values": {2026: 1}}],
        }],
    }, sort_keys=False)
    # The encoder's SafeLoader accepts the last rules key and indexes its
    # exported name. The selector rejects the duplicate before learning that
    # name, so an opaque provider must retain the implicit consumer domain.
    # The hidden payload could also fail the index itself (:21255), which
    # precedes every consumer's rule loop: every module of the provider's
    # jurisdiction and its descendants is a possible consumer, not only
    # the same-name duplicate in us-ma.
    files = {**selection_files(), provider: "rules: []\n" + module, duplicate: module}
    changes = {provider: files[provider] + "# changed opaque provider\n"}
    result = run_import_aware_selection(changes, files=files)
    assert_selection(result, SELECTION_JURISDICTIONS, revalidate=SELECTION_JURISDICTIONS)
    for owner in SELECTION_JURISDICTIONS:
        assert_full_leg(result, owner, {**files, **changes})
    assert f"contained={provider}:" in result["scope-diagnostics"], result


def test_import_selection_scalar_source_relation_dependency() -> None:
    import yaml

    provider = "us/policies/snap/definition.yaml"
    consumer = "us-ma/policies/snap/derived-definition.yaml"
    files = {
        **selection_files(), provider: selection_module(),
        consumer: yaml.safe_dump({
            "format": "rulespec/v1", "rules": [{
                "name": "local_snap_relation", "kind": "derived_relation",
                "derived_relation": {
                    "arity": 2, "source_relation": "us:policies/snap/definition#fixture",
                    "current_slot": 1, "related_slot": 0,
                },
            }],
        }, sort_keys=False),
    }
    result = run_import_aware_selection({provider: files[provider] + "# changed provider\n"}, files=files)
    assert_selection(result, ["us-ma", "us"], revalidate=["us-ma"])
    assert_full_leg(result, "us-ma", files)
    assert "contained=" not in result["scope-diagnostics"], result


def test_import_selection_generated_global_validation_graph_property(cases: range = range(24)) -> None:
    import yaml

    for case in cases:
        rng = random.Random(20261018 + case)
        files = selection_files()
        modules = [
            f"{owner}/statutes/{name}.yaml"
            for owner in SELECTION_JURISDICTIONS for name in ("local", "generated")
        ]
        # Siblings below a legal section are coupled even across directories;
        # direct parent siblings also participate in exported-name validation.
        section_siblings = [
            {f"{owner}/statutes/39/39-22-104/{fragment}.yaml" for fragment in ("1", "2/a")}
            for owner in SELECTION_JURISDICTIONS
        ]
        modules += sorted(set().union(*section_siblings))
        parent_siblings = [
            {node for node in modules if str(Path(node).parent) == parent}
            for parent in sorted({str(Path(node).parent) for node in modules})
        ]
        sibling_sets = section_siblings + parent_siblings
        topology = sorted(section_siblings[case % len(section_siblings)])[-1]
        base_exists = set(modules) - ({topology} if case % 2 else set())
        head_exists = set(modules) - ({topology} if case and not case % 2 else set())
        stable = sorted(base_exists & head_exists)
        owners = {node: node.split("/", 1)[0] for node in modules}
        globals_ = ["known-validation-gaps.yaml", ".axiom/pending-validation-fingerprints.json"]
        base_edges = {
            node: ({other for other in stable if rng.random() < (0.04 if case % 2 else 0.14)}
                   if node in base_exists else set())
            for node in modules
        }
        changed_modules = set(rng.sample(stable, rng.randint(1, 3)))
        if case:
            changed_modules.add(topology)
        head_edges = {
            node: (({other for other in stable if rng.random() < 0.11}
                    if node in changed_modules else set(providers))
                   if node in head_exists else set())
            for node, providers in base_edges.items()
        }
        for node in globals_:
            base_edges[node] = set(rng.sample(stable, rng.randrange(4)))
            head_edges[node] = (
                set(rng.sample(stable, rng.randrange(4)))
                if case % 3 == 1 else set(base_edges[node])
            )
        if case == 0:
            # The only route to a global check crosses a restatement and a
            # delegation with no ordinary imports. Round 4 misses four legs.
            base_edges = {node: set() for node in modules + globals_}
            base_edges["us-ma/statutes/generated.yaml"] = {"us/statutes/local.yaml"}
            base_edges["us-sc/statutes/generated.yaml"] = {"us-ma/statutes/generated.yaml"}
            base_edges[globals_[0]] = {"us-sc/statutes/generated.yaml"}
            head_edges = {node: set(providers) for node, providers in base_edges.items()}
            changed_modules = {"us/statutes/local.yaml"}

        opaque_base = set(rng.sample(stable, rng.randrange(4))) if case else set()
        opaque_head = (opaque_base - changed_modules) | {
            node for node in sorted(changed_modules) if node in head_exists and case and rng.random() < 0.35
        }
        hidden_base = {
            node: ({provider for provider in sorted(base_edges[node]) if rng.random() < 0.7}
                   if node in opaque_base else set())
            for node in modules + globals_
        }
        hidden_head = {
            node: (set(hidden_base[node]) if node not in changed_modules else
                   {provider for provider in sorted(head_edges[node]) if rng.random() < 0.7})
            if node in opaque_head else set()
            for node in modules + globals_
        }
        modeled_base = {node: providers - hidden_base[node] for node, providers in base_edges.items()}
        modeled_head = {node: providers - hidden_head[node] for node, providers in head_edges.items()}
        opaque = opaque_base | opaque_head

        def target(node: str) -> str:
            return owners[node] + ":" + node.split("/", 1)[1].removesuffix(".yaml") + "#fixture"

        def render(node: str, providers: set[str], hidden: set[str], opaque_nodes: set[str]) -> str:
            if node == globals_[0]:
                return selection_validation_ledger(*sorted(providers))
            if node == globals_[1]:
                return selection_validation_evidence(*sorted(providers))
            if node in opaque_nodes:
                # Retain visible imports before encountering the unknown form;
                # the independent oracle knows the arbitrary hidden providers.
                return selection_opaque_module(
                    *[target(provider) for provider in sorted(providers)],
                    hidden_imports=tuple(target(provider) for provider in sorted(hidden)),
                )
            ordinary = []
            atoms = []
            relations = []
            blockers = []
            for index, provider in enumerate(sorted(providers)):
                mode = (modules.index(node) + index + case) % 5
                if case == 0:
                    mode = 2 if node == "us-ma/statutes/generated.yaml" else 3
                if mode == 0:
                    ordinary.append(target(provider))
                elif mode == 1:
                    atoms.append(selection_import_evidence(
                        target(provider), kind="parameter" if index % 2 else "import",
                    ))
                elif mode == 4:
                    blockers.append(target(provider))
                else:
                    relation = {"type": "restates", "target": target(provider)}
                    if mode == 3:
                        relation = {
                            "type": "sets", "target": target(node), "value": "fixture",
                            "basis": {"delegation": target(provider)},
                        }
                    relations.append({
                        "name": f"relation_{index}", "kind": "source_relation",
                        "source_relation": relation,
                        "verification": {"values": {"fixture": {2026: 1}}},
                    })
            payload = yaml.safe_load(selection_module(*ordinary))
            if atoms:
                payload["rules"] = [{"name": "fixture", "metadata": {"proof": {"atoms": atoms}}}]
            payload["rules"].extend(relations)
            if blockers:
                payload["module"] = {"kind": "composition", "deferred_outputs": [{
                    "name": "deferred_fixture", "blocked_by": blockers,
                }]}
            return yaml.safe_dump(payload, sort_keys=False)

        for node in modules + globals_:
            if node in globals_ or node in base_exists:
                files[node] = render(node, modeled_base[node], hidden_base[node], opaque_base)
        changed_globals = {node for node in globals_ if base_edges[node] != head_edges[node]}
        changes = {
            node: (render(node, modeled_head[node], hidden_head[node], opaque_head)
                   + (f"# changed {case}\n" if node in modules else ""))
                  if node in globals_ or node in head_exists else None
            for node in changed_modules | changed_globals
        }
        composition_nodes = set()
        for tree in (files, {**files, **changes}):
            for node in modules:
                content = tree.get(node)
                if content is None:
                    continue
                payload = yaml.safe_load(content)
                module = payload.get("module") if isinstance(payload, dict) else None
                if isinstance(module, dict) and module.get("kind") == "composition":
                    composition_nodes.add(node)
        # Global checks are independent sink nodes: changing their shared file
        # or reaching any of their base/head providers requires all leg owners.
        def closure(seeds: set[str], base: dict, head: dict) -> set[str]:
            affected = set(seeds)
            while True:
                expanded = affected | {
                    node for node in modules + globals_ if (base[node] | head[node]) & affected
                }
                for siblings in sibling_sets:
                    # Independent oracle: each validator-observed section or
                    # direct parent is a clique over its base/head membership.
                    if siblings & affected:
                        expanded.update(siblings & (base_exists | head_exists))
                if expanded == affected:
                    return affected
                affected = expanded

        changed = changed_modules | changed_globals
        # The composer indexes every YAML module before narrowing to scopes.
        # Its base/head composition consumers must run for every nonempty diff.
        true_affected = closure(changed | composition_nodes, base_edges, head_edges)
        # Every opaque node is conservatively dependent on every change. Keep
        # its known reverse consumers, including global sink nodes, reachable.
        affected = closure(changed | opaque | composition_nodes, modeled_base, modeled_head)
        true_required = (
            set(SELECTION_JURISDICTIONS) if set(globals_) & true_affected
            else {owners[node] for node in true_affected | opaque}
        )
        result = run_import_aware_selection(changes, files=files)
        head_files = {node: content for node, content in {**files, **changes}.items() if content is not None}
        assert true_required <= set(result["matrix"]), (case, base_edges, head_edges, opaque, changes, result)
        if set(globals_) & affected:
            required = set(SELECTION_JURISDICTIONS)
            assert required <= set(result["matrix"]), (case, base_edges, head_edges, changes, result)
            assert_global_validation_selection(result, head_files)
        else:
            required = {owners[node] for node in affected}
            expected = [owner for owner in SELECTION_JURISDICTIONS if owner in required]
            revalidate = [
                owner for owner in SELECTION_JURISDICTIONS
                if any(owners[node] == owner for node in (affected - changed_modules) | opaque)
            ]
            assert required <= set(result["matrix"]), (case, base_edges, head_edges, changes, result)
            assert_selection(result, expected, revalidate=revalidate)
            for owner in revalidate:
                assert_full_leg(result, owner, head_files)


def test_import_selection_generated_graph_property(cases: range = range(20)) -> None:
    for case in cases:
        rng = random.Random(20261012 + case)
        # Independently generated read obligations from the pinned local
        # resolver and literal once-stemmed directory probes. Keep these
        # sparse so unrelated program/opacity seeds cannot mask a missed edge.
        relative = f"policies/provider-{rng.randrange(1000000)}/shared"
        prefixed = "us-ca/policies/consumer/out.yaml"
        local = "us-ma/policies/consumer/out.yaml"
        transitive = "us-sc/policies/consumer/out.yaml"
        parts = [str(rng.randrange(1, 1000)) for _ in range(3 + case % 3)]
        dotted_section = ".".join(parts)
        directory_section = ".".join(parts[:-1])
        dotted_consumer = f"us-co/regulations/9-ccr-2503-6/{dotted_section}/E.yaml"
        directory_provider = f"us-co/regulations/9-ccr-2503-6/{directory_section}/2/A.yaml"
        path_files = {
            "us/" + relative + ".yaml": selection_module(),
            "us-ca/" + relative + ".yaml": selection_module(),
            "us-ma/" + relative + ".yaml": selection_module(),
            prefixed: selection_module("us:" + relative + "#fixture"),
            local: selection_module(relative + "#fixture"),
            transitive: selection_module("us-ca:policies/consumer/out#fixture"),
            dotted_consumer: selection_path_probe_module("Except as provided in paragraph (2).", "e_out"),
        }
        path_changes = {
            "us-ca/" + relative + ".yaml": selection_module() + "# changed local provider\n",
            "us-ma/" + relative + ".yaml": selection_module() + "# changed unprefixed provider\n",
            directory_provider: selection_module(),
        }
        path_result = run_import_aware_selection(path_changes, files=path_files)
        for consumer in (prefixed, local, transitive, dotted_consumer):
            owner = consumer.split("/", 1)[0]
            assert owner in path_result["matrix"], (case, consumer, path_result)
            assert consumer in path_result["targets"][owner][1], (case, consumer, path_result)
        # Delete the last descendant as well; the base directory must survive
        # graph union even though there is no head blob for that read.
        if case % 2:
            assert_path_probe_target({**path_files, directory_provider: selection_module()},
                                     {directory_provider: None}, dotted_consumer)
        files = selection_files()
        modules = [f"{shard}/statutes/{name}.yaml" for shard in SELECTION_JURISDICTIONS for name in ("local", "generated")]
        program_owners = {
            "programs/federal/fixture.yaml": "us-fl",
            "programs/fixture.yml": "us-ma",
            "programs/helpers/deep/fixture.test.yaml": "us-sc",
            "us-fl/programs/fixture.yml": "us-fl",
            "programs/us-ma/fixture.yaml": "us-ma",
        }
        if case:
            for program in list(program_owners)[:3]:
                program_owners[program] = rng.choice(SELECTION_JURISDICTIONS)
        owners = {node: node.split("/", 1)[0] for node in modules} | program_owners
        nodes = modules + list(program_owners)
        dependencies = {node: {other for other in modules if rng.random() < 0.17} for node in modules}
        for program in program_owners:
            dependencies[program] = {other for other in modules if rng.random() < 0.17} or {rng.choice(modules)}
        if case in {0, 2, 3}:
            # Sparse cases keep the raw scalar and composition-input obligations
            # independent of incidental paths in the generated dense graphs.
            dependencies = {node: set() for node in modules}
            dependencies.update({
                program: {"us-ca/statutes/generated.yaml"}
                for program, owner in program_owners.items()
            })
            # This dependency is rendered only inside module.summary below;
            # the parsed YAML has no imports container for the selector walk.
            if case != 3:
                dependencies["us-ma/statutes/generated.yaml"] = {"us/statutes/local.yaml"}
            if case == 2:
                # The unchanged us-ma composition and the changed us provider
                # are both scoped inputs of the us-fl-owned ProgramSpec.
                dependencies["programs/federal/fixture.yaml"] = {
                    "us/statutes/local.yaml", "us-ma/statutes/generated.yaml",
                }
            elif case == 3:
                # The changed provider lies outside all program scopes. The
                # composer still reads it during the whole-country YAML load.
                dependencies["programs/federal/fixture.yaml"] = {"us-ma/statutes/generated.yaml"}
            changed_modules = {"us/statutes/local.yaml"}
        else:
            changed_modules = set(rng.sample(modules, rng.randint(1, 3)))

        def target(node: str) -> str:
            return f"{owners[node]}:{node.split('/', 1)[1].removesuffix('.yaml')}#fixture"

        scalar_modules = {
            node for index, node in enumerate(modules)
            if (index + case) % 3 == 0
        } | ({"us-ma/statutes/generated.yaml"} if case == 0 else set())
        composition_modules = {"us-ma/statutes/generated.yaml"} if case in {2, 3} else set()

        def render_module(node: str, providers: set[str]) -> str:
            references = [target(provider) for provider in sorted(providers)]
            if node in scalar_modules and references:
                content = selection_scalar_import_module(
                    *references, form=("sequence", "mapping", "indentless")[case % 3],
                )
            else:
                content = selection_module(*references)
            if node in composition_modules:
                content = (content.replace("module:\n", "module:\n  kind: composition\n", 1)
                           if "module:\n" in content else content.replace(
                               "format: rulespec/v1\n", "format: rulespec/v1\nmodule: {kind: composition}\n", 1))
            return content

        for node in modules:
            files[node] = render_module(node, dependencies[node])
        for program, owner in program_owners.items():
            files[program] = selection_program(owner, {
                "federal": [target(provider).removesuffix("#fixture") for provider in sorted(dependencies[program])],
            })
        changed_programs = {rng.choice(list(program_owners))} if case % 3 == 1 else set()
        changed = changed_modules | changed_programs
        head_dependencies = {
            node: ({other for other in modules if rng.random() < 0.17} if node in changed else imports)
            for node, imports in dependencies.items()
        }
        for program in changed_programs:
            head_dependencies[program] = head_dependencies[program] or {rng.choice(modules)}
        # Compute the reverse closure independently over both complete trees.
        # Unchanged ProgramSpecs are sink nodes whose scopes read providers.
        # Any changed ProgramSpec, or a changed input reaching one, can alter
        # composition results outside its declared owner's jurisdiction.
        # Composer builds its corpus index before narrowing to scoped inputs;
        # every changed module can affect every unchanged composition.
        affected = set(changed_modules) | composition_modules
        while True:
            expanded = affected | {
                node for node in nodes
                if (dependencies[node] | head_dependencies[node]) & affected
            }
            affected_parents = {Path(node).parent for node in affected if node in modules}
            expanded.update(node for node in modules if Path(node).parent in affected_parents)
            if expanded == affected:
                break
            affected = expanded
        program_affected = bool(changed_programs or set(program_owners) & affected)
        required = (set(SELECTION_JURISDICTIONS) if program_affected
                    else {owners[node] for node in affected})
        changes = {
            node: render_module(node, head_dependencies[node]) + f"# change {case}\n"
            for node in changed_modules
        }
        changes.update({
            program: selection_program(program_owners[program], {
                "federal": [target(provider).removesuffix("#fixture") for provider in sorted(head_dependencies[program])],
            }) + f"# change {case}\n"
            for program in changed_programs
        })
        result = run_import_aware_selection(changes, files=files)
        full_fallback = (
            result["matrix"] == SELECTION_JURISDICTIONS
            and result.get("full-targets") == "true"
        )
        for node in affected | changed_programs:
            assert owners[node] in result["matrix"] or full_fallback, (case, node, dependencies, changed, result)
        assert required <= set(result["matrix"]), (case, dependencies, changed, result)
        head_files = {**files, **changes}
        if program_affected:
            assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
            for shard in SELECTION_JURISDICTIONS:
                assert_full_leg(result, shard, head_files, "full-selection-fallback")
            continue
        expected = [shard for shard in SELECTION_JURISDICTIONS if shard in required]
        revalidate = [shard for shard in SELECTION_JURISDICTIONS if any(owners[node] == shard for node in affected - changed_modules)]
        assert_selection(result, expected, revalidate=revalidate)
        for shard in revalidate:
            assert_full_leg(result, shard, head_files)
        for shard in set(expected) - set(revalidate):
            targets = sorted(node for node in changed_modules if owners[node] == shard)
            companions = sorted(node.removesuffix(".yaml") + ".test.yaml" for node in targets if node.removesuffix(".yaml") + ".test.yaml" in files)
            assert result["targets"][shard] == ("changed", targets, companions), (case, result)


def test_import_selection_generated_suffix_ambiguity_property(cases: range = range(8)) -> None:
    for case in cases:
        rng = random.Random(20261015 + case)
        provider_owner, program_owner, bridge_owner = rng.sample(SELECTION_JURISDICTIONS, 3)
        suffix = ("yaml", "yml")[case % 2]
        alternate_suffix = ("yaml", "yml")[(case // 2) % 2]
        relative = f"statutes/generated-{rng.randrange(1000000)}.{suffix}"
        provider = f"{provider_owner}/{relative}.yaml"
        alternate = f"{provider_owner}/{relative.rsplit('.', 1)[0]}.{alternate_suffix}"
        bridge = f"{bridge_owner}/statutes/suffix-bridge.yaml"
        program = "programs/suffix-property.yaml"
        files = selection_files()
        files[provider] = selection_module()
        files[alternate] = selection_module()
        # A second importer supplies a module graph edge to the actual
        # provider, independently of the ambiguous ProgramSpec scope spelling.
        files[bridge] = selection_module(f"{provider_owner}:{relative}.yaml#fixture")
        label = "federal" if provider_owner == "us" else provider_owner
        entry = f"{provider_owner}:{relative}" if case % 2 else relative
        files[program] = selection_program(program_owner, {label: [entry]})
        result = run_import_aware_selection(
            {provider: files[provider] + f"# generated change {case}\n"},
            files=files, shape_programs=(program,),
        )
        # The independent candidate set has two different existing files. A
        # selector must fall back even if one resolver could choose a winner.
        assert provider != alternate and {provider, alternate} <= files.keys()
        assert_selection(result, SELECTION_JURISDICTIONS, full_targets=True)
        for owner in (program_owner, bridge_owner):
            assert owner in result["matrix"], (case, owner, result)
        for shard in result["matrix"]:
            assert_full_leg(result, shard, files, "full-selection-fallback")


def test_import_selection_preserves_enforcement_wiring() -> None:
    import yaml

    workflow = yaml.safe_load(WORKFLOW.read_text())
    # PyYAML's YAML 1.1 resolver reads the GitHub key `on` as boolean True.
    inputs = workflow.get("on", workflow.get(True))["workflow_call"]["inputs"]
    assert inputs["import-aware-selection"]["type"] == "boolean"
    assert inputs["import-aware-selection"]["default"] is False
    jobs = workflow["jobs"]
    compute = next(s for s in jobs["shards"]["steps"] if s.get("id") == "compute")
    assert compute["env"]["IMPORT_AWARE_SELECTION"] == "${{ inputs.import-aware-selection }}"
    assert jobs["shards"]["outputs"]["revalidate-shards"] == "${{ steps.compute.outputs.revalidate-shards }}"
    assert jobs["shards"]["outputs"]["full-targets"] == "${{ steps.compute.outputs.full-targets }}"
    assert jobs["validate"]["strategy"]["matrix"]["shard"] == "${{ fromJSON(needs.shards.outputs.matrix) }}"
    steps = {s.get("name"): s for s in jobs["validate"]["steps"]}
    target_env = steps["Select RuleSpec validation targets"]["env"]
    assert target_env["REVALIDATE_SHARDS"] == "${{ needs.shards.outputs.revalidate-shards }}"
    assert target_env["FULL_TARGETS"] == "${{ needs.shards.outputs.full-targets }}"
    assert target_env["VALIDATION_SHARD"] == "${{ matrix.shard }}"
    assert target_env["DEPENDENCY_PINS_CHANGED"] == "${{ needs.shards.outputs.dependency_pins_changed }}"
    first = "matrix.shard == needs.shards.outputs.first"
    for name in ("Reject obsolete generated files", "Reject disallowed repository layout", "Reject manual RuleSpec changes", "Require money proof atoms", "Run repository tests"):
        assert first in steps[name]["if"], name
    assert steps["Reject disallowed repository layout"]["env"]["VALIDATE_ROOTS"] == "${{ needs.shards.outputs.roots }}"
    assert steps["Require money proof atoms"]["env"]["VALIDATE_ROOTS"] == (
        "${{ needs.shards.outputs.caller-validation-roots || needs.shards.outputs.roots }}"
    )
    audit = steps["Enforce validation waiver ratchet"]
    assert first not in audit.get("if", "")
    assert audit["timeout-minutes"] == 210
    assert jobs["validate"]["timeout-minutes"] == 240
    assert audit["env"]["SHADOW_SHARD"] == "${{ matrix.shard }}"
    # The matrix, unless changed-legs-on-pull-request narrowed a pull request:
    # then the complete shard list (scripts/test_changed_legs.py).
    assert audit["env"]["AUDIT_PARTITION_KEYS_JSON"] == (
        "${{ needs.shards.outputs.audit-partition-keys || needs.shards.outputs.matrix }}"
    )
    assert jobs["shards"]["outputs"]["audit-partition-keys"] == "${{ steps.compute.outputs.audit-partition-keys }}"
    # The run block reads these from the step environment, so bind each
    # name to the expression it must carry.
    assert audit["env"]["PYTHON_VERSION"] == "${{ inputs.python-version }}"
    assert audit["env"]["EVENT_NAME"] == "${{ github.event_name }}"
    assert audit["env"]["PR_BASE_SHA"] == "${{ github.event.pull_request.base.sha }}"
    assert audit["env"]["PUSH_BEFORE_SHA"] == "${{ github.event.before }}"
    assert 'python${PYTHON_VERSION}/site-packages"' in audit["run"]
    assert '--partition-key "$SHADOW_SHARD"' in audit["run"]
    assert '--partition-keys-json "$AUDIT_PARTITION_KEYS_JSON"' in audit["run"]
    complete = jobs["validate-complete"]
    assert complete["name"] == "validate"
    assert complete["needs"] == "validate"
    assert complete["if"] == "${{ always() }}"
    assert complete["steps"][0]["env"]["VALIDATE_RESULT"] == "${{ needs.validate.result }}"
    assert 'if [ "$VALIDATE_RESULT" != "success" ]; then' in complete["steps"][0]["run"]


def run_selector_tests() -> None:
    tests = [
        test_validation_targets_workflow_toolchain_pin_only_requires_full_validation,
        test_validation_targets_preserve_other_path_classifications,
        test_caller_input_change_runs_full_validation_and_whole_repository_oracle_coverage,
        test_caller_input_change_with_content_keeps_protected_pins,
        test_added_caller_input_triggers_full_validation,
        test_removed_caller_input_triggers_full_validation,
        test_changed_block_scalar_caller_input_triggers_full_validation,
        test_block_scalar_indentation_change_triggers_full_validation,
        test_equivalent_caller_root_scalar_styles_keep_changed_selection,
        test_equivalent_boolean_and_number_spellings_keep_changed_selection,
        test_caller_scalar_preserves_unicode_line_characters_and_types,
        test_equivalent_unicode_caller_scalars_keep_changed_selection,
        test_plain_unicode_caller_scalar_binds_on_protected_push,
        test_reordered_commented_or_reformatted_caller_inputs_keep_changed_selection,
        test_unchanged_caller_inputs_keep_import_aware_fallback,
        test_unchanged_caller_inputs_keep_changed_selection,
        test_staged_composer_activation_triggers_full_validation,
        test_staged_composer_removal_triggers_full_validation,
        test_moved_composer_input_triggers_full_validation,
        test_canonical_caller_extension_rename_with_literal_roots,
        test_canonical_caller_extension_rename_with_path_dependent_oracle_input,
        test_canonical_caller_extension_rename_with_expression_roots,
        test_caller_extension_move_requires_literal_inputs_at_each_call,
        test_moved_composer_between_canonical_callers_triggers_full_validation,
        test_narrowed_caller_roots_preserve_protected_targets,
        test_narrowed_caller_roots_use_candidate_layout,
        test_multiline_caller_roots_use_candidate_layout,
        test_multiline_caller_roots_use_protected_push_layout,
        test_multiline_caller_roots_use_merge_group_layout,
        test_caller_root_migration_resolves_protected_auto_in_protected_tree,
        test_protected_auto_scope_excludes_candidate_only_jurisdiction,
        test_unicode_caller_roots_trigger_full_validation,
        test_tab_inside_quoted_caller_roots_triggers_full_validation,
        test_block_scalar_caller_input_with_encoder_floor_only_change,
        test_equivalent_block_scalar_keeps_encoder_floor_only_selection,
        test_dependency_pin_change_keeps_full_toolchain_precedence,
        test_caller_input_change_promotes_waiver_scope_below_a_corpus_release_change,
        test_caller_input_change_leaves_manifest_and_proposed_pin_audits_off,
        test_import_selection_local_modules_and_companions,
        test_import_selection_transitive_graph_and_cycles,
        test_import_selection_dependencies_at_any_depth_and_in_companions,
        test_import_selection_parameter_evidence_self_edge,
        test_import_selection_every_proof_kind_can_carry_import_evidence,
        test_import_selection_parameter_evidence_in_companions_and_side_channels,
        test_import_selection_parameter_evidence_base_only_and_deleted_provider,
        test_import_selection_parameter_evidence_duplicate_and_ambiguous_fails_closed,
        test_import_selection_parameter_evidence_malformed_fails_closed,
        test_import_selection_parameter_evidence_full_selection_reasons,
        test_import_selection_unmodelled_dependency_shapes_fail_closed,
        test_import_selection_federal_fanout,
        test_import_selection_base_head_union_and_deleted_provider,
        test_import_selection_manifest_ownership_and_failures,
        test_import_selection_manifest_deletions_and_ambiguity,
        test_import_selection_contradictory_manifest_deletion,
        test_import_selection_program_scopes_and_proof_provenance,
        test_import_selection_program_paths_provider_only,
        test_import_selection_program_yaml_suffix_provider_ambiguity,
        test_import_selection_program_yml_suffix_provider_ambiguity,
        test_import_selection_program_suffix_unique_provider,
        test_import_selection_program_candidate_location_ambiguity,
        test_import_selection_program_requires_canonical_yaml_provider,
        test_import_selection_program_paths_base_head_and_manifests,
        test_import_selection_program_added_competing_composition_owner,
        test_import_selection_program_edited_cross_jurisdiction_scope,
        test_import_selection_program_deleted_composition_owner,
        test_import_selection_program_renamed_composition_owner,
        test_import_selection_program_scope_provider_recomposes_other_jurisdiction,
        test_import_selection_composition_reads_unrelated_corpus_module,
        test_import_selection_scalar_summary_sequence_imports,
        test_import_selection_scalar_summary_mapping_imports,
        test_import_selection_scalar_summary_indentless_imports,
        test_import_selection_scalar_proof_evidence_imports,
        test_import_selection_scalar_imports_base_head_union,
        test_import_selection_scalar_unresolved_imports_contained,
        test_import_selection_unresolved_program_ownership_falls_back,
        test_import_selection_graph_parse_and_read_failures,
        test_import_selection_c_and_python_loader_safety_parity,
        test_import_selection_yaml_merge_explicit_override,
        test_import_selection_yaml_merge_sequence_precedence,
        test_import_selection_yaml_merge_nested_and_reused_aliases,
        test_import_selection_yaml_explicit_duplicates_rejected,
        test_import_selection_yaml_recursive_alias_parity,
        test_import_selection_yaml_anchored_duplicates_rejected,
        test_import_selection_yaml_merge_generated_property,
        test_import_selection_yaml_merge_ny_companion_unrelated_leg,
        test_import_selection_documents_cached_by_blob_across_trees,
        test_import_selection_shared_paths_and_toolchains,
        test_import_selection_corpus_only_toolchain_change_revalidates_all_modules,
        test_import_selection_nested_toolchain_added_revalidates_all_modules,
        test_import_selection_nested_toolchain_edited_revalidates_all_modules,
        test_import_selection_nested_toolchain_deleted_revalidates_all_modules,
        test_import_selection_symlink_outside_graph_added,
        test_import_selection_unchanged_symlink_outside_graph_revalidates_all,
        test_import_selection_symlink_outside_graph_base_head_union,
        test_import_selection_shared_admission_paths_revalidate_all_modules,
        test_import_selection_mixed_country_admission_revalidates_all_modules,
        test_import_selection_non_utf8_checkout_admission_revalidates_all_modules,
        test_import_selection_events_refs_index_and_opt_in_default,
        test_import_selection_oregon_descriptive_float_keys,
        test_import_selection_descriptive_float_keys_preserve_dependencies,
        test_import_selection_opaque_module_unrelated_change,
        test_import_selection_opaque_module_change_and_known_dependents,
        test_import_selection_opaque_module_seeds_known_dependents,
        test_import_selection_two_opaque_modules_and_shared_change,
        test_import_selection_opaque_base_head_and_companion_union,
        test_import_selection_generated_opaque_graph_property,
        test_import_selection_global_validation_ledger_dependencies,
        test_import_selection_global_validation_base_head_and_removed_provider,
        test_import_selection_global_validation_transitive_provider,
        test_import_selection_global_validation_evidence_without_ledger,
        test_import_selection_global_validation_malformed_shared_inputs,
        test_import_selection_opaque_global_validation_dependency,
        test_import_selection_source_relation_restates_without_imports,
        test_import_selection_source_relation_delegation,
        test_import_selection_source_relation_transitive_import_chain,
        test_import_selection_same_section_sibling_added,
        test_import_selection_same_section_sibling_removed,
        test_import_selection_same_section_descendants_and_rename,
        test_import_selection_same_section_sibling_content_changed,
        test_import_selection_parent_child_fragment_dependency,
        test_import_selection_prefix_stripped_child_fragment_provider,
        test_import_selection_prefix_stripped_child_import_provider,
        test_import_selection_prefix_stripped_transitive_provider,
        test_import_selection_multidot_directory_existence,
        test_import_selection_path_control_same_jurisdiction,
        test_import_selection_path_control_no_dot,
        test_import_selection_path_control_direct_file,
        test_import_selection_local_resolution_parent_fallback_and_suffix,
        test_import_selection_nested_statutes_fallback_containment,
        test_import_selection_directory_valued_import_candidate,
        test_import_selection_literal_dotted_statutory_terms,
        test_import_selection_index_failure_contains_empty_rule_consumers,
        test_import_selection_index_failure_inside_yaml_wrappers,
        test_import_selection_index_failure_hidden_by_merge_or_big_int,
        test_import_selection_index_failure_from_digit_free_formula,
        test_import_selection_index_failure_hidden_by_a_line_start_bom,
        test_import_selection_bom_hidden_consumer_import_is_contained,
        test_import_selection_bom_only_at_the_start_is_not_a_hazard,
        test_import_selection_index_scanner_covers_pinned_index_failures,
        test_import_selection_pinned_path_helpers_agree,
        test_import_selection_bare_import_overlay_preserves_waiver,
        test_import_selection_source_relation_unresolved_contained,
        test_import_selection_source_relation_types_and_exact_target_resolution,
        test_import_selection_absolute_companion_input_key_dependency,
        test_import_selection_executable_upstream_symbol_added,
        test_import_selection_deferred_output_blocker_dependency,
        test_import_selection_cross_statute_existence_dependency,
        test_import_selection_opaque_executable_provider_symbol_containment,
        test_import_selection_scalar_source_relation_dependency,
        test_import_selection_generated_global_validation_graph_property,
        test_import_selection_generated_graph_property,
        test_import_selection_generated_suffix_ambiguity_property,
        test_import_selection_preserves_enforcement_wiring,
    ]
    for test in tests:
        test()
        print(f"{test.__name__}: passed", flush=True)
    print("actual workflow selectors: passed (24 generated opaque graph cases; 24 generated global-validation graph cases; 20 generated module/program/scalar-import/local-read/dotted-directory graph cases; 400 generated index-scanner cases against the pinned index; 8 generated suffix ambiguity cases; Bash 3 mapfile compatibility when needed)", flush=True)


def literal_pin_caller(pins: dict[str, str]) -> str:
    return (
        "name: Repository checks\non: pull_request\njobs:\n  validate:\n"
        "    uses: TheAxiomFoundation/.github/.github/workflows/validate-rulespec.yml@"
        + "a" * 40 + "\n    with:\n"
        + "".join(f"      {key.replace('_', '-')}: '{value}'\n" for key, value in pins.items())
    )


CALLER_INPUTS_BASELINE = literal_pin_caller(WORKFLOW_INPUT_PINS) + (
    "      validate-roots: auto\n"
    "      oracle-coverage-fail-on-empty: false\n"
    "      validation-workers: 2\n"
)
CALLER_INPUTS_CHANGED = CALLER_INPUTS_BASELINE.replace("false", "true")


def run_caller_input_selection(
    caller: str | None, *, changes: dict[str, str] | None = None,
    base_caller: str = CALLER_INPUTS_BASELINE, enabled: bool | None = None,
    verifier_scope_add: tuple[str, ...] = (),
    compose_ref: str = "", table: str = SELECTOR_WORKFLOW_TOOLCHAIN,
    extra_files: dict[str, str] | None = None, roots_input: str | None = None,
) -> tuple[dict, dict[str, str]]:
    files = {
        **selection_files(["us-ca", "us-fl"]), **(extra_files or {}),
        VALIDATION_CALLER: base_caller, WORKFLOW_TOOLCHAIN: table,
    }
    changed = dict(changes or {})
    if caller is not None:
        changed[VALIDATION_CALLER] = caller
    if roots_input is None:
        inputs = selection_workflow(base_caller if caller is None else caller)["jobs"]["validate"]["with"]
        roots_input = inputs["validate-roots"]
    return run_import_aware_selection(
        changed, files=files, enabled=enabled, bind_workflow_inputs=True,
        roots_input=roots_input, compose_ref=compose_ref,
        verifier_scope_add=verifier_scope_add,
    ), files


def assert_full_caller_input_selection(result: dict, files: dict[str, str]) -> None:
    assert result["matrix"] == ["us-ca", "us-fl"], result["matrix"]
    for shard in result["matrix"]:
        assert_full_leg(result, shard, files, "full-caller-inputs")
    assert result["workflow-inputs"].get("caller_inputs_changed") == "true", result["workflow-inputs"]
    assert result["workflow-inputs"]["dependency_pins_changed"] == "false", result["workflow-inputs"]


def test_caller_input_change_runs_full_validation_and_whole_repository_oracle_coverage() -> None:
    for enabled in (None, True):
        result, files = run_caller_input_selection(CALLER_INPUTS_CHANGED, enabled=enabled)
        assert_full_caller_input_selection(result, files)

    jobs = selection_workflow(WORKFLOW.read_text())["jobs"]
    assert jobs["shards"]["outputs"]["caller_inputs_changed"] == "${{ steps.dependency_inputs.outputs.caller_inputs_changed }}"
    steps = {step.get("name"): step for step in jobs["validate"]["steps"]}
    selector = steps["Select RuleSpec validation targets"]
    assert selector["env"]["CALLER_INPUTS_CHANGED"] == "${{ needs.shards.outputs.caller_inputs_changed }}"
    mode = result["targets"]["us-ca"][0]
    assert steps["Validate PolicyEngine oracle coverage classification"]["if"] == (
        "${{ github.event_name != 'pull_request' "
        "|| steps.validation_targets.outputs.mode == 'full-toolchain-bump' "
        f"|| steps.validation_targets.outputs.mode == '{mode}' " + "}}"
    )
    changed_condition = (
        "${{ github.event_name == 'pull_request' "
        "&& steps.validation_targets.outputs.mode != 'full-toolchain-bump' "
        f"&& steps.validation_targets.outputs.mode != '{mode}' " + "}}"
    )
    for name in (
        "Reserve oracle coverage staging directory",
        "Checkout changed-file oracle coverage classifier",
        "Relocate dependency axiom-encode-oracle-coverage",
        "Release oracle coverage staging directory",
        "Install changed-file oracle coverage classifier",
        "Validate changed PolicyEngine oracle coverage classification",
    ):
        assert steps[name]["if"] == changed_condition, name


def test_caller_input_change_with_content_keeps_protected_pins() -> None:
    result, files = run_caller_input_selection(CALLER_INPUTS_CHANGED, changes={
        "README.md": "after\n",
        "us-fl/statutes/local.yaml": selection_module() + "# changed\n",
    })
    assert_full_caller_input_selection(result, files)
    bound = result["workflow-inputs"]
    assert bound["axiom_encode_ref"] == bound["base_axiom_encode_ref"] == "a" * 40
    assert bound["axiom_corpus_ref"] == bound["base_axiom_corpus_ref"] == "d" * 40


def test_added_caller_input_triggers_full_validation() -> None:
    result, files = run_caller_input_selection(CALLER_INPUTS_BASELINE + "      run-pytest: true\n")
    assert_full_caller_input_selection(result, files)


def test_removed_caller_input_triggers_full_validation() -> None:
    result, files = run_caller_input_selection(CALLER_INPUTS_BASELINE.replace("      validation-workers: 2\n", ""))
    assert_full_caller_input_selection(result, files)


def test_changed_block_scalar_caller_input_triggers_full_validation() -> None:
    # The leading # is part of the literal path inside the block scalar.
    before = CALLER_INPUTS_BASELINE + "      migration-authorization-path: |-\n        #old.json\n"
    result, files = run_caller_input_selection(before.replace("#old.json", "#new.json"), base_caller=before)
    assert_full_caller_input_selection(result, files)


def test_block_scalar_indentation_change_triggers_full_validation() -> None:
    before = re.sub(r"(?m)^ {6}", " " * 8, CALLER_INPUTS_BASELINE).replace(
        "validate-roots: auto", "validate-roots: |2-\n          auto",
    )
    after = re.sub(r"(?m)^ {8}(?=\S)", " " * 6, before)
    assert [selection_workflow(caller)["jobs"]["validate"]["with"]["validate-roots"]
            for caller in (before, after)] == ["auto", "  auto"]
    result, files = run_caller_input_selection(after, base_caller=before)
    assert_full_caller_input_selection(result, files)


def test_equivalent_caller_root_scalar_styles_keep_changed_selection() -> None:
    for scalar in ("'auto'", '"auto"', "|-\n        auto", ">-\n        auto"):
        caller = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", f"validate-roots: {scalar}")
        result, _ = run_caller_input_selection(caller)
        assert result["workflow-inputs"]["caller_inputs_changed"] == "false", (scalar, result)
        assert result["targets"] == {shard: ("changed", [], []) for shard in ("us-ca", "us-fl")}, result


def test_equivalent_boolean_and_number_spellings_keep_changed_selection() -> None:
    for after in (
        CALLER_INPUTS_BASELINE.replace("empty: false", "empty: False"),
        CALLER_INPUTS_BASELINE.replace("workers: 2", "workers: 2.0"),
        CALLER_INPUTS_BASELINE.replace("workers: 2", "workers: 2e0"),
    ):
        result, _ = run_caller_input_selection(after)
        assert result["workflow-inputs"]["caller_inputs_changed"] == "false", (after, result)
        assert result["targets"] == {shard: ("changed", [], []) for shard in ("us-ca", "us-fl")}, result


def test_caller_scalar_preserves_unicode_line_characters_and_types() -> None:
    before = CALLER_INPUTS_BASELINE + '      migration-authorization-path: "one two"\n'
    result, files = run_caller_input_selection(before.replace("one two", "one\x85two"), base_caller=before)
    assert_full_caller_input_selection(result, files)

    # Compare the scalar types directly at binding, before Actions' input
    # schema would reject passing a string to a number input.
    before = CALLER_INPUTS_BASELINE.replace("workers: 2", "workers: 2e0")
    result, files = run_caller_input_selection(before.replace("2e0", "'2e0'"), base_caller=before)
    assert_full_caller_input_selection(result, files)


def test_equivalent_unicode_caller_scalars_keep_changed_selection() -> None:
    caller = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: ${{ vars.ROOTS }}")
    # A private-use character in either form can also appear in a caller value.
    caller += '      corpus-release-base-url: "literal\ue000 and escaped\\uE001"\n'
    for character in "\u2028\u2029\x85":
        before = caller + f"      migration-authorization-path: 'one{character}two'\n"
        for scalar in (f'"one{character}two"', f'"one\\u{ord(character):04x}two"', f"one{character}two"):
            after = caller + f"      migration-authorization-path: {scalar}\n"
            result, _ = run_caller_input_selection(after, base_caller=before, roots_input="auto")
            assert result["workflow-inputs"]["caller_inputs_changed"] == "false", (scalar, result)
            assert result["targets"] == {shard: ("changed", [], []) for shard in ("us-ca", "us-fl")}, result


def test_plain_unicode_caller_scalar_binds_on_protected_push() -> None:
    caller = CALLER_INPUTS_BASELINE + "      migration-authorization-path: one\u2028two\n"
    files = {**selection_files(["us-ca", "us-fl"]), VALIDATION_CALLER: caller}
    result = run_import_aware_selection({}, files=files, bind_workflow_inputs=True, event="push")
    assert result["workflow-inputs"]["caller_inputs_changed"] == "false", result["workflow-inputs"]
    for shard in ("us-ca", "us-fl"):
        assert_full_leg(result, shard, files, "full-push")


def test_reordered_commented_or_reformatted_caller_inputs_keep_changed_selection() -> None:
    head, first, second, _ = CALLER_INPUTS_BASELINE.rsplit("\n", 3)
    cases = {
        "reordered": "\n".join((head, second, first, "")),
        "comments": CALLER_INPUTS_BASELINE.replace("false", "false # retained policy") + "# end of caller\n",
        "whitespace": CALLER_INPUTS_BASELINE.replace("workers: 2", "workers:    2") + "\n",
    }
    observed = {}
    for label, caller in cases.items():
        result, _ = run_caller_input_selection(caller)
        assert all(leg == ("changed", [], []) for leg in result["targets"].values()), (label, result["targets"])
        observed[label] = result["workflow-inputs"].get("caller_inputs_changed")
    assert observed == dict.fromkeys(cases, "false"), observed


def test_unchanged_caller_inputs_keep_import_aware_fallback() -> None:
    caller = CALLER_INPUTS_BASELINE.replace("workers: 2", "workers:    2")
    result, files = run_caller_input_selection(caller, enabled=True)
    assert result["workflow-inputs"]["caller_inputs_changed"] == "false", result["workflow-inputs"]
    assert result["matrix"] == ["us-ca", "us-fl"], result["matrix"]
    for shard in result["matrix"]:
        assert_full_leg(result, shard, files, "full-selection-fallback")


def test_unchanged_caller_inputs_keep_changed_selection() -> None:
    module = "us-fl/statutes/local.yaml"
    result, _ = run_caller_input_selection(None, changes={module: selection_module() + "# changed\n"})
    assert result["matrix"] == ["us-fl"], result["matrix"]
    assert result["targets"]["us-fl"] == ("changed", [module], ["us-fl/statutes/local.test.yaml"])
    assert result["workflow-inputs"].get("caller_inputs_changed") == "false", result["workflow-inputs"]


STAGED_COMPOSER_SHA = "c" * 40
STAGED_COMPOSER_INPUT = f"      axiom-compose-ref: '{STAGED_COMPOSER_SHA}'\n"


def test_staged_composer_activation_triggers_full_validation() -> None:
    result, files = run_caller_input_selection(
        CALLER_INPUTS_BASELINE + STAGED_COMPOSER_INPUT, compose_ref=STAGED_COMPOSER_SHA,
    )
    assert result["workflow-inputs"]["axiom_compose_ref"] == STAGED_COMPOSER_SHA
    assert_full_caller_input_selection(result, files)

    proposed = "f" * 40
    bump, files = run_caller_input_selection(
        CALLER_INPUTS_BASELINE + STAGED_COMPOSER_INPUT.replace(STAGED_COMPOSER_SHA, proposed),
        compose_ref=proposed,
        changes={WORKFLOW_TOOLCHAIN: SELECTOR_WORKFLOW_TOOLCHAIN.replace(STAGED_COMPOSER_SHA, proposed)},
    )
    assert bump["workflow-inputs"]["axiom_compose_ref"] == proposed
    assert bump["workflow-inputs"]["dependency_pins_changed"] == "true"
    assert bump["workflow-inputs"]["caller_inputs_changed"] == "true"
    for shard in bump["matrix"]:
        assert_full_leg(bump, shard, files, "full-toolchain-bump")


def test_staged_composer_removal_triggers_full_validation() -> None:
    result, files = run_caller_input_selection(
        CALLER_INPUTS_BASELINE, base_caller=CALLER_INPUTS_BASELINE + STAGED_COMPOSER_INPUT,
    )
    assert result["workflow-inputs"]["axiom_compose_ref"] == ""
    assert_full_caller_input_selection(result, files)


def test_moved_composer_input_triggers_full_validation() -> None:
    _, _, job = CALLER_INPUTS_BASELINE.partition("  validate:\n")
    second_job = "  other-validate:\n" + job
    result, files = run_caller_input_selection(
        CALLER_INPUTS_BASELINE + second_job + STAGED_COMPOSER_INPUT,
        base_caller=CALLER_INPUTS_BASELINE + STAGED_COMPOSER_INPUT + second_job,
        compose_ref=STAGED_COMPOSER_SHA,
    )
    assert result["workflow-inputs"]["axiom_compose_ref"] == STAGED_COMPOSER_SHA
    assert_full_caller_input_selection(result, files)


def assert_canonical_caller_extension_rename(caller: str, roots: str, shards: tuple[str, ...]) -> None:
    alternate = VALIDATION_CALLER.removesuffix(".yml") + ".yaml"
    for old_path, new_path in ((VALIDATION_CALLER, alternate), (alternate, VALIDATION_CALLER)):
        files = {
            **selection_files(["us-ca", "us-fl"]),
            old_path: caller,
            WORKFLOW_TOOLCHAIN: SELECTOR_WORKFLOW_TOOLCHAIN,
        }
        result = run_import_aware_selection(
            {old_path: None, new_path: caller}, files=files, enabled=None,
            roots_input=roots, bind_workflow_inputs=True, caller_path=new_path,
        )
        bound = result["workflow-inputs"]
        assert bound["caller_inputs_changed"] == bound["dependency_pins_changed"] == "false", bound
        assert bound["caller_workflows_changed"] == "true", bound
        assert result["targets"] == dict.fromkeys(shards, ("changed", [], [])), result["targets"]


def test_canonical_caller_extension_rename_with_literal_roots() -> None:
    roots = "us-ca/statutes us-fl/statutes"
    caller = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", f"validate-roots: {roots}")
    assert_canonical_caller_extension_rename(caller, roots, ("__all__",))


def test_canonical_caller_extension_rename_with_path_dependent_oracle_input() -> None:
    roots = "us-ca/statutes us-fl/statutes"
    caller = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", f"validate-roots: {roots}").replace(
        "oracle-coverage-fail-on-empty: false",
        "oracle-coverage-fail-on-empty: ${{ contains(github.workflow_ref, 'repository-checks.yaml@') }}",
    )
    alternate = VALIDATION_CALLER.removesuffix(".yml") + ".yaml"
    files = {**selection_files(["us-ca", "us-fl"]), VALIDATION_CALLER: caller}
    result = run_import_aware_selection(
        {VALIDATION_CALLER: None, alternate: caller}, files=files, enabled=None,
        roots_input=roots, bind_workflow_inputs=True, caller_path=alternate,
    )
    bound = result["workflow-inputs"]
    assert bound["caller_inputs_changed"] == "true", bound
    assert bound["dependency_pins_changed"] == "false", bound
    assert result["targets"] == {"__all__": (
        "full-caller-inputs", ["us-ca/statutes/local.yaml", "us-fl/statutes/local.yaml"],
        ["us-ca/statutes/local.test.yaml", "us-fl/statutes/local.test.yaml"],
    )}, result["targets"]


def test_canonical_caller_extension_rename_with_expression_roots() -> None:
    import unittest

    caller = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: ${{ vars.ROOTS }}")
    alternate = VALIDATION_CALLER.removesuffix(".yml") + ".yaml"
    for old_path, new_path in ((VALIDATION_CALLER, alternate), (alternate, VALIDATION_CALLER)):
        files = {**selection_files(["us-ca", "us-fl"]), old_path: caller}
        with unittest.TestCase().assertRaisesRegex(
            AssertionError, "compute: Cannot establish full validation scope from nonliteral caller validate-roots",
        ):
            run_import_aware_selection(
                {old_path: None, new_path: caller}, files=files, enabled=None,
                roots_input="auto", bind_workflow_inputs=True, caller_path=new_path,
            )


def test_caller_extension_move_requires_literal_inputs_at_each_call() -> None:
    """Exercise the actual binding parser with cheap in-memory Git snapshots."""
    import ast

    source = workflow_input_step()["run"].split("python -I - <<'PYPINS'\n", 1)[1].split("\nPYPINS", 1)[0]
    definitions = []
    for node in ast.parse(source).body:
        if isinstance(node, (ast.Import, ast.ImportFrom, ast.FunctionDef, ast.ClassDef, ast.For)) or (
            isinstance(node, ast.Assign) and all(isinstance(target, ast.Name) and target.id.isupper()
                                                 for target in node.targets)
        ):
            definitions.append(node)
        if isinstance(node, ast.FunctionDef) and node.name == "configuration_pins":
            break
    binding = {}
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(WORKFLOW), "exec"), binding)
    alternate = VALIDATION_CALLER.removesuffix(".yml") + ".yaml"

    def compared_inputs(path: str, caller: str) -> dict:
        blobs = {path: caller.encode(), WORKFLOW_TOOLCHAIN: SELECTOR_WORKFLOW_TOOLCHAIN.encode()}
        binding["protected_blob"] = lambda path, revision: blobs.get(path)
        return binding["configuration_pins"]("fixture")[-2]

    # Cross-path equality requires positive evidence, not merely identical
    # YAML. In particular an alias to a scalar composes as a ScalarNode, and
    # a YAML escape may hide the marker until scalar decoding. Non-scalars and
    # non-core tags are included as conservative parser cases even if Actions
    # would reject the input type before invocation.
    cases = {
        "literal string": ('"prefix and suffix"', True),
        "literal boolean": ("true", True),
        "literal number": ("2e0", True),
        "literal null": ("null", True),
        "expression": ("${{ vars.INPUT }}", False),
        "embedded expression": ('"prefix ${{ vars.INPUT }} suffix"', False),
        "escaped expression marker": (r'"prefix \u0024\u007b\u007b vars.INPUT }} suffix"', False),
        "block expression": ("|-\n        prefix ${{ vars.INPUT }} suffix", False),
        "scalar alias": ("*literal", False),
        "sequence": ("[literal]", False),
        "mapping": ("{value: literal}", False),
        "non-core tag": ("!!timestamp 2026-12-08", False),
    }
    observed = {}
    for name, (value, literal) in cases.items():
        caller = CALLER_INPUTS_BASELINE.replace("name: Repository checks", "name: &literal Repository checks")
        caller += f"      migration-authorization-path: {value}\n"
        before = compared_inputs(VALIDATION_CALLER, caller)
        after = compared_inputs(alternate, caller)
        same = binding["same_caller_inputs"]
        # Neither direction may lose the literal-only restriction, and the
        # same path retains the prior normalized comparison behavior.
        assert same(before, before), name
        assert same(after, after), name
        observed[name] = (same(before, after), same(after, before))
    assert observed == {name: (literal, literal) for name, (_, literal) in cases.items()}, observed

    # A literal and a scalar alias can compare equal on the same path, but
    # an alias on even one side makes a path change non-equivalent.
    literal = CALLER_INPUTS_BASELINE + "      migration-authorization-path: 'Repository checks'\n"
    alias = literal.replace("name: Repository checks", "name: &literal Repository checks").replace(
        "migration-authorization-path: 'Repository checks'", "migration-authorization-path: *literal",
    )
    before = compared_inputs(VALIDATION_CALLER, literal)
    assert same(before, compared_inputs(VALIDATION_CALLER, alias))
    assert not same(before, compared_inputs(alternate, alias))
    assert not same(compared_inputs(VALIDATION_CALLER, alias), compared_inputs(alternate, literal))

    # The call identity also matters when one job has only inputs whose
    # dependency pins are compared separately.
    _, _, job = literal_pin_caller(WORKFLOW_INPUT_PINS).partition("  validate:\n")
    with_another_job = CALLER_INPUTS_BASELINE + "  other-validate:\n" + job
    before = compared_inputs(VALIDATION_CALLER, CALLER_INPUTS_BASELINE)
    after = compared_inputs(alternate, with_another_job)
    assert not binding["same_caller_inputs"](before, after)
    assert not binding["same_caller_inputs"](after, before)


def test_moved_composer_between_canonical_callers_triggers_full_validation() -> None:
    alternate = VALIDATION_CALLER.removesuffix(".yml") + ".yaml"
    files = {
        **selection_files(["us-ca", "us-fl"]),
        VALIDATION_CALLER: CALLER_INPUTS_BASELINE + STAGED_COMPOSER_INPUT,
        alternate: CALLER_INPUTS_BASELINE,
        WORKFLOW_TOOLCHAIN: SELECTOR_WORKFLOW_TOOLCHAIN,
    }
    result = run_import_aware_selection(
        {VALIDATION_CALLER: CALLER_INPUTS_BASELINE, alternate: CALLER_INPUTS_BASELINE + STAGED_COMPOSER_INPUT},
        files=files, bind_workflow_inputs=True, compose_ref=STAGED_COMPOSER_SHA, caller_path=alternate,
    )
    assert result["workflow-inputs"]["axiom_compose_ref"] == STAGED_COMPOSER_SHA
    assert_full_caller_input_selection(result, files)


def assert_full_caller_statutes_selection(result: dict) -> None:
    assert result["workflow-inputs"]["caller_inputs_changed"] == "true", result["workflow-inputs"]
    assert result["workflow-inputs"]["dependency_pins_changed"] == "false", result["workflow-inputs"]
    legs = list(result["targets"].values())
    assert all(mode == "full-caller-inputs" for mode, _, _ in legs), result["targets"]
    for jurisdiction in ("us-ca", "us-fl"):
        assert any(f"{jurisdiction}/statutes/local.yaml" in modules for _, modules, _ in legs), result["targets"]
        assert any(f"{jurisdiction}/statutes/local.test.yaml" in companions for _, _, companions in legs), result["targets"]


def test_narrowed_caller_roots_preserve_protected_targets() -> None:
    import unittest

    before = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: us-ca/statutes us-fl/statutes")
    result, _ = run_caller_input_selection(before.replace(" us-fl/statutes", ""), base_caller=before)
    assert_full_caller_statutes_selection(result)

    # Replacing a root must also add the candidate's scope to the old scope.
    base_caller = before.replace(" us-fl/statutes", "")
    result, _ = run_caller_input_selection(
        base_caller.replace("us-ca/statutes", "us-fl/statutes"), base_caller=base_caller,
    )
    assert_full_caller_statutes_selection(result)

    mixed, _ = run_caller_input_selection(
        CALLER_INPUTS_BASELINE,
        base_caller=CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: statutes"),
        extra_files={"statutes/legacy.yaml": selection_module(), "statutes/legacy.test.yaml": "tests: []\n"},
    )
    assert_full_caller_statutes_selection(mixed)
    mode, modules, companions = mixed["targets"]["__all__"]
    assert (mode, modules, companions) == (
        "full-caller-inputs",
        ["statutes/legacy.yaml", "us-ca/regulations/independent.yml", "us-ca/statutes/local.yaml",
         "us-fl/regulations/independent.yml", "us-fl/statutes/local.yaml"],
        ["statutes/legacy.test.yaml", "us-ca/regulations/independent.test.yml", "us-ca/statutes/local.test.yaml",
         "us-fl/regulations/independent.test.yml", "us-fl/statutes/local.test.yaml"],
    )

    bumped, _ = run_caller_input_selection(
        before.replace(" us-fl/statutes", ""), base_caller=before,
        changes={WORKFLOW_TOOLCHAIN: SELECTOR_WORKFLOW_TOOLCHAIN.replace("a" * 40, "f" * 40)},
    )
    assert bumped["workflow-inputs"]["caller_inputs_changed"] == "true"
    assert bumped["workflow-inputs"]["dependency_pins_changed"] == "true"
    assert bumped["targets"] == {"__all__": (
        "full-toolchain-bump", ["us-ca/statutes/local.yaml", "us-fl/statutes/local.yaml"],
        ["us-ca/statutes/local.test.yaml", "us-fl/statutes/local.test.yaml"],
    )}, bumped["targets"]

    dynamic_roots = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: ${{ vars.ROOTS }}")
    with unittest.TestCase().assertRaisesRegex(
        AssertionError, "compute: Cannot establish full validation scope from nonliteral caller validate-roots",
    ):
        run_caller_input_selection(CALLER_INPUTS_BASELINE, base_caller=dynamic_roots)

    jobs = selection_workflow(WORKFLOW.read_text())["jobs"]
    compute = next(step for step in jobs["shards"]["steps"] if step.get("id") == "compute")
    assert compute["env"]["CALLER_INPUTS_CHANGED"] == "${{ steps.dependency_inputs.outputs.caller_inputs_changed }}"
    assert compute["env"]["CALLER_VALIDATION_ROOTS"] == "${{ steps.dependency_inputs.outputs.caller_validation_roots }}"
    for key in ("caller-validation-roots", "caller-roots-mode"):
        assert jobs["shards"]["outputs"][key] == "${{ steps.compute.outputs." + key + " }}"
    steps = {step.get("id"): step for step in jobs["validate"]["steps"]}
    assert steps["resolve_roots"]["env"]["VALIDATE_ROOTS_INPUT"] == (
        "${{ needs.shards.outputs.caller-validation-roots }}"
    )
    assert steps["validation_targets"]["env"]["VALIDATE_ROOTS_INPUT"] == (
        "${{ needs.shards.outputs.caller-roots-mode }}"
    )
    money = next(step for step in jobs["validate"]["steps"] if step.get("name") == "Require money proof atoms")
    assert money["env"]["VALIDATE_ROOTS_INPUT"] == "${{ needs.shards.outputs.caller-roots-mode }}"


def test_narrowed_caller_roots_use_candidate_layout() -> None:
    files = {**selection_files([]), VALIDATION_CALLER: CALLER_INPUTS_BASELINE}
    for jurisdiction in ("us-ca", "us-fl"):
        files[f"{jurisdiction}/statutes/local.yaml"] = selection_module()
        files[f"{jurisdiction}/statutes/local.test.yaml"] = "tests: []\n"

    candidate = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: us-ca/statutes")
    changes = {VALIDATION_CALLER: candidate}
    base = run_import_aware_selection({}, files=files, bind_workflow_inputs=True, check_layout=True)
    pull_request = run_import_aware_selection(
        changes, files=files, roots_input="us-ca/statutes", bind_workflow_inputs=True, check_layout=True,
    )
    protected_push = run_import_aware_selection(
        changes, files=files, roots_input="us-ca/statutes", bind_workflow_inputs=True,
        check_layout=True, event="push",
    )

    assert_full_caller_statutes_selection(pull_request)
    assert base["layout"].returncode == 0, base["layout"]
    assert protected_push["layout"].returncode == 1, protected_push["layout"]
    assert pull_request["layout"].returncode == 1, pull_request["layout"]
    assert pull_request["layout"].stderr == protected_push["layout"].stderr
    assert "./us-fl/statutes/local.yaml" in pull_request["layout"].stderr


def assert_multiline_caller_roots_use_candidate_layout(event: str, mode: str) -> None:
    files = {**selection_files([]), VALIDATION_CALLER: CALLER_INPUTS_BASELINE}
    for jurisdiction in ("us-ca", "us-fl"):
        files[f"{jurisdiction}/statutes/local.yaml"] = selection_module()
        files[f"{jurisdiction}/statutes/local.test.yaml"] = "tests: []\n"
    roots = "us-ca/statutes\nus-fl/statutes"
    caller = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: |-\n        us-ca/statutes\n        us-fl/statutes")
    result = run_import_aware_selection(
        {VALIDATION_CALLER: caller}, files=files, roots_input=roots,
        bind_workflow_inputs=True, check_layout=True, event=event,
    )
    changed = str(event == "pull_request").lower()
    assert result["workflow-inputs"]["caller_inputs_changed"] == changed, result["workflow-inputs"]
    assert result["workflow-inputs"]["dependency_pins_changed"] == "false", result["workflow-inputs"]
    assert result["layout"].returncode == 0, result["layout"]
    assert result["raw-outputs"]["resolve-__all__"] == b"roots=us-ca/statutes us-fl/statutes\n"
    assert result["targets"] == {"__all__": (
        mode, ["us-ca/statutes/local.yaml", "us-fl/statutes/local.yaml"],
        ["us-ca/statutes/local.test.yaml", "us-fl/statutes/local.test.yaml"],
    )}, result


def test_multiline_caller_roots_use_candidate_layout() -> None:
    assert_multiline_caller_roots_use_candidate_layout("pull_request", "full-caller-inputs")


def test_multiline_caller_roots_use_protected_push_layout() -> None:
    assert_multiline_caller_roots_use_candidate_layout("push", "full-push")


def test_multiline_caller_roots_use_merge_group_layout() -> None:
    assert_multiline_caller_roots_use_candidate_layout("merge_group", "full-push")


def test_caller_root_migration_resolves_protected_auto_in_protected_tree() -> None:
    module = "statutes/local.yaml"
    companion = "statutes/local.test.yaml"
    protected_module = f"us-fl/{module}"
    protected_companion = f"us-fl/{companion}"
    files = {
        **selection_files([]), VALIDATION_CALLER: CALLER_INPUTS_BASELINE,
        protected_module: selection_module(), protected_companion: "tests: []\n",
    }
    result = run_import_aware_selection(
        {
            VALIDATION_CALLER: CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: statutes"),
            protected_module: None, protected_companion: None,
            module: files[protected_module], companion: files[protected_companion],
        },
        files=files, roots_input="statutes", bind_workflow_inputs=True,
    )
    assert result["targets"] == {"__all__": ("full-caller-inputs", [module], [companion])}, result


def test_protected_auto_scope_excludes_candidate_only_jurisdiction() -> None:
    files = {**selection_files(["us-ca"]), VALIDATION_CALLER: CALLER_INPUTS_BASELINE}
    destination = "statutes/new.yaml"
    new_jurisdiction = "us-fl/statutes/new.yaml"
    result = run_import_aware_selection(
        {
            VALIDATION_CALLER: CALLER_INPUTS_BASELINE.replace("validate-roots: auto", "validate-roots: statutes"),
            destination: selection_module(), new_jurisdiction: selection_module(),
        },
        files=files, roots_input="statutes", bind_workflow_inputs=True,
    )
    assert result["targets"] == {"__all__": (
        "full-caller-inputs", [destination, "us-ca/regulations/independent.yml", "us-ca/statutes/local.yaml"],
        ["us-ca/regulations/independent.test.yml", "us-ca/statutes/local.test.yaml"],
    )}, result


def test_unicode_caller_roots_trigger_full_validation() -> None:
    roots = "us-ca/statutes us-fl/statutes"
    before = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", f"validate-roots: {roots}")
    results = {}
    for space in ("\u00a0", "\u2007", "\u202f"):
        after = before.replace(roots, roots + space)
        parsed = selection_workflow(after)["jobs"]["validate"]["with"]["validate-roots"]
        assert parsed == roots + space
        result, _ = run_caller_input_selection(after, base_caller=before)
        results[f"U+{ord(space):04X}"] = result
    observed = {code: result["workflow-inputs"]["caller_inputs_changed"] for code, result in results.items()}
    assert observed == dict.fromkeys(results, "true"), observed
    for result in results.values():
        assert_full_caller_statutes_selection(result)


def test_tab_inside_quoted_caller_roots_triggers_full_validation() -> None:
    roots = "us-ca/statutes us-fl/statutes"
    before = CALLER_INPUTS_BASELINE.replace("validate-roots: auto", f'validate-roots: "{roots}"')
    after = before.replace(roots, roots + "\t")
    parsed = selection_workflow(after)["jobs"]["validate"]["with"]["validate-roots"]
    assert parsed == roots + "\t"
    result, _ = run_caller_input_selection(after, base_caller=before)
    assert_full_caller_statutes_selection(result)

    # A raw fallback for the quoted tab must not pick up unrelated source edits.
    reordered = after.replace("      validation-workers: 2\n", "") + "      validation-workers: 2 # retained\n"
    unchanged, _ = run_caller_input_selection(reordered, base_caller=after)
    assert unchanged["workflow-inputs"]["caller_inputs_changed"] == "false", unchanged["workflow-inputs"]
    assert unchanged["targets"] == {"__all__": ("changed", [], [])}, unchanged["targets"]


def test_block_scalar_caller_input_with_encoder_floor_only_change() -> None:
    before = CALLER_INPUTS_BASELINE.replace("8" * 40, "a" * 40) + (
        "      encoder-verifier: main\n"
        "      corpus-release-base-url: |-\n"
        "        https://before.invalid\n"
    )
    table = SELECTOR_WORKFLOW_TOOLCHAIN + (
        'encoder_verifier = "main"\n'
        f'encoder_verifier_hold = "{"9" * 40}"\n'
    )
    after = before.replace("axiom-encode-ref: '" + "a" * 40, "axiom-encode-ref: '" + "f" * 40)
    changes = {WORKFLOW_TOOLCHAIN: table.replace("a" * 40, "f" * 40)}
    changed_url, files = run_caller_input_selection(
        after.replace("https://before.invalid", "https://after.invalid"), base_caller=before, table=table, changes=changes,
    )
    unchanged_url, _ = run_caller_input_selection(after, base_caller=before, table=table, changes=changes)
    commented_url, _ = run_caller_input_selection(
        after.replace("url: |-", "url: |- # retained URL"), base_caller=before, table=table, changes=changes,
    )
    for result in (changed_url, unchanged_url, commented_url):
        bound = result["workflow-inputs"]
        assert bound["encoder_floor_only"] == "true", bound
        assert bound["dependency_pins_changed"] == "false", bound
        assert bound["axiom_encode_ref"] == "f" * 40, bound
    assert_full_caller_input_selection(changed_url, files)
    for result in (unchanged_url, commented_url):
        assert result["workflow-inputs"]["caller_inputs_changed"] == "false", result["workflow-inputs"]
        assert result["targets"] == {shard: ("changed", [], []) for shard in ("us-ca", "us-fl")}, result["targets"]


def test_equivalent_block_scalar_keeps_encoder_floor_only_selection() -> None:
    before = CALLER_INPUTS_BASELINE.replace("8" * 40, "a" * 40).replace(
        "validate-roots: auto", "validate-roots: $" "{{ vars.ROOTS }}",
    ) + (
        "      encoder-verifier: main\n"
        "      corpus-release-base-url: |-\n"
        "        https://before.invalid\n"
    )
    table = SELECTOR_WORKFLOW_TOOLCHAIN + (
        'encoder_verifier = "main"\n'
        f'encoder_verifier_hold = "{"9" * 40}"\n'
    )
    bump = before.replace("axiom-encode-ref: '" + "a" * 40, "axiom-encode-ref: '" + "f" * 40)
    for after in (bump, bump + "\n"):
        result, _ = run_caller_input_selection(
            after, base_caller=before, table=table, roots_input="auto",
            changes={WORKFLOW_TOOLCHAIN: table.replace("a" * 40, "f" * 40)},
        )
        bound = result["workflow-inputs"]
        assert bound["encoder_floor_only"] == "true", bound
        assert bound["dependency_pins_changed"] == bound["caller_inputs_changed"] == "false", bound
        assert result["targets"] == {shard: ("changed", [], []) for shard in ("us-ca", "us-fl")}, result["targets"]


def test_dependency_pin_change_keeps_full_toolchain_precedence() -> None:
    cases = (
        (None, {WORKFLOW_TOOLCHAIN: SELECTOR_WORKFLOW_TOOLCHAIN.replace("a" * 40, "f" * 40)}, "false"),
        (CALLER_INPUTS_BASELINE.replace("@" + "a" * 40, "@" + "f" * 40), {}, "false"),
        (CALLER_INPUTS_CHANGED.replace("@" + "a" * 40, "@" + "f" * 40), {}, "true"),
    )
    observed = []
    for caller, changes, _ in cases:
        result, files = run_caller_input_selection(caller, changes=changes)
        assert result["matrix"] == ["us-ca", "us-fl"], result["matrix"]
        for shard in result["matrix"]:
            assert_full_leg(result, shard, files, "full-toolchain-bump")
        assert result["workflow-inputs"]["dependency_pins_changed"] == "true", result["workflow-inputs"]
        observed.append(result["workflow-inputs"].get("caller_inputs_changed"))
    assert observed == [expected for _, _, expected in cases], observed


def test_caller_input_change_promotes_waiver_scope_below_a_corpus_release_change() -> None:
    corpus_change = {".axiom/toolchain.toml": SELECTOR_TOOLCHAIN.replace('"before"', '"after"')}
    # Like a pin change, a changed release identity selects the full bump.
    for caller, caller_inputs_changed in ((None, "false"), (CALLER_INPUTS_CHANGED, "true")):
        result, files = run_caller_input_selection(caller, changes=corpus_change)
        assert result["matrix"] == ["us-ca", "us-fl"], result["matrix"]
        for shard in result["matrix"]:
            assert_full_leg(result, shard, files, "full-toolchain-bump")
        bound = result["workflow-inputs"]
        assert (bound["dependency_pins_changed"], bound["caller_inputs_changed"]) == ("true", caller_inputs_changed)
    waiver_scope, waiver_files = run_caller_input_selection(
        CALLER_INPUTS_CHANGED, verifier_scope_add=("us-fl/statutes/local.yaml",),
    )
    assert_full_caller_input_selection(waiver_scope, waiver_files)


def test_caller_input_change_leaves_manifest_and_proposed_pin_audits_off() -> None:
    result, _ = run_caller_input_selection(CALLER_INPUTS_CHANGED)
    bound = result["workflow-inputs"]
    assert bound.get("caller_inputs_changed") == "true", bound
    assert bound["dependency_pins_changed"] == "false", bound
    steps = {step.get("name"): step for step in selection_workflow(WORKFLOW.read_text())["jobs"]["validate"]["steps"]}
    prepare = steps[BASE_CORPUS_PREPARATION_STEP]
    assert prepare["if"] == (
        "${{ needs.shards.outputs.dependency_pins_changed == 'true' && matrix.shard == needs.shards.outputs.first }}"
    )
    guard = steps["Reject manual RuleSpec changes"]
    assert guard["env"]["DEPENDENCY_PINS_CHANGED"] == "${{ needs.shards.outputs.dependency_pins_changed }}"
    assert guard["env"]["ENCODER_FLOOR_ONLY"] == "${{ needs.shards.outputs.encoder_floor_only }}"
    guard_branch = guard["run"].split(_shell_function(guard["run"], "run_generated_guard"), 1)[1].split(
        "# encoder-floor-ratchet-start", 1
    )[0]
    probe = subprocess.run(["bash", "-c", (
        'set -euo pipefail\nrun_generated_guard() { printf "%s\\n" "$@"; }\n'
        + guard_branch + "\nexit 1\n"
    )], env={
        "DEPENDENCY_PINS_CHANGED": bound["dependency_pins_changed"],
        "ENCODER_FLOOR_ONLY": bound["encoder_floor_only"],
        "CALLER_INPUTS_CHANGED": bound["caller_inputs_changed"],
        "GITHUB_WORKSPACE": "/fixture/workspace",
        "AXIOM_DEPENDENCY_ROOT": "/fixture/dependencies",
        "GITHUB_SHA": "a" * 40,
    }, capture_output=True, text=True, timeout=10)
    assert probe.returncode == 0, probe.stdout + probe.stderr
    assert probe.stdout.splitlines() == [
        "/opt/axiom-verification", "/fixture/workspace", "/fixture/dependencies", "a" * 40,
    ]


def pin_only_binding_and_selection(*, literal: bool) -> None:
    """Replay the review's caller/input/selection probes in one Git fixture."""
    import yaml

    with WorkflowInputFixture(
        table=workflow_toolchain(WORKFLOW_INPUT_PINS),
        caller=literal_pin_caller(WORKFLOW_INPUT_PINS),
    ) as fixture, tempfile.TemporaryDirectory(
        prefix="encoder-guard-pin-only-",
        dir="/private/tmp" if Path("/private/tmp").is_dir() else None,
    ) as directory:
        runner_temp = Path(directory)
        for path in SELECTOR_MODULES + SELECTOR_COMPANIONS:
            fixture.write(path, "fixture: unchanged\n")
        for path in SELECTOR_MODULES:
            fixture.write(".axiom/encoding-manifests/" + path.rsplit(".", 1)[0] + ".json", "{}\n")
        fixture.base = commit(fixture.root, "base with unchanged modules and companions")
        proposed = {**WORKFLOW_INPUT_PINS, "axiom_encode_ref": "e" * 40}
        fixture.write(WORKFLOW_TOOLCHAIN, workflow_toolchain(proposed))
        if literal:
            fixture.write(VALIDATION_CALLER, literal_pin_caller(proposed))
        head = commit(fixture.root, "content-free pin candidate")
        output = runner_temp / "binding-output"
        result = run_workflow_inputs(fixture.root, fixture.base, pins=proposed if literal else None,
                                     head=head, output=output)
        assert result.returncode == 0, result.stderr
        assert output.exists(), "proposed dependency refs were not carried to the validator"
        bound = dict(line.split("=", 1) for line in output.read_text().splitlines())
        assert all(bound[key] == value for key, value in proposed.items()), bound
        workflow = yaml.safe_load(WORKFLOW.read_text())
        select = next(step for step in workflow["jobs"]["validate"]["steps"]
                      if step.get("id") == "validation_targets")
        source = select["run"].replace("${{ github.event_name }}", "pull_request").replace(
            "${{ github.event.pull_request.base.sha }}", fixture.base)
        selected_output = runner_temp / "selection-output"
        selected = subprocess.run(["bash", "-c", source], cwd=fixture.root, env={
            **os.environ, "GITHUB_SHA": head, "RUNNER_TEMP": directory,
            "GITHUB_ENV": str(runner_temp / "env"), "GITHUB_OUTPUT": str(selected_output),
            "PROGRAM_SPEC_ROOT_RE": select["env"]["PROGRAM_SPEC_ROOT_RE"],
            "VALIDATE_ROOTS": "us", "VALIDATE_ROOTS_INPUT": "auto",
            "DEPENDENCY_PINS_CHANGED": bound["dependency_pins_changed"],
        }, capture_output=True, text=True, timeout=30)
        assert selected.returncode == 0, selected.stdout + selected.stderr
        assert "mode=full-toolchain-bump" in selected_output.read_text()
        assert (runner_temp / "rulespec-files.txt").read_text().splitlines() == SELECTOR_MODULES
        assert (runner_temp / "rulespec-test-files.txt").read_text().splitlines() == SELECTOR_COMPANIONS
        # Assert that the verified proposed pins actually reach all dependency
        # checkout and authentication steps, including optional consumers.
        for key in (*WORKFLOW_INPUT_PINS, "axiom_compose_ref"):
            assert workflow["jobs"]["shards"]["outputs"][key] == "${{ steps.dependency_inputs.outputs." + key + " }}"
        for step in workflow["jobs"]["validate"]["steps"]:
            if step.get("name", "").startswith("Checkout ") and "TheAxiomFoundation/" in step.get("with", {}).get("repository", ""):
                assert step["with"]["ref"].startswith("${{ needs.shards.outputs."), step


def test_literal_pin_only_binds_proposed_pin_and_selects_every_target() -> None:
    pin_only_binding_and_selection(literal=True)


def test_table_pin_only_binds_proposed_pin_and_selects_every_target() -> None:
    pin_only_binding_and_selection(literal=False)


def test_proposed_pin_exception_rejects_content_and_helper_changes() -> None:
    for path in ("us/statutes/item.yaml", "us/statutes/item.test.yaml", ".axiom/encoding-manifests/us/statutes/item.json",
                 "programs/us/item.yaml", "scripts/read_pin.py", "README.md"):
        with WorkflowInputFixture(table=workflow_toolchain(WORKFLOW_INPUT_PINS)) as fixture:
            proposed = {**WORKFLOW_INPUT_PINS, "axiom_encode_ref": "e" * 40}
            fixture.write(WORKFLOW_TOOLCHAIN, workflow_toolchain(proposed))
            fixture.write(".axiom/toolchain.toml", SELECTOR_TOOLCHAIN.replace('"before"', '"after"'))
            fixture.write(path, "candidate\n")
            head = commit(fixture.root, "pin and non-configuration candidate")
            result = run_workflow_inputs(fixture.root, fixture.base, pins=proposed, head=head)
            assert result.returncode != 0, path
            assert "axiom_encode_ref" in result.stderr, result.stderr


def test_pin_changes_with_other_files_cannot_skip_proposed_pin_audit() -> None:
    pins = {**WORKFLOW_INPUT_PINS, "shared_workflow_ref": "8" * 40}
    caller = literal_pin_caller(WORKFLOW_INPUT_PINS).replace("@" + "a" * 40, "@" + pins["shared_workflow_ref"])
    for pin_source in ("table", "caller"):
        for path in ("README.md", "scripts/read_pin.py", ".github/workflows/unrelated.yml"):
            with WorkflowInputFixture(table=workflow_toolchain(pins), caller=caller) as fixture:
                if pin_source == "table":
                    fixture.write(WORKFLOW_TOOLCHAIN, workflow_toolchain({**pins, "axiom_encode_ref": "9" * 40}))
                else:
                    fixture.write(VALIDATION_CALLER, caller.replace(pins["shared_workflow_ref"], "9" * 40))
                fixture.write(path, "candidate\n")
                head = commit(fixture.root, "pin update with unrelated file")
                # Supplying the old inputs must not make a real pin change look
                # like a docs/helper update and evade proposed-pin revalidation.
                result = run_workflow_inputs(fixture.root, fixture.base, pins=WORKFLOW_INPUT_PINS, head=head)
                assert result.returncode != 0, (pin_source, path)
                assert "dependency pin changes require a configuration-only change" in result.stderr, result.stderr


def authorization_source() -> str:
    workflow = WORKFLOW.read_text()
    start = workflow.index("# reviewed-migration-authorization-start")
    end = workflow.index("# reviewed-migration-authorization-end")
    block = textwrap.dedent(workflow[start:end].split("\n", 1)[1])
    marker = next(marker for marker in (
        "python -I - <<'PY' >> \"$GITHUB_OUTPUT\"\n",
        "python - <<'PY' >> \"$GITHUB_OUTPUT\"\n",
    ) if block.startswith(marker))
    assert block.startswith(marker)
    assert block.endswith("          PY\n") or block.endswith("PY\n")
    source = block[len(marker) :]
    source = source.rsplit("\nPY", 1)[0]
    return textwrap.dedent(source)


def waiver_ratchet_source() -> str:
    workflow = WORKFLOW.read_text()
    start = workflow.index("# waiver-ratchet-python-start")
    end = workflow.index("# waiver-ratchet-python-end")
    block = textwrap.dedent(workflow[start:end].split("\n", 1)[1])
    marker = "<<'PY'\n"
    assert marker in block
    source = block.split(marker, 1)[1]
    source = source.rsplit("\nPY", 1)[0]
    return textwrap.dedent(source)


def run_waiver_growth_ratchet(
    base_ledger: bytes, head_ledger: bytes, *, pending_staging: bool = False,
) -> subprocess.CompletedProcess[str]:
    """Exercise the ordinary growth loop, without a release or verifier move."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        paths = [root / name for name in (
            "base.yaml", "head.yaml", "base.toml", "head.toml", "changed", "audit"
        )]
        for ledger, pin, raw in zip(paths[:2], paths[2:4], (base_ledger, head_ledger)):
            ledger.write_bytes(raw)
            pin.write_text(
                "[toolchain]\n"
                f'validation_waiver_set_sha256 = "{hashlib.sha256(raw).hexdigest()}"\n'
            )
        changed = "known-validation-gaps.yaml\n.axiom/toolchain.toml\n"
        if not pending_staging:
            # A wider change cannot stage pending records, even with a
            # digest-only companion whose bytes and digest are exact.
            changed += "us/statutes/1.yaml\n"
        paths[4].write_text(changed)
        return subprocess.run(
            [sys.executable, "-I", "-c", waiver_ratchet_source(), *map(str, paths)],
            capture_output=True, text=True,
        )


def test_waiver_ratchet_rejects_invalid_ledger_schema() -> None:
    valid = b"validate_failures: {}\n"
    malformed = {
        "duplicate root": b"validate_failures: {}\nvalidate_failures: {}\n",
        "duplicate module": (
            b"validate_failures:\n  us/one.yaml: {active: {owner: old}}\n"
            b"  us/one.yaml: {active: {owner: new}}\n"
        ),
        "duplicate state": (
            b"validate_failures:\n  us/one.yaml:\n"
            b"    active: {owner: old}\n    active: {owner: new}\n"
        ),
        "duplicate metadata": (
            b"validate_failures:\n  us/one.yaml:\n"
            b"    active: {owner: old, owner: new}\n"
        ),
        "extra root key": valid + b"other: {}\n",
        "missing root key": b"{}\n",
        "non-mapping root": b"[]\n",
        "non-mapping validate_failures": b"validate_failures: []\n",
        "empty document": b"# no ledger\n",
    }
    failures = []
    for label, ledger in malformed.items():
        for side, ledgers in (("base", (ledger, valid)), ("head", (valid, ledger))):
            result = run_waiver_growth_ratchet(*ledgers)
            if result.returncode == 0 or "ValidationWaiverRatchetSchema:" not in result.stderr:
                failures.append(f"{label} ({side}): {result.stderr.strip() or 'accepted'}")
    assert not failures, "\n".join(failures)


def test_waiver_ratchet_metadata_comparisons_are_type_strict() -> None:
    import yaml

    def ledger(state: str, rank: object) -> bytes:
        return yaml.safe_dump({"validate_failures": {
            "us/one.yaml": {state: {"nested": [rank]}}
        }}).encode()

    # Python equality conflates these three values. Test every pair in both
    # unchanged-record and pending-consumption comparisons, including identity.
    failures = []
    for state in ("active", "pending"):
        for i, old in enumerate((1, 1.0, True)):
            for j, new in enumerate((1, 1.0, True)):
                result = run_waiver_growth_ratchet(ledger(state, old), ledger("active", new))
                if (result.returncode == 0) != (i == j) or (
                    i != j and "ValidationWaiverRatchetGrowth:" not in result.stderr
                ):
                    failures.append(
                        f"{state} {type(old).__name__} -> active {type(new).__name__}: "
                        + (result.stderr.strip() or "accepted")
                    )
    assert not failures, "\n".join(failures)


def test_waiver_ratchet_growth_entry_shape_property() -> None:
    import yaml

    active, pending, other = {"owner": "old"}, {"owner": "staged"}, {"owner": "new"}
    shapes = {
        "retired": None,
        "empty": {},
        "scalar": "not a mapping",
        "null": {"active": None},
        "old": {"active": active},
        "consumed": {"active": pending},
        "pending": {"pending": pending},
        "new pending": {"pending": other},
        "both": {"active": active, "pending": pending},
        "staged": {"active": active, "pending": other},
        "kept pending": {"active": pending, "pending": pending},
        "changed pending": {"active": pending, "pending": other},
    }

    def ledger(shape: str) -> bytes:
        entries = {"us/kept.yaml": {"active": active}}
        if shape != "retired":
            entries["us/one.yaml"] = shapes[shape]
        return yaml.safe_dump({"validate_failures": entries}).encode()

    # Exhaustive cross-product of head shapes, base entry state, and whether
    # pending staging is sanctioned. The expectation is an explicit truth
    # table rather than another implementation of the loop. The real restate
    # branch is covered by test_ratchet_accepts_a_mechanical_verifier_restate
    # in test_encoder_main_verifier_workflow.py.
    ordinary = {
        "retired": {"retired"},
        "old": {"retired", "old"},
        "pending": {"retired", "pending", "consumed"},
        "both": {"retired", "old", "pending", "both", "consumed"},
    }
    sanctioned_pending = {
        "retired": {"pending", "new pending"},
        "old": {"pending", "new pending", "both", "staged"},
        "pending": {"new pending"},
        "both": {"new pending", "staged"},
    }
    failures = []
    for base, accepted in ordinary.items():
        for head in shapes:
            for pending_staging in (False, True):
                allowed = accepted | (sanctioned_pending[base] if pending_staging else set())
                result = run_waiver_growth_ratchet(
                    ledger(base), ledger(head), pending_staging=pending_staging,
                )
                if (result.returncode == 0) != (head in allowed) or (
                    head not in allowed and "ValidationWaiverRatchetGrowth:" not in result.stderr
                ):
                    failures.append(
                        f"{base} -> {head} (staging={pending_staging}): "
                        + (result.stderr.strip() or "accepted")
                    )
    assert not failures, "\n".join(failures)


def test_pending_waiver_requires_exact_digest_only_toolchain_companion() -> None:
    metadata = (
        'fingerprint: "sha256:' + "a" * 64 + '"\n'
        '      owner: "@owner"\n'
        '      issue: "https://github.com/TheAxiomFoundation/repo/issues/1"\n'
        '      expires: "2026-10-01"\n'
    )
    base_waiver = (
        "validate_failures:\n"
        "  us/statutes/1.yaml:\n"
        "    active:\n      "
        + metadata
    ).encode()
    pending_metadata = metadata.replace("a" * 64, "b" * 64)
    head_waiver = base_waiver + b"    pending:\n      " + pending_metadata.encode()
    base_digest = hashlib.sha256(base_waiver).hexdigest()
    head_digest = hashlib.sha256(head_waiver).hexdigest()
    base_toolchain = (
        "[toolchain]\n"
        'axiom_corpus_release = "unchanged"\n'
        f'axiom_corpus_release_content_sha256 = "{"c" * 64}"\n'
        f'validation_waiver_set_sha256 = "{base_digest}"\n'
    ).encode()
    head_toolchain = base_toolchain.replace(base_digest.encode(), head_digest.encode())

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        paths = {
            "base_waiver": root / "base.yaml",
            "head_waiver": root / "head.yaml",
            "base_toolchain": root / "base.toml",
            "head_toolchain": root / "head.toml",
            "changed": root / "changed.txt",
            "audit_changed": root / "audit-changed.txt",
        }
        paths["base_waiver"].write_bytes(base_waiver)
        paths["head_waiver"].write_bytes(head_waiver)
        paths["base_toolchain"].write_bytes(base_toolchain)
        paths["head_toolchain"].write_bytes(head_toolchain)
        paths["changed"].write_text(
            "known-validation-gaps.yaml\n.axiom/toolchain.toml\n"
        )

        def run() -> subprocess.CompletedProcess[str]:
            return subprocess.run(
                [
                    sys.executable,
                    "-c",
                    waiver_ratchet_source(),
                    *(str(path) for path in paths.values()),
                ],
                capture_output=True,
                text=True,
            )

        result = run()
        assert result.returncode == 0, result.stderr
        assert paths["audit_changed"].read_text() == "known-validation-gaps.yaml\n"

        # Staging requires an exact byte-for-byte digest-only companion,
        # including unrelated TOML that would leave the parsed pins unchanged.
        for unrelated_edit in (
            head_toolchain.replace(b'"unchanged"', b'"changed"'),
            head_toolchain + b'axiom_encode_ref = "unrelated"\n',
            head_toolchain + b"[other]\nsetting = true\n",
            head_toolchain + b"# unrelated comment\n",
            head_toolchain.replace(b"[toolchain]\n", b"[toolchain]\n\n"),
        ):
            paths["head_toolchain"].write_bytes(unrelated_edit)
            result = run()
            assert result.returncode != 0, result.stdout
            assert "ValidationWaiverPinCompanionScope" in result.stderr

        paths["head_toolchain"].write_bytes(
            head_toolchain.replace(head_digest.encode(), b"0" * 64)
        )
        result = run()
        assert result.returncode != 0, result.stdout
        assert "ValidationWaiverPinCompanionMismatch" in result.stderr
        paths["head_toolchain"].write_bytes(head_toolchain)

        paths["changed"].write_text("known-validation-gaps.yaml\n")
        assert run().returncode != 0

        for extra_path in ("us/statutes/1.yaml", ".github/workflows/repository-checks.yml"):
            paths["changed"].write_text(
                "known-validation-gaps.yaml\n.axiom/toolchain.toml\n"
                + extra_path
                + "\n"
            )
            result = run()
            assert result.returncode != 0, result.stdout
            assert "ValidationWaiverRatchetGrowth" in result.stderr

        # A newly introduced module can be preapproved, but still only through
        # the same exact two-file transition.
        new_base_waiver = b"validate_failures: {}\n"
        new_head_waiver = (
            b"validate_failures:\n  us/statutes/1.yaml:\n    pending:\n      "
            + pending_metadata.encode()
        )
        new_base_digest = hashlib.sha256(new_base_waiver).hexdigest()
        new_head_digest = hashlib.sha256(new_head_waiver).hexdigest()
        new_base_toolchain = base_toolchain.replace(
            base_digest.encode(), new_base_digest.encode()
        )
        new_head_toolchain = new_base_toolchain.replace(
            new_base_digest.encode(), new_head_digest.encode()
        )
        paths["base_waiver"].write_bytes(new_base_waiver)
        paths["head_waiver"].write_bytes(new_head_waiver)
        paths["base_toolchain"].write_bytes(new_base_toolchain)
        paths["head_toolchain"].write_bytes(new_head_toolchain)
        paths["changed"].write_text(
            "known-validation-gaps.yaml\n.axiom/toolchain.toml\n"
        )
        assert run().returncode == 0

        # Bootstrap mode authenticates the exact head candidate as its own
        # protected comparison baseline; the ratchet must accept that identity.
        paths["base_waiver"].write_bytes(new_head_waiver)
        paths["base_toolchain"].write_bytes(new_head_toolchain)
        assert run().returncode == 0


def test_release_pin_companion_requires_strict_retirement() -> None:
    import yaml

    entry = {"active": {"fingerprint": "sha256:" + "a" * 64}}
    base_entries = {"us/one.yaml": entry, "us/two.yaml": entry}
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        paths = [root / name for name in (
            "base.yaml", "head.yaml", "base.toml", "head.toml", "changed", "audit"
        )]
        changed = "known-validation-gaps.yaml\n.axiom/toolchain.toml\nus/one.yaml\n"
        paths[4].write_text(changed)

        def run(entries=None, *, release="new-release", digest="b" * 64,
                extra="", corrupt_pin=False):
            if entries is None:
                entries = {"us/two.yaml": entry}
            for path, records in zip(paths[:2], (base_entries, entries)):
                path.write_text(yaml.safe_dump({"validate_failures": records}))
            for index, name, sha in ((0, "old-release", "a" * 64), (1, release, digest)):
                pin = hashlib.sha256(paths[index].read_bytes()).hexdigest()
                if index == 1 and corrupt_pin:
                    pin = "0" * 64
                paths[index + 2].write_text(
                    '[toolchain]\n'
                    f'axiom_corpus_release = "{name}"\n'
                    f'axiom_corpus_release_content_sha256 = "{sha}"\n'
                    f'validation_waiver_set_sha256 = "{pin}"\n'
                    + (extra if index == 1 else "")
                )
            return subprocess.run(
                [sys.executable, "-c", waiver_ratchet_source(), *map(str, paths)],
                capture_output=True, text=True,
            )

        result = run()
        assert result.returncode == 0, result.stderr
        assert paths[5].read_text() == changed
        # Even a two-file retirement must retain the release pin in the audit.
        paths[4].write_text("known-validation-gaps.yaml\n.axiom/toolchain.toml\n")
        assert run().returncode == 0
        assert paths[5].read_text() == paths[4].read_text()
        assert run({}).returncode == 0
        assert run(base_entries).returncode != 0  # No retirement.
        assert run({"us/new.yaml": entry}).returncode != 0
        assert run({"us/two.yaml": {"pending": entry["active"]}}).returncode != 0
        assert run({"us/two.yaml": {**entry, "pending": entry["active"]}}).returncode != 0
        assert run({"us/two.yaml": {"active": {"fingerprint": "changed"}}}).returncode != 0
        assert run(extra='axiom_encode_ref = "changed"\n').returncode != 0
        assert run(extra='[other]\nsetting = true\n').returncode != 0
        assert run(corrupt_pin=True).returncode != 0
        assert run(release="../unsigned").returncode != 0
        assert run(digest="invalid").returncode != 0


def waiver_record(fingerprint: str, *, expires: str = "2026-11-01") -> dict:
    return {
        "fingerprint": "sha256:" + fingerprint * 64,
        "owner": "@owner",
        "issue": "https://github.com/TheAxiomFoundation/rulespec-us/issues/1",
        "expires": expires,
    }


def run_release_repin(
    base_entries: dict,
    head_entries: dict,
    *,
    changed: str = "known-validation-gaps.yaml\n.axiom/toolchain.toml\n",
    release: str = "new-release",
    release_sha: str = "b" * 64,
    extra: str = "",
    head_ledger_suffix: str = "",
) -> tuple[subprocess.CompletedProcess[str], str]:
    """Run the extracted ratchet over a corpus re-pin; return (result, audit)."""
    import yaml

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        base_ledger, head_ledger, base_toml, head_toml, changed_path, audit = (
            root / name
            for name in (
                "base.yaml", "head.yaml", "base.toml", "head.toml", "changed", "audit"
            )
        )
        base_ledger.write_text(yaml.safe_dump({"validate_failures": base_entries}))
        head_ledger.write_text(
            yaml.safe_dump({"validate_failures": head_entries}) + head_ledger_suffix
        )
        for ledger, toml, name, sha, suffix in (
            (base_ledger, base_toml, "old-release", "a" * 64, ""),
            (head_ledger, head_toml, release, release_sha, extra),
        ):
            toml.write_text(
                "[toolchain]\n"
                f'axiom_corpus_release = "{name}"\n'
                f'axiom_corpus_release_content_sha256 = "{sha}"\n'
                'validation_waiver_set_sha256 = '
                f'"{hashlib.sha256(ledger.read_bytes()).hexdigest()}"\n'
                + suffix
            )
        changed_path.write_text(changed)
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                waiver_ratchet_source(),
                *map(
                    str,
                    (base_ledger, head_ledger, base_toml, head_toml, changed_path, audit),
                ),
            ],
            capture_output=True,
            text=True,
        )
        return result, audit.read_text() if audit.exists() else ""


def test_release_pin_companion_accepts_exact_staged_consumption() -> None:
    old, new, other = waiver_record("a"), waiver_record("b"), waiver_record("c")
    kept = {"active": other}
    staged = {"active": old, "pending": new}
    pending_only = {"pending": new}
    base = {"us/kept.yaml": kept, "us/staged.yaml": staged, "us/fixed.yaml": kept}
    changed = "known-validation-gaps.yaml\n.axiom/toolchain.toml\n"

    def accepted(head: dict, base_entries: dict = base, **kwargs) -> None:
        result, audit = run_release_repin(base_entries, head, **kwargs)
        assert result.returncode == 0, result.stderr
        # The re-pin never narrows the audit to the ledger alone.
        assert audit == kwargs.get("changed", changed)

    def rejected(head: dict, base_entries: dict = base, **kwargs) -> str:
        result, _ = run_release_repin(base_entries, head, **kwargs)
        assert result.returncode != 0, result.stdout
        return result.stderr

    consumed = {"us/kept.yaml": kept, "us/staged.yaml": {"active": new}}

    # Positive: {active, pending} -> {active: base.pending} with the re-pin.
    accepted({**consumed, "us/fixed.yaml": kept})
    # Positive: consumption and strict retirement travel together.
    accepted(consumed)
    # Positive: strict retirement alone (the #111 path) still passes.
    accepted({"us/kept.yaml": kept, "us/staged.yaml": staged})
    # Positive: pending-only {pending} -> {active: base.pending}.
    accepted(
        {"us/new-failure.yaml": {"active": new}, "us/kept.yaml": kept},
        {"us/new-failure.yaml": pending_only, "us/kept.yaml": kept},
    )
    # Positive: several staged approvals may be consumed by one re-pin.
    accepted(
        {"us/one.yaml": {"active": new}, "us/two.yaml": {"active": other}},
        {
            "us/one.yaml": {"active": old, "pending": new},
            "us/two.yaml": {"active": old, "pending": other},
        },
    )
    # Positive: the audit keeps every changed path of a wider re-pin PR.
    accepted(consumed, changed=changed + "us/kept.yaml\n")

    # Negative: an active fingerprint change with no staged base pending.
    assert "us/kept.yaml" in rejected(
        {**consumed, "us/kept.yaml": {"active": new}}
    )
    # Negative: a new pending record, on its own or next to a consumption.
    rejected({**consumed, "us/kept.yaml": {"active": other, "pending": new}})
    rejected(
        {**base, "us/kept.yaml": {"active": other, "pending": new}},
    )
    # Negative: any other toolchain key changes with the re-pin.
    assert "toolchain key" in rejected(consumed, extra='axiom_encode_ref = "x"\n')
    rejected(consumed, extra="[other]\nsetting = true\n")
    # Negative: a new ledger entry, even a pending-only one.
    assert "new entry" in rejected({**consumed, "us/new.yaml": {"active": new}})
    rejected({**consumed, "us/new.yaml": pending_only})
    # Negative: consumption that does not match the base pending exactly.
    rejected({**consumed, "us/staged.yaml": {"active": other}})
    rejected(
        {**consumed, "us/staged.yaml": {"active": {**new, "expires": "2026-12-01"}}}
    )
    rejected({**consumed, "us/staged.yaml": {"active": {**new, "owner": "@other"}}})
    rejected(
        {
            **consumed,
            "us/staged.yaml": {
                "active": {
                    **new,
                    "issue": "https://github.com/TheAxiomFoundation/rulespec-us/issues/2",
                }
            },
        }
    )
    rejected(
        {
            **consumed,
            "us/staged.yaml": {
                "active": {key: value for key, value in new.items() if key != "owner"}
            },
        }
    )
    rejected(
        {**consumed, "us/staged.yaml": {"active": {**new, "extra": "field"}}}
    )
    # Type-strict: an int may not stand in for a float in a staged record.
    rejected(
        {"us/staged.yaml": {"active": {**new, "rank": 1}}},
        {"us/staged.yaml": {"active": old, "pending": {**new, "rank": 1.0}}},
    )
    # Negative: consumption must drop pending, not keep it beside active.
    rejected({**consumed, "us/staged.yaml": {"active": new, "pending": new}})
    # Negative: dropping pending while keeping the old active is not consumption.
    rejected({**consumed, "us/staged.yaml": {"active": old}})
    # Negative: a pending record from one module cannot activate another.
    rejected(
        {"us/one.yaml": {"active": new}, "us/two.yaml": {"active": old, "pending": new}},
        {"us/one.yaml": {"active": old}, "us/two.yaml": {"active": old, "pending": new}},
    )
    # Negative: a re-pin whose rewritten ledger records no transition at all.
    assert "at least one" in rejected(base, head_ledger_suffix="# comment\n")
    # Negative: a non-digest toolchain rewrite must actually move the release,
    # and the new release must stay well-formed.
    rejected(consumed, release="old-release", release_sha="a" * 64, extra="# x\n")
    rejected(consumed, release="../unsigned")
    rejected(consumed, release_sha="invalid")


def guard_base_ref_source() -> str:
    workflow = WORKFLOW.read_text()
    start = workflow.index("      - name: Reject manual RuleSpec changes")
    end = workflow.index("      - name: Validate RuleSpec YAML", start)
    step = workflow[start:end]
    block_start = step.index("# generated-guard-base-ref-start")
    block_end = step.index("# generated-guard-base-ref-end")
    return textwrap.dedent(step[block_start:block_end].split("\n", 1)[1])


def rollback_rewind_source() -> str:
    """Extract the reusable workflow's actual proof, never a test reimplementation."""
    workflow = WORKFLOW.read_text()
    block = workflow.split("# rollback-rewind-start\n", 1)[1].split(
        "# rollback-rewind-end", 1
    )[0]
    source = textwrap.dedent(block).split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    return textwrap.dedent(source)


def rollback_metadata_source() -> str:
    """Extract the authenticated standard-library-only lookup step."""
    workflow = WORKFLOW.read_text()
    block = workflow.split("# rollback-metadata-start\n", 1)[1].split(
        "# rollback-metadata-end", 1
    )[0]
    source = textwrap.dedent(block).split("<<'PY'\n", 1)[1].rsplit("\nPY", 1)[0]
    return textwrap.dedent(source)


class RollbackRewindFixture:
    """Synthetic modules stay in scratch Git repositories, never RuleSpec repos."""

    module = "us/statutes/26/1.yaml"
    manifest = ".axiom/encoding-manifests/us/statutes/26/1.json"
    ledger = "known-validation-gaps.yaml"
    toolchain = ".axiom/toolchain.toml"

    def __init__(self, *, count: int = 1, expires: str = "2026-11-01"):
        self.temporary = tempfile.TemporaryDirectory()
        self.directory = Path(self.temporary.name)
        self.root = self.directory / "repo"
        self.root.mkdir()
        self.bin = self.directory / "bin"
        self.bin.mkdir()
        self.api_calls = self.directory / "api-calls.jsonl"
        self.api_response = self.directory / "api-response.json"
        self.api_error = False
        git(self.root, "init", "-q", "-b", "main")
        git(self.root, "config", "user.email", "rewind-test@example.invalid")
        git(self.root, "config", "user.name", "Rewind Test")
        git(self.root, "config", "commit.gpgsign", "false")
        git(self.root, "config", "core.filemode", "true")
        self.write("README.md", "initial protected state\n")
        self.seed = commit(self.root, "initial repository")
        self.entries = {
            f"us/statutes/26/{number}.yaml": {
                "active": waiver_record("a", expires=expires)
            }
            for number in range(1, count + 1)
        }
        self.write_ledger(self.entries)
        for path in self.entries:
            self.write(path, "module: synthetic scratch fixture\nvalue: old\n")
        self.write_manifest("key-one", 1)
        # Existing protected paths make their negative cases M, rather than
        # accidentally testing only the independently forbidden A status.
        for path in (
            ".github/workflows/repository-checks.yml", ".axiom/workflow-toolchain.toml",
            "CODEOWNERS", ".github/CODEOWNERS", ".axiom/retired-schema-freeze.json",
        ):
            self.write(path, "protected original bytes\n")
        self.x = commit(self.root, "landed PR baseline")
        self.base = self.x
        self.retirements: list[str] = []
        self.head = self.x
        self.api_response.write_text(json.dumps([{
            "merge_commit_sha": self.x,
            "merged_at": "2026-10-01T00:00:00Z",
            "base": {"ref": "main", "repo": {"full_name": "example/rulespec"}},
        }]))

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.temporary.cleanup()

    def write(self, path: str, value: str) -> None:
        destination = self.root / path
        destination.parent.mkdir(parents=True, exist_ok=True)
        destination.write_text(value)

    def write_manifest(self, key: str, version: int) -> None:
        self.write(self.manifest, json.dumps({
            "module_path": self.module, "signature": {"key_id": key}, "version": version,
        }) + "\n")

    def write_ledger(self, entries: dict) -> None:
        ledger = json.dumps({"validate_failures": entries}, indent=2) + "\n"
        self.write(self.ledger, ledger)
        self.write(self.toolchain, "[toolchain]\n"
                   'axiom_corpus_release = "unchanged"\n'
                   f'axiom_corpus_release_content_sha256 = "{"c" * 64}"\n'
                   f'validation_waiver_set_sha256 = "{hashlib.sha256(ledger.encode()).hexdigest()}"\n')

    def retire(self, *, number: int = 1, extra=None, ledger_only: bool = False) -> str:
        self.entries.pop(f"us/statutes/26/{number}.yaml", None)
        self.write_ledger(self.entries)
        if not ledger_only:
            self.write(f"us/statutes/26/{number}.yaml", "module: synthetic scratch fixture\nvalue: new\n")
            self.write_manifest("key-one", len(self.retirements) + 2)
        if extra is not None:
            extra(self)
        self.base = commit(self.root, "landed retiring PR")
        self.retirements.append(self.base)
        return self.base

    def revert(self) -> str:
        for revision in reversed(self.retirements):
            git(self.root, "revert", "--no-edit", revision)
        self.head = git(self.root, "rev-parse", "HEAD")
        assert git(self.root, "rev-parse", "HEAD^{tree}") == git(
            self.root, "rev-parse", f"{self.x}^{{tree}}"
        )
        return self.head

    def run(self, *, event: str = "pull_request", base_ref: str = "main",
            head: str | None = None, ref: str = "refs/heads/main",
            token: str = "fixture-api-token", verified_base: str | None = None,
            verified_default: str | None = None,
            disable_site_packages: bool = False) -> tuple[str, str]:
        output = self.directory / "output"
        summary = self.directory / "summary"
        output.write_text("")
        summary.write_text("")
        env = dict(os.environ)
        # Isolated Python still inherits environment variables: explicitly make
        # ambient Git controls incapable of changing these fixture histories.
        for key in tuple(env):
            if key.startswith("GIT_"):
                del env[key]
        env.update({
            "PATH": str(self.bin) + os.pathsep + env.get("PATH", ""),
            "GITHUB_OUTPUT": str(output), "GITHUB_STEP_SUMMARY": str(summary),
            "GITHUB_WORKSPACE": str(self.root), "RUNNER_TEMP": str(self.directory),
            "ROLLBACK_EVENT_NAME": event, "ROLLBACK_BASE_SHA": self.base,
            "ROLLBACK_HEAD_SHA": head if head is not None else self.head,
            "ROLLBACK_BASE_REF": base_ref,
            "ROLLBACK_REF": ref, "ROLLBACK_REPOSITORY": "example/rulespec",
            "GH_TOKEN": token,
            "REWIND_API_RESPONSE": str(self.api_response),
            "REWIND_API_CALLS": str(self.api_calls),
            "REWIND_API_ERROR": str(self.api_error).lower(),
        })
        env.pop("ROLLBACK_VERIFIED_BASE", None)
        env.pop("ROLLBACK_VERIFIED_DEFAULT_BRANCH", None)
        if verified_base is None:
            # Execute the real authenticated lookup with only its HTTP transport
            # replaced. The stub logs endpoints, never authentication material.
            transport = textwrap.dedent("""\
                import io
                import json
                import os
                import urllib.request
                def fixture_urlopen(request, *, timeout):
                    endpoint = request.full_url.removeprefix("https://api.github.com/")
                    repository = endpoint == "repos/example/rulespec"
                    pulls = endpoint.startswith("repos/example/rulespec/commits/") and endpoint.endswith("/pulls?per_page=100")
                    assert repository or pulls, endpoint
                    assert request.get_header("Authorization") == "Bearer " + os.environ["GH_TOKEN"]
                    assert timeout == 30
                    with open(os.environ["REWIND_API_CALLS"], "a") as log:
                        log.write(json.dumps(endpoint) + "\\n")
                    if os.environ["REWIND_API_ERROR"] == "true":
                        raise OSError("API permission unavailable")
                    if repository:
                        return io.BytesIO(json.dumps({"default_branch": "main"}).encode())
                    return open(os.environ["REWIND_API_RESPONSE"], "rb")
                urllib.request.urlopen = fixture_urlopen
                """)
            lookup = subprocess.run(
                [sys.executable, "-I", "-S", "-c", transport + rollback_metadata_source()],
                cwd=self.root, env=env, capture_output=True, text=True,
            )
            assert lookup.returncode == 0, lookup.stdout + lookup.stderr
            metadata = dict(line.split("=", 1) for line in output.read_text().splitlines())
            verified_base = metadata["admitted_base"]
            verified_default = metadata["default_branch"]
            output.write_text("")
        env.pop("GH_TOKEN", None)
        if verified_base is not None:
            env["ROLLBACK_VERIFIED_BASE"] = verified_base
        if verified_default is not None:
            env["ROLLBACK_VERIFIED_DEFAULT_BRANCH"] = verified_default
        isolation = ["-I", "-S"] if disable_site_packages else ["-I"]
        result = subprocess.run([sys.executable, *isolation, "-c", rollback_rewind_source()],
                                cwd=self.root, env=env, capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        outputs = dict(line.split("=", 1) for line in output.read_text().splitlines())
        assert "effective_base" in outputs, (result.stdout, result.stderr, outputs)
        lines = summary.read_text().splitlines()
        assert len(lines) == 1 and lines[0], lines
        assert "fixture-api-token" not in result.stdout + result.stderr + summary.read_text()
        return outputs["effective_base"], summary.read_text()

    def ratchet(self, base: str) -> subprocess.CompletedProcess[str]:
        paths = [self.directory / name for name in (
            "base-ledger.yaml", "head-ledger.yaml", "base-toolchain.toml",
            "head-toolchain.toml", "changed-paths", "audit-changed-paths",
        )]
        for revision, ledger, toolchain in ((base, paths[0], paths[2]), (self.head, paths[1], paths[3])):
            for path, source in ((ledger, self.ledger), (toolchain, self.toolchain)):
                path.write_bytes(subprocess.run(
                    ["git", "show", f"{revision}:{source}"], cwd=self.root,
                    check=True, capture_output=True,
                ).stdout)
        # Selection and the audit's changed paths always use original B.
        paths[4].write_text(git(self.root, "diff", "--name-only", self.base, self.head) + "\n")
        return subprocess.run([sys.executable, "-I", "-c", waiver_ratchet_source(), *map(str, paths)],
                              capture_output=True, text=True)

    def assert_refused(self, **kwargs) -> None:
        effective, summary = self.run(**kwargs)
        assert effective == self.base, summary
        assert "no rewind:" in summary, summary
        result = self.ratchet(effective)
        assert result.returncode != 0, result.stdout + result.stderr


def test_rollback_rewind_accepts_exact_suffixes_and_all_supported_events() -> None:
    # I1/I5: only exact first-parent PR landing trees permit restored growth.
    for event, count in (("pull_request", 1), ("pull_request", 3), ("push", 1),
                         ("schedule", 1), ("workflow_dispatch", 1)):
        with RollbackRewindFixture(count=count) as fixture:
            for number in range(1, count + 1):
                fixture.retire(number=number)
            fixture.revert()
            effective, summary = fixture.run(event=event)
            assert effective == fixture.x, (event, summary)
            assert f"X={fixture.x}" in summary and f"k={count}" in summary
            assert fixture.api_calls.exists()
            ratchet = fixture.ratchet(effective)
            assert ratchet.returncode == 0, ratchet.stdout + ratchet.stderr
            assert fixture.ratchet(fixture.base).returncode != 0


def test_rollback_rewind_rejects_selective_and_inexact_restorations() -> None:
    for mutation in ("selective", "extra-byte", "missing-hunk", "mode", "missing-file"):
        with RollbackRewindFixture() as fixture:
            fixture.retire()
            if mutation == "selective":
                git(fixture.root, "restore", "--source", fixture.x, "--", fixture.ledger, fixture.toolchain)
            else:
                fixture.revert()
                if mutation == "extra-byte":
                    fixture.write(fixture.module, (fixture.root / fixture.module).read_text() + "x")
                elif mutation == "missing-hunk":
                    fixture.write(fixture.module, "module: synthetic scratch fixture\nvalue: new\n")
                elif mutation == "mode":
                    (fixture.root / fixture.module).chmod(0o755)
                else:
                    (fixture.root / fixture.manifest).unlink()
            fixture.head = commit(fixture.root, f"inexact restoration {mutation}")
            fixture.assert_refused()


def test_rollback_rewind_rejects_unlanded_and_non_first_parent_states() -> None:
    for kind in ("non-first-parent", "another-branch", "intermediate-rebase"):
        with RollbackRewindFixture() as fixture:
            fixture.retire()
            fixture.revert()
            if kind == "intermediate-rebase":
                fixture.api_response.write_text("[]")
            else:
                # The same matching X survives on a side branch, but is absent
                # from B's first-parent history. A merge's second parent must
                # never supply the historical comparison state.
                args = ["commit-tree", git(fixture.root, "rev-parse", f"{fixture.base}^{{tree}}"),
                        "-p", fixture.seed]
                if kind == "non-first-parent":
                    args += ["-p", fixture.x]
                fixture.base = subprocess.run(["git", *args], cwd=fixture.root, check=True,
                                              input="protected main history\n", capture_output=True,
                                              text=True).stdout.strip()
                fixture.head = subprocess.run(
                    ["git", "commit-tree", git(fixture.root, "rev-parse", f"{fixture.x}^{{tree}}"),
                     "-p", fixture.base], cwd=fixture.root, check=True,
                    input="restoration\n", capture_output=True, text=True,
                ).stdout.strip()
                git(fixture.root, "reset", "--hard", fixture.head)
            fixture.assert_refused()


def test_rollback_rewind_enforces_literal_twenty_commit_window() -> None:
    for distance in (20, 21):
        with RollbackRewindFixture() as fixture:
            fixture.retire()
            for number in range(2, distance + 1):
                fixture.write(fixture.module, f"module: synthetic scratch fixture\nvalue: {number}\n")
                fixture.base = commit(fixture.root, f"later landed PR {number}")
                fixture.retirements.append(fixture.base)
            fixture.revert()
            if distance == 21:
                fixture.assert_refused()
            else:
                effective, summary = fixture.run()
                assert effective == fixture.x, summary
                assert "k=20" in summary
                assert fixture.ratchet(effective).returncode == 0
                assert fixture.ratchet(fixture.base).returncode != 0


def test_rollback_rewind_preserves_protected_configuration_and_inventories() -> None:
    # I4: configuration, dependency pins, ownership and freeze inventories never
    # become rewindable merely because their candidate bytes match old main.
    for path in (".github/workflows/repository-checks.yml", ".axiom/workflow-toolchain.toml",
                 "CODEOWNERS", ".github/CODEOWNERS", ".axiom/retired-schema-freeze.json"):
        with RollbackRewindFixture() as fixture:
            fixture.retire(extra=lambda f: f.write(path, "changed protected bytes\n"))
            fixture.revert()
            fixture.assert_refused()


def test_rollback_rewind_rejects_non_digest_toolchain_changes() -> None:
    for change in ('# comment changes bytes\n', 'axiom_encode_ref = "different"\n'):
        with RollbackRewindFixture() as fixture:
            def alter(f):
                f.write(f.toolchain, (f.root / f.toolchain).read_text() + change)
            fixture.retire(extra=alter)
            fixture.revert()
            fixture.assert_refused()


def test_rollback_rewind_rejects_transient_disallowed_window_changes() -> None:
    for path in (".github/workflows/repository-checks.yml", "us/statutes/26/temporary.yaml",
                 ".axiom/toolchain.toml"):
        with RollbackRewindFixture() as fixture:
            def alter(f):
                if path == f.toolchain:
                    f.write(path, (f.root / path).read_text() + 'axiom_encode_ref = "transient-pin"\n')
                else:
                    f.write(path, "transient change\n")
            fixture.retire(extra=alter)
            if path.startswith(".github/"):
                fixture.write(path, "protected original bytes\n")
            elif path == fixture.toolchain:
                fixture.write_ledger(fixture.entries)
            else:
                (fixture.root / path).unlink()
            fixture.write(fixture.module, "module: synthetic scratch fixture\nvalue: another landed PR\n")
            fixture.base = commit(fixture.root, "undo transient change in later PR")
            fixture.retirements.append(fixture.base)
            fixture.revert()
            fixture.assert_refused()


def test_rollback_rewind_rejects_module_additions_deletions_and_key_rotation() -> None:
    for mutation in ("add", "delete", "key"):
        with RollbackRewindFixture() as fixture:
            def alter(f):
                if mutation == "add":
                    f.write("us/statutes/26/new.yaml", "module: scratch new module\n")
                elif mutation == "delete":
                    (f.root / f.module).unlink()
                else:
                    f.write_manifest("key-two", 2)
            fixture.retire(extra=alter)
            fixture.revert()
            fixture.assert_refused()


def test_rollback_rewind_refuses_ledger_only_revocations_in_window() -> None:
    with RollbackRewindFixture(count=2) as fixture:
        fixture.retire(number=1)
        fixture.retire(number=2, ledger_only=True)
        fixture.revert()
        fixture.assert_refused()


def test_rollback_rewind_binds_each_ledger_change_to_its_own_module() -> None:
    # The review's P1/P2 probe: P1 retires module 1's waiver; P2 revokes
    # module 2's waiver while editing only module 1. An exact revert of both
    # must not restore waiver 2 through the unrelated module edit. Added and
    # changed records need the same per-transition ownership check.
    for change in ("remove", "add", "change"):
        for matching_module in (False, True):
            with RollbackRewindFixture(count=2) as fixture:
                second = "us/statutes/26/2.yaml"

                def retire_second(f):
                    if change == "add":
                        f.entries.pop(second)
                        f.write_ledger(f.entries)
                        f.write(second, "module: synthetic scratch fixture\nvalue: retired with P1\n")

                fixture.retire(number=1, extra=retire_second)
                if change == "remove":
                    fixture.entries.pop(second)
                else:
                    fixture.entries[second] = {"active": waiver_record("b")}
                fixture.write_ledger(fixture.entries)
                edited = second if matching_module else fixture.module
                fixture.write(edited, "module: synthetic scratch fixture\nvalue: P2 edit\n")
                fixture.base = commit(fixture.root, f"P2 {change} waiver 2")
                fixture.retirements.append(fixture.base)
                fixture.revert()
                effective, summary = fixture.run()
                if matching_module:
                    assert effective == fixture.x, (change, summary)
                    assert fixture.ratchet(effective).returncode == 0
                else:
                    assert effective == fixture.base, (change, summary)
                    assert "waiver without changing its module" in summary, summary
                    assert fixture.ratchet(effective).returncode != 0


def test_rollback_rewind_accepts_yaml_ledger_with_matching_module_changes() -> None:
    import yaml

    with RollbackRewindFixture(count=2) as fixture:
        # Real callers use block YAML. The proof must compare parsed records,
        # allowing a format-only rewrite of the untouched module 2 record.
        fixture.write(fixture.ledger, yaml.safe_dump({"validate_failures": fixture.entries}))
        raw = (fixture.root / fixture.ledger).read_bytes()
        toolchain = (fixture.root / fixture.toolchain).read_text()
        fixture.write(fixture.toolchain, re.sub(
            r'validation_waiver_set_sha256 = "[0-9a-f]{64}"',
            f'validation_waiver_set_sha256 = "{hashlib.sha256(raw).hexdigest()}"', toolchain,
        ))
        fixture.x = commit(fixture.root, "land block-YAML ledger baseline")
        fixture.base = fixture.head = fixture.x
        response = json.loads(fixture.api_response.read_text())
        response[0]["merge_commit_sha"] = fixture.x
        fixture.api_response.write_text(json.dumps(response))
        fixture.retire(number=1)
        fixture.revert()
        effective, summary = fixture.run()
        assert effective == fixture.x, summary
        assert fixture.ratchet(effective).returncode == 0


def test_rollback_rewind_binds_net_ledger_changes_to_net_module_changes() -> None:
    # P2's module edit is legitimate locally, but P3 cancels that edit while
    # retaining its waiver revocation. The whole X..B window must own each
    # changed waiver too, regardless of how many landed PRs split the change.
    with RollbackRewindFixture(count=2) as fixture:
        second = "us/statutes/26/2.yaml"
        original = (fixture.root / second).read_text()
        fixture.retire(number=1)
        fixture.retire(number=2)
        fixture.write(second, original)
        fixture.base = commit(fixture.root, "P3 restores module 2 bytes only")
        fixture.retirements.append(fixture.base)
        fixture.revert()
        effective, summary = fixture.run()
        assert effective == fixture.base, summary
        assert "net window ledger changes a waiver without changing its module" in summary, summary
        assert fixture.ratchet(effective).returncode != 0


def test_rollback_rewind_caches_ledger_parses_by_blob_id_within_one_proof() -> None:
    import yaml
    from unittest import mock

    with RollbackRewindFixture(count=20) as fixture:
        revisions = [fixture.x]
        for number in range(1, 21):
            revisions.append(fixture.retire(number=number))
            # Another commit with the same ledger proves the key is its blob
            # ID, rather than the revision or path used to request the ledger.
            fixture.write(fixture.module, f"module: synthetic scratch fixture\nvalue: {number}\n")
            revisions.append(commit(fixture.root, "same ledger in a different commit"))
        ledger_blobs = {git(fixture.root, "rev-parse", f"{revision}:{fixture.ledger}")
                        for revision in revisions}
        assert len(ledger_blobs) == 21
        proof_helpers = rollback_rewind_source().split('\nbase = os.environ.get("ROLLBACK_BASE_SHA"', 1)[0]
        with mock.patch.object(yaml, "parse", wraps=yaml.parse) as parse, \
                mock.patch.object(yaml, "load", wraps=yaml.load) as load:
            # A fresh proof has its own cache. Both passes reuse blobs across
            # distinct commit IDs, then revisit them in the opposite order.
            for proof_run in (1, 2):
                scope = {}
                exec(proof_helpers, scope)
                scope["git"] = lambda *args: subprocess.run(
                    ["git", *args], cwd=fixture.root, check=True, capture_output=True,
                ).stdout
                requested = revisions + list(reversed(revisions))
                for revision in requested:
                    scope["ledger_entries"](revision)
                assert len(requested) == 82  # 21 parses, 61 cache hits per proof.
                assert parse.call_count == load.call_count == 21 * proof_run


def test_rollback_rewind_timeout_fails_closed_and_aggregate_reports_failure() -> None:
    import yaml
    from unittest import mock

    jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
    proof = jobs["rollback-proof"]
    assert proof["timeout-minutes"] == 15
    assert not proof.get("continue-on-error", False)
    assert "rollback-proof" in jobs["validate"]["needs"]
    # validate runs only when every job it needs succeeded: any condition (always(),
    # !cancelled(), ...) could run it on the ordinary base after a timed-out proof.
    assert "if" not in jobs["validate"], jobs["validate"].get("if")
    complete = jobs["validate-complete"]
    assert complete["needs"] == "validate"
    assert complete["if"] == "${{ always() }}"
    aggregate = complete["steps"][0]
    assert aggregate["env"]["VALIDATE_RESULT"] == "${{ needs.validate.result }}"
    # A timed-out proof fails its job and skips the validation matrix. The
    # aggregate still runs, reporting the skipped matrix as a failed check.
    for outcome in ("skipped", "failure", "cancelled", "success"):
        result = subprocess.run(["bash", "-c", aggregate["run"]],
                                env={**os.environ, "VALIDATE_RESULT": outcome},
                                capture_output=True, text=True)
        assert (result.returncode == 0) == (outcome == "success"), (outcome, result)
        if outcome != "success":
            assert f"result: {outcome}" in result.stderr, result

    # A timeout raised within the proof is an ordinary refusal and keeps B.
    source = rollback_rewind_source()
    check = '    require(SHA.fullmatch(base), "event base is not an exact commit")'
    assert source.count(check) == 1
    source = source.replace(check, '    raise subprocess.TimeoutExpired("git", 30)')
    with RollbackRewindFixture() as fixture:
        fixture.retire()
        fixture.revert()
        with mock.patch.dict(globals(), rollback_rewind_source=lambda: source):
            effective, summary = fixture.run()
        assert effective == fixture.base, summary
        assert "proof failed (TimeoutExpired)" in summary, summary
        assert fixture.ratchet(effective).returncode != 0


def test_rollback_rewind_keeps_ordinary_base_when_yaml_parser_unavailable() -> None:
    with RollbackRewindFixture() as fixture:
        fixture.retire()
        fixture.revert()
        effective, summary = fixture.run(disable_site_packages=True)
        assert effective == fixture.base, summary
        assert "proof failed (ModuleNotFoundError)" in summary, summary
        assert fixture.ratchet(effective).returncode != 0


def test_rollback_rewind_refuses_ledger_only_revocation_on_merged_side_branch() -> None:
    with RollbackRewindFixture(count=2) as fixture:
        git(fixture.root, "switch", "-qc", "side")
        side = fixture.retire(number=2, ledger_only=True)
        git(fixture.root, "switch", "-q", "main")
        fixture.entries = json.loads((fixture.root / fixture.ledger).read_text())["validate_failures"]
        main = fixture.retire(number=1)
        fixture.write_ledger({})
        fixture.write("us/statutes/26/2.yaml", "module: synthetic scratch fixture\nvalue: merged\n")
        git(fixture.root, "add", "-A")
        merged_tree = git(fixture.root, "write-tree")
        fixture.base = subprocess.run(
            ["git", "commit-tree", merged_tree, "-p", main, "-p", side], cwd=fixture.root,
            check=True, input="land merged PR\n", capture_output=True, text=True,
        ).stdout.strip()
        fixture.head = subprocess.run(
            ["git", "commit-tree", git(fixture.root, "rev-parse", f"{fixture.x}^{{tree}}"),
             "-p", fixture.base], cwd=fixture.root, check=True,
            input="exact restoration\n", capture_output=True, text=True,
        ).stdout.strip()
        git(fixture.root, "reset", "--hard", fixture.head)
        fixture.assert_refused()


def test_rollback_rewind_refuses_untrusted_history_and_event_context() -> None:
    for mutation in ("shallow", "replace", "graft", "wrong-base-ref", "missing-base-ancestry",
                     "api-error", "unmerged-api", "wrong-api-base", "wrong-api-repository",
                     "wrong-push-ref", "missing-token"):
        with RollbackRewindFixture() as fixture:
            fixture.retire()
            fixture.revert()
            kwargs = {}
            if mutation == "shallow":
                (fixture.root / ".git/shallow").write_text(fixture.x + "\n")
            elif mutation == "replace":
                git(fixture.root, "replace", fixture.x, fixture.base)
            elif mutation == "graft":
                fixture.write(".git/info/grafts", fixture.x + "\n")
            elif mutation == "wrong-base-ref":
                kwargs["base_ref"] = "release"
            elif mutation == "missing-base-ancestry":
                kwargs["head"] = fixture.x
            elif mutation == "api-error":
                fixture.api_error = True
            elif mutation == "wrong-push-ref":
                kwargs.update(event="push", ref="refs/heads/release")
            elif mutation == "missing-token":
                kwargs["token"] = ""
            else:
                response = json.loads(fixture.api_response.read_text())
                if mutation == "unmerged-api":
                    response[0]["merged_at"] = None
                elif mutation == "wrong-api-base":
                    response[0]["base"]["ref"] = "release"
                else:
                    response[0]["base"]["repo"]["full_name"] = "example/fork"
                fixture.api_response.write_text(json.dumps(response))
            fixture.assert_refused(**kwargs)


def test_rollback_rewind_later_descendant_uses_normal_ratchet() -> None:
    with RollbackRewindFixture() as fixture:
        fixture.retire()
        fixture.revert()
        fixture.base = fixture.head
        fixture.write(fixture.module, "module: synthetic scratch fixture\nvalue: later descendant\n")
        fixture.head = commit(fixture.root, "later ordinary module change")
        effective, summary = fixture.run()
        assert effective == fixture.base, summary
        result = fixture.ratchet(effective)
        assert result.returncode == 0, result.stdout + result.stderr


def test_rollback_rewind_does_not_execute_candidate_python_or_read_authorization_files() -> None:
    # I2: the proof sees immutable Git objects and trusted event metadata;
    # candidate worktree imports and purported authorization files have no say.
    with RollbackRewindFixture() as fixture:
        fixture.retire()
        fixture.revert()
        payload = 'from pathlib import Path\nPath("candidate-executed").write_text("executed")\n'
        for path in ("sitecustomize.py", "json.py", "tomllib.py", "subprocess.py"):
            fixture.write(path, payload)
        fixture.write(".axiom/rollback-rewind.json", json.dumps({"effective_base": fixture.seed}))
        effective, summary = fixture.run()
        assert effective == fixture.x, summary
        assert not (fixture.root / "candidate-executed").exists()
        fixture.write(fixture.module, "unapproved candidate extra bytes\n")
        fixture.head = commit(fixture.root, "candidate forges authorization file")
        fixture.assert_refused()


def test_rollback_rewind_consumer_recomputes_proof_using_only_trusted_job_outputs() -> None:
    for case in ("accepted", "proof-denied", "stale-output", "wrong-default", "missing-default", "empty-base", "tree-mismatch"):
        with RollbackRewindFixture() as fixture:
            fixture.retire()
            fixture.revert()
            base = fixture.x
            default = "main"
            if case == "proof-denied":
                base = fixture.base
            elif case == "stale-output":
                base = fixture.seed
            elif case == "wrong-default":
                default = "release"
            elif case == "missing-default":
                default = ""
            elif case == "empty-base":
                base = ""
            elif case == "tree-mismatch":
                fixture.write(fixture.module, "module: scratch unapproved change\n")
                fixture.head = commit(fixture.root, "candidate changed after proof")
            if case == "accepted":
                effective, summary = fixture.run(verified_base=base, verified_default=default)
                assert effective == fixture.x, summary
                assert fixture.ratchet(effective).returncode == 0
                assert fixture.ratchet(fixture.base).returncode != 0
            else:
                fixture.assert_refused(verified_base=base, verified_default=default)
            assert not fixture.api_calls.exists(), "consumer proof must not retry API authorization"


def test_rollback_rewind_waiver_comparison_requires_exact_lowercase_commit() -> None:
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    audit = next(step for step in steps if step.get("name") == "Enforce validation waiver ratchet")
    source = audit["run"][audit["run"].index('comparison_base="$base_ref"\n'):].split(
        '\nprotected_base=', 1
    )[0]
    ordinary_base = "b" * 40
    for effective_base in ("", "a" * 40, "1" * 39, "a" * 41, "A" * 40,
                           "HEAD~1", "--all", "a" * 40 + "\n"):
        result = subprocess.run(
            ["bash", "-c", 'set -euo pipefail\n' + source + '\nprintf "%s" "$comparison_base"'],
            env={**os.environ, "base_ref": ordinary_base, "EFFECTIVE_BASE": effective_base},
            capture_output=True, text=True,
        )
        if effective_base in ("", "a" * 40):
            assert result.returncode == 0, result.stderr
            assert result.stdout == (effective_base or ordinary_base)
        else:
            assert result.returncode != 0, f"accepted non-commit comparison base: {effective_base!r}"
            assert "ValidationWaiverBaseMissing: comparison base must be an exact commit" in result.stderr


def _rollback_rewind_event_expression(expression: str, context: dict[str, str]) -> str:
    """Evaluate the actual gate expression's literals, equality and Boolean operators."""
    import ast

    assert expression.startswith("${{ ") and expression.endswith(" }}"), expression
    source = re.sub(r"\b(?:github|steps)\.[A-Za-z0-9_.]+",
                    lambda match: repr(context[match.group()]), expression[4:-3])
    source = source.replace("&&", " and ").replace("||", " or ")
    parsed = ast.parse(source, mode="eval")
    assert all(isinstance(node, (ast.Expression, ast.BoolOp, ast.And, ast.Or,
                                ast.Compare, ast.Eq, ast.Constant))
               for node in ast.walk(parsed)), source
    return eval(compile(parsed, "<workflow event expression>", "eval"), {"__builtins__": {}})


_FREEZE_BASE_PRELUDE = (
    "import os\nimport re\n"
    "def fail(message):\n    raise SystemExit(f'RetiredSchemaFreezeError: {message}')\n"
    "head_ref = os.environ['GITHUB_SHA']\n"
)


def _waiver_ratchet_base_env(audit: dict, context: dict[str, str]) -> dict[str, str]:
    return {
        name: _rollback_rewind_event_expression(audit["env"][name], context)
        for name in ("EVENT_NAME", "PR_BASE_SHA", "PUSH_BEFORE_SHA", "MERGE_GROUP_BASE_SHA", "EFFECTIVE_BASE")
    }


def _assert_rollback_rewind_preserves_unsupported_event_comparison_bases(event: str) -> None:
    """Execute all three real resolvers, preserving even legacy literal ref spellings."""
    import yaml

    steps = {step.get("name"): step for step in yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]}
    freeze = steps["Verify immutable retired-schema freeze"]
    audit = steps["Enforce validation waiver ratchet"]
    guard = steps["Reject manual RuleSpec changes"]
    freeze_source = freeze["run"].split('head_ref = os.environ["GITHUB_SHA"]\n', 1)[1].split(
        "\nhead_raw = ", 1
    )[0]
    audit_source = audit["run"][audit["run"].index('if [ "$EVENT_NAME"'):].split(
        '\nprotected_base=', 1
    )[0]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        (root / "file.txt").write_text("one\n")
        parent = commit(root, "first")
        (root / "file.txt").write_text("two\n")
        head = commit(root, "second")
        # A nonempty proof output must never replace an unsupported event's
        # prior base, even when it differs from every ordinary base below.
        for pr_base in ("", "1" * 40):
            for before in ("", "0" * 40, "3" * 40):
                # A merge group names its own base; it never falls back to
                # the push `before` SHA, to `HEAD~1` or to `HEAD^`.
                group_base = "2" * 40 if event == "merge_group" else ""
                context = {
                    "github.event_name": event,
                    "github.event.pull_request.base.sha": pr_base,
                    # GitHub fills the merge_group payload on that event only.
                    "github.event.merge_group.base_sha": group_base,
                    "github.event.before": before,
                    "steps.rollback_rewind.outputs.effective_base": "f" * 40,
                }
                freeze_base = _rollback_rewind_event_expression(freeze["env"]["BASE_SHA"], context)
                audit_env = _waiver_ratchet_base_env(audit, context)
                ordinary_freeze = pr_base or group_base or before
                if not ordinary_freeze or ordinary_freeze == "0" * 40:
                    ordinary_freeze = head + "^"
                result = subprocess.run(
                    [sys.executable, "-I", "-c", _FREEZE_BASE_PRELUDE +
                     freeze_source + '\nprint(base_ref, end="")'],
                    cwd=root,
                    env={**os.environ, "GITHUB_SHA": head, "BASE_SHA": freeze_base, "EVENT_NAME": event},
                    capture_output=True, text=True,
                )
                assert result.returncode == 0, result.stderr
                assert result.stdout == ordinary_freeze, (event, "freeze", result.stdout, ordinary_freeze)

                for consumer, source, expected in (
                    (audit, audit_source, "2" * 40 if event == "merge_group" else
                     before if before and before != "0" * 40 else "HEAD~1"),
                    (guard, guard_base_ref_source(), "2" * 40 if event == "merge_group" else
                     before if before and before != "0" * 40 else parent),
                ):
                    if consumer is audit:
                        name = "comparison_base"
                        env = audit_env
                    else:
                        name = "base_ref"
                        for key, value in context.items():
                            source = source.replace("${{ " + key + " }}", value)
                        env = {
                            "EFFECTIVE_BASE": _rollback_rewind_event_expression(guard["env"]["EFFECTIVE_BASE"], context),
                            "MERGE_GROUP_BASE_SHA": audit_env["MERGE_GROUP_BASE_SHA"],
                        }
                    assert "${{" not in source, source
                    result = subprocess.run(
                        ["bash", "-c", "set -euo pipefail\n" + source + '\nprintf %s "$' + name + '"\n'],
                        cwd=root,
                        env={**os.environ, **env},
                        capture_output=True, text=True,
                    )
                    assert result.returncode == 0, (event, consumer["name"], result.stderr)
                    assert result.stdout == expected, (event, consumer["name"], result.stdout, expected)


def test_rollback_rewind_preserves_pull_request_target_comparison_bases() -> None:
    _assert_rollback_rewind_preserves_unsupported_event_comparison_bases("pull_request_target")


def test_rollback_rewind_preserves_merge_group_comparison_bases() -> None:
    _assert_rollback_rewind_preserves_unsupported_event_comparison_bases("merge_group")


def test_merge_group_comparison_bases_use_the_queue_base_or_fail_closed() -> None:
    """A merge group compares against merge_group.base_sha, never HEAD~1 or HEAD^."""
    import yaml

    jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
    steps = {step.get("name"): step for step in jobs["validate"]["steps"]}
    freeze = steps["Verify immutable retired-schema freeze"]
    audit = steps["Enforce validation waiver ratchet"]
    freeze_source = freeze["run"].split('head_ref = os.environ["GITHUB_SHA"]\n', 1)[1].split(
        "\nhead_raw = ", 1
    )[0]
    audit_source = audit["run"][audit["run"].index('if [ "$EVENT_NAME"'):].split(
        '\nprotected_base=', 1
    )[0]
    assert freeze["env"]["EVENT_NAME"] == "${{ github.event_name }}"

    def context(group_base: str) -> dict[str, str]:
        return {
            "github.event_name": "merge_group",
            "github.event.pull_request.base.sha": "",
            "github.event.merge_group.base_sha": group_base,
            "github.event.before": "",
            "steps.rollback_rewind.outputs.effective_base": "f" * 40,
        }

    def freeze_base(root: Path, head: str, group_base: str) -> subprocess.CompletedProcess:
        value = _rollback_rewind_event_expression(freeze["env"]["BASE_SHA"], context(group_base))
        return subprocess.run(
            [sys.executable, "-I", "-c", _FREEZE_BASE_PRELUDE + freeze_source + '\nprint(base_ref, end="")'],
            cwd=root,
            env={**os.environ, "GITHUB_SHA": head, "BASE_SHA": value, "EVENT_NAME": "merge_group"},
            capture_output=True, text=True,
        )

    def audit_base(root: Path, group_base: str) -> subprocess.CompletedProcess:
        env = _waiver_ratchet_base_env(audit, context(group_base))
        assert env["EFFECTIVE_BASE"] == ""
        assert env["MERGE_GROUP_BASE_SHA"] == group_base
        return subprocess.run(
            ["bash", "-c", "set -euo pipefail\n" + audit_source + '\nprintf %s "$comparison_base"\n'],
            cwd=root,
            env={**os.environ, **env},
            capture_output=True, text=True,
        )

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        (root / "file.txt").write_text("base\n")
        base = commit(root, "queue base")
        # Two commits on top of the base: two queued pull requests, or one
        # pull request the queue rebased. HEAD~1 is then NOT the queue base.
        (root / "file.txt").write_text("one\n")
        middle = commit(root, "first queued commit")
        (root / "file.txt").write_text("two\n")
        head = commit(root, "second queued commit")
        assert middle != base

        result = freeze_base(root, head, base)
        assert result.returncode == 0, result.stderr
        assert result.stdout == base
        result = audit_base(root, base)
        assert result.returncode == 0, result.stderr
        assert result.stdout == base

        # No exact base: stop. Never compare against the last commit only.
        for missing in ("", "0" * 40, "main", "HEAD~1", base[:39]):
            result = freeze_base(root, head, missing)
            assert result.returncode != 0, (missing, result.stdout)
            assert "merge group base must be an exact commit" in result.stderr, result.stderr
            result = audit_base(root, missing)
            assert result.returncode != 0, (missing, result.stdout)
            assert "ValidationWaiverBaseMissing: merge group base must be an exact commit" in result.stderr


def test_merge_group_ratchet_and_freeze_read_the_queue_base_tree() -> None:
    """Run the real base materialisation: growth in an earlier queued commit stays visible."""
    import yaml

    jobs = yaml.safe_load(WORKFLOW.read_text())["jobs"]
    steps = {step.get("name"): step for step in jobs["validate"]["steps"]}
    audit = steps["Enforce validation waiver ratchet"]
    freeze = steps["Verify immutable retired-schema freeze"]
    # The ratchet step from its base resolver through the files it hands to
    # the ratchet: the protected waiver ledger and the changed paths.
    audit_source = audit["run"][audit["run"].index('if [ "$EVENT_NAME"'):].split(
        "# waiver-ratchet-python-start", 1
    )[0]
    freeze_source = freeze["run"].split('head_ref = os.environ["GITHUB_SHA"]\n', 1)[1].split(
        "\nhead_raw = ", 1
    )[0]
    freeze_file = ".axiom/retired-schema-freeze.json"

    def ledger(count: int) -> str:
        return "waivers:\n" + "".join(f"  - path: us/statutes/{i}.yaml\n" for i in range(count))

    with tempfile.TemporaryDirectory() as directory, tempfile.TemporaryDirectory() as runner_temp:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        (root / ".axiom").mkdir()
        (root / ".axiom/toolchain.toml").write_text("[toolchain]\n")
        (root / freeze_file).write_text("{}\n")
        (root / "known-validation-gaps.yaml").write_text(ledger(1))
        (root / "README.md").write_text("base\n")
        base = commit(root, "queue base: one waiver, sealed freeze")
        # First queued commit adds a waiver and removes the freeze file. The
        # second is unrelated, so HEAD~1 already holds both changes.
        (root / "known-validation-gaps.yaml").write_text(ledger(2))
        (root / freeze_file).unlink()
        commit(root, "add a waiver, remove the freeze")
        (root / "README.md").write_text("unrelated\n")
        head = commit(root, "unrelated change")

        context = {
            "github.event_name": "merge_group",
            "github.event.pull_request.base.sha": "",
            "github.event.merge_group.base_sha": base,
            "github.event.before": "",
            "steps.rollback_rewind.outputs.effective_base": "f" * 40,
        }
        result = subprocess.run(
            ["bash", "-c", "set -euo pipefail\n" + audit_source],
            cwd=root,
            env={
                **os.environ,
                "RUNNER_TEMP": runner_temp,
                "GITHUB_SHA": head,
                "BOOTSTRAP_SHA256": "",
                "MIGRATION_AUTHORIZED": "",
                "MIGRATION_CANDIDATE": "",
                **_waiver_ratchet_base_env(audit, context),
            },
            capture_output=True, text=True,
        )
        assert result.returncode == 0, result.stderr
        protected = (Path(runner_temp) / "protected-known-validation-gaps.yaml").read_text()
        # One waiver at the queue base, two at the head: the growth is visible.
        assert protected == ledger(1), protected
        assert (root / "known-validation-gaps.yaml").read_text() == ledger(2)
        assert git(root, "show", "HEAD~1:known-validation-gaps.yaml") == ledger(2).strip()
        changed = (Path(runner_temp) / "waiver-changed-paths.txt").read_text().splitlines()
        assert "known-validation-gaps.yaml" in changed and freeze_file in changed, changed

        # Freeze: the resolved base still holds the sealed file that the first
        # queued commit removed; HEAD^ does not.
        resolved = subprocess.run(
            [sys.executable, "-I", "-c", _FREEZE_BASE_PRELUDE + freeze_source + '\nprint(base_ref, end="")'],
            cwd=root,
            env={
                **os.environ, "GITHUB_SHA": head, "EVENT_NAME": "merge_group",
                "BASE_SHA": _rollback_rewind_event_expression(freeze["env"]["BASE_SHA"], context),
            },
            capture_output=True, text=True,
        )
        assert resolved.returncode == 0, resolved.stderr
        assert git(root, "ls-tree", resolved.stdout, "--", freeze_file)
        assert not git(root, "ls-tree", head + "^", "--", freeze_file)


def test_merge_group_prechecks_scan_the_whole_group_or_fail_closed() -> None:
    """The first-job pre-checks diff a merge group from merge_group.base_sha."""
    import yaml

    steps = {
        step.get("name"): step
        for step in yaml.safe_load(WORKFLOW.read_text())["jobs"]["shards"]["steps"]
    }
    paths = steps["Reject unsupported tracked paths"]
    unmanifested = steps["Reject unmanifested RuleSpec content"]
    base_expression = (
        "${{ github.event.pull_request.base.sha || github.event.merge_group.base_sha"
        " || github.event.before || '' }}"
    )
    for step in (paths, unmanifested):
        assert step["env"]["BASE_SHA"] == base_expression
        assert step["env"]["EVENT_NAME"] == "${{ github.event_name }}"
        assert _rollback_rewind_event_expression(base_expression, {
            "github.event_name": "merge_group",
            "github.event.pull_request.base.sha": "",
            "github.event.merge_group.base_sha": "2" * 40,
            "github.event.before": "",
        }) == "2" * 40

    def run(step: dict, root: Path, base: str, head: str, event: str = "merge_group"):
        git(root, "checkout", "-q", "--detach", head)
        return subprocess.run(
            ["bash", "-c", step["run"]],
            cwd=root,
            env={
                **{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
                "BASE_SHA": base,
                "GITHUB_SHA": head,
                "GITHUB_REPOSITORY": "TheAxiomFoundation/rulespec-us",
                "EVENT_NAME": event,
                "RUN_GENERATED_GUARD": "true",
                "GUARD_PROGRAMS_ROOT": "false",
            },
            capture_output=True,
            text=True,
        )

    module = "statutes/7/2014/a.yaml"
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        (root / "README.md").write_text("base\n")
        base = commit(root, "queue base")
        # First queued commit hand-writes a module; the second is unrelated,
        # so a HEAD~1 comparison would not see the module at all.
        (root / module).parent.mkdir(parents=True)
        (root / module).write_text("format: rulespec/v1\nrules: []\n")
        commit(root, "hand-written module")
        (root / "README.md").write_text("unrelated\n")
        head = commit(root, "unrelated change")

        result = run(unmanifested, root, base, head)
        assert result.returncode != 0, result.stdout
        assert module in result.stdout + result.stderr, result.stdout + result.stderr
        # The same head with nothing queued on the base is clean.
        result = run(unmanifested, root, head, head)
        assert result.returncode == 0, result.stdout + result.stderr
        assert run(paths, root, base, head).returncode == 0

        for missing in ("", "0" * 40, "main"):
            result = run(unmanifested, root, missing, head)
            assert result.returncode != 0, missing
            assert "UnmanifestedRuleSpecBaseMissing: merge group base must be an exact commit" in result.stderr
            result = run(paths, root, missing, head)
            assert result.returncode != 0, missing
            assert "UnsupportedTrackedPathBaseMissing: merge group base must be an exact commit" in result.stderr
        # Events with no change set keep their documented behaviour.
        for event in ("schedule", "workflow_dispatch"):
            assert run(unmanifested, root, "", head, event).returncode == 0
            assert run(paths, root, "", head, event).returncode == 0

    # The unsupported-path check must diff the whole group. The queue base
    # tracks a path with a control character; the first queued commit deletes
    # it and the second is unrelated. Only the diff from the queue base names
    # the path: it is absent from the head tree and from HEAD~1..HEAD.
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        (root / "README.md").write_text("base\n")
        (root / "bad\x01name.txt").write_text("x\n")
        base = commit(root, "queue base with an unsupported path")
        (root / "bad\x01name.txt").unlink()
        middle = commit(root, "delete the unsupported path")
        (root / "README.md").write_text("unrelated\n")
        head = commit(root, "unrelated change")
        result = run(paths, root, base, head)
        assert result.returncode != 0, result.stdout
        assert "unsupported tracked path" in result.stderr, result.stderr
        # Control: the last commit alone is clean, so a HEAD~1 base passes.
        assert run(paths, root, middle, head).returncode == 0


def test_merge_group_runs_the_full_gate_and_reports_the_required_check() -> None:
    import yaml

    # A one-module change: a pull request validates one leg and that module.
    # The merge group for the same change must validate every leg and every
    # module, as a push to main does today, because the queue is the only full
    # gate that runs before the merge.
    files = selection_files()
    change = {"us-fl/statutes/local.yaml": selection_module() + "# changed\n"}
    scoped = run_import_aware_selection(change)
    assert scoped["matrix"] == ["us-fl"], scoped["matrix"]
    assert scoped["targets"]["us-fl"][0] == "changed", scoped["targets"]
    group = run_import_aware_selection(change, event="merge_group")
    pushed = run_import_aware_selection(change, event="push")
    assert sorted(group["matrix"]) == sorted(SELECTION_JURISDICTIONS), group["matrix"]
    assert group["matrix"] == pushed["matrix"]
    assert group["targets"] == pushed["targets"]
    for shard in SELECTION_JURISDICTIONS:
        assert_full_leg(group, shard, files, mode="full-push")
    # A caller that does not pass import-aware-selection gets the same result.
    default = run_import_aware_selection(change, event="merge_group", enabled=None)
    assert default["matrix"] == group["matrix"] and default["targets"] == group["targets"]

    workflow = yaml.safe_load(WORKFLOW.read_text())
    jobs = workflow["jobs"]
    steps = {step.get("name"): step for step in jobs["validate"]["steps"]}
    # The strict oracle-coverage step is the one a pull request skips. A merge
    # group runs it, so unmapped outputs stop in the queue and not on main.
    strict = steps["Validate PolicyEngine oracle coverage classification"]
    strict_if = (
        "${{ github.event_name != 'pull_request' "
        "|| steps.validation_targets.outputs.mode == 'full-toolchain-bump' "
        "|| steps.validation_targets.outputs.mode == 'full-caller-inputs' }}"
    )
    changed_if = (
        "${{ github.event_name == 'pull_request' "
        "&& steps.validation_targets.outputs.mode != 'full-toolchain-bump' "
        "&& steps.validation_targets.outputs.mode != 'full-caller-inputs' }}"
    )
    assert strict["if"] == strict_if
    assert "--fail-on-unmapped" in strict["run"] and "--fail-on-untested-comparable" in strict["run"]
    # No step of any job may depend on the event or the ref, other than the
    # strict step and the pull-request-only changed-file steps it replaces. A
    # merge group runs on a `gh-readonly-queue/...` ref with its own event
    # name, so any other such condition could skip a gate in the queue only.
    # One more exception: the report-only upload of the incremental waiver
    # shadow record (pull requests only). It never gates: `continue-on-error`
    # keeps a failed upload out of the leg's result, and a merge group skips it.
    shadow_upload_if = "${{ always() && github.event_name == 'pull_request' }}"
    shadow_upload = steps["Upload incremental waiver shadow record"]
    assert shadow_upload["if"] == shadow_upload_if
    assert shadow_upload["continue-on-error"] is True
    assert "run" not in shadow_upload
    # The same exception, with the same properties, for the report-only
    # upload of the validation waiver audit report.
    report_upload = steps["Upload validation waiver audit report"]
    assert report_upload["if"] == shadow_upload_if
    assert report_upload["continue-on-error"] is True
    assert "run" not in report_upload
    # One more exception: the opt-in early closure validation. It only adds a
    # check that runs before the audit, on pull requests AND merge groups;
    # the complete "Validate RuleSpec YAML" step still runs in every event,
    # so skipping the early step can skip no gate. The only condition on
    # either is the opt-in pending-waiver light run (pending-waiver-light-run),
    # which no event decides: the shards job classifies the change itself,
    # the same way for a pull request and its merge group.
    light_gate = "needs.shards.outputs.pending-waiver-light != 'true'"
    closure_if = (
        "${{ inputs.change-closure-first && (github.event_name == 'pull_request' "
        "|| github.event_name == 'merge_group') && " + light_gate + " }}"
    )
    assert steps["Validate the change closure first"]["if"] == closure_if
    assert steps["Validate RuleSpec YAML"]["if"] == "${{ " + light_gate + " }}"
    event_conditions = {
        strict_if: None,
        changed_if: None,
        closure_if: {("validate", "Validate the change closure first")},
        shadow_upload_if: {
            ("validate", "Upload incremental waiver shadow record"),
            ("validate", "Upload validation waiver audit report"),
        },
    }
    for job_name, job in jobs.items():
        for step in job.get("steps", []):
            condition = str(step.get("if", ""))
            if "github." in condition:
                assert condition in event_conditions, (job_name, step.get("name"), condition)
                only = event_conditions[condition]
                assert only is None or (job_name, step.get("name")) in only, (job_name, step.get("name"))
    # The queue waits for the required context `validate / validate` (caller
    # job `validate`, aggregate job named `validate`). It must report for every
    # event and every matrix result, or a queued entry waits until the timeout.
    complete = jobs["validate-complete"]
    assert complete["name"] == "validate"
    assert complete["if"] == "${{ always() }}"
    assert complete["needs"] in ("validate", ["validate"])
    # The only other job with a condition is the report-only shadow collector.
    # It runs on pull requests only, and the required check does not wait for
    # it: no job needs it, so a merge group reports `validate / validate`
    # with the collector skipped.
    assert [name for name, job in jobs.items() if "if" in job] == ["validate-complete", "waiver-shadow"]
    collector = jobs["waiver-shadow"]
    assert collector["name"] == "waiver shadow"
    assert collector["if"] == (
        "${{ !cancelled() && github.event_name == 'pull_request' "
        "&& needs.shards.result == 'success' && " + light_gate + " }}"
    )
    for name, job in jobs.items():
        needs = job.get("needs", [])
        assert "waiver-shadow" not in ([needs] if isinstance(needs, str) else needs), name
    # In the ratchet the shadow options are passed on pull requests only, so
    # a merge group runs the same supervised audit as a push to main.
    ratchet = steps["Enforce validation waiver ratchet"]["run"]
    shadow = ratchet[ratchet.index("# waiver-shadow-start"):ratchet.index("# waiver-shadow-end")]
    assert ratchet.count("--incremental-shadow-report") == 1
    assert shadow.index('if [ "${EVENT_NAME:-}" = "pull_request" ]; then') < shadow.index(
        "--incremental-shadow-report"
    )
    # A concurrency group would let a newer run cancel a merge-group run, and
    # a cancelled required check removes the entry from the queue.
    assert "concurrency" not in workflow
    assert all("concurrency" not in job for job in jobs.values())


def test_rollback_rewind_preserves_other_unsupported_event_comparison_bases() -> None:
    # Include a future event: support is an allow-list, so newly introduced
    # events must also retain their original gate-specific fallback behavior.
    for event in ("workflow_run", "repository_dispatch", "unknown_future_event"):
        _assert_rollback_rewind_preserves_unsupported_event_comparison_bases(event)


def test_rollback_rewind_keeps_restored_waiver_expiry_enforced() -> None:
    """Use the encoder's real loader when installed or explicitly supplied.

    Shared CI invokes the pinned supervised `validation-waivers audit`, which
    loads its head ledger without allow_expired and alone owns substantive
    waiver validity. The static wiring test below preserves this audit path.
    AXIOM_ENCODE_SOURCE lets local CI exercise the identical expiry loader
    without installing the encoder or importing any candidate repository code.
    """
    source = os.environ.get("AXIOM_ENCODE_SOURCE")
    if source:
        package = Path(source)
        if (package / "src/axiom_encode/validation_waivers.py").is_file():
            package = package / "src/axiom_encode"
        elif (package / "axiom_encode/validation_waivers.py").is_file():
            package = package / "axiom_encode"
        assert (package / "validation_waivers.py").is_file(), package
    else:
        import importlib.util
        spec = importlib.util.find_spec("axiom_encode")
        package = Path(next(iter(spec.submodule_search_locations))) if spec and spec.submodule_search_locations else None
    if package is None:
        # Reported as skipped, never passed: without a loader neither frozen-date
        # assertion runs (the pinned supervised audit still enforces expiry).
        import unittest
        raise unittest.SkipTest(
            "rollback expiry: no encoder loader (install axiom-encode or set AXIOM_ENCODE_SOURCE); "
            "the pinned supervised CI audit enforces head-ledger expiry"
        )
    for expires in ("2026-10-17", "2026-10-18"):
        with RollbackRewindFixture(expires=expires) as fixture:
            fixture.retire()
            fixture.revert()
            effective, summary = fixture.run()
            assert effective == fixture.x, summary
            loader = textwrap.dedent("""\
                from datetime import date
                import sys
                sys.path.insert(0, sys.argv[1])
                from axiom_encode.validation_waivers import load_validation_waivers, WaiverSchemaError
                kwargs = {"repo_root": sys.argv[2], "require_paths": False, "today": date(2026, 10, 18)}
                ledger = sys.argv[2] + "/known-validation-gaps.yaml"
                assert load_validation_waivers(ledger, allow_expired=True, **kwargs).entries
                try:
                    load_validation_waivers(ledger, **kwargs)
                except WaiverSchemaError as error:
                    assert "expired" in str(error), str(error)
                else:
                    raise AssertionError("restored expired head waiver was accepted")
                """)
            result = subprocess.run([sys.executable, "-I", "-c", loader, str(package.parent), str(fixture.root)],
                                    capture_output=True, text=True)
            assert result.returncode == 0, result.stdout + result.stderr


def test_rollback_rewind_static_trust_and_comparison_wiring() -> None:
    import ast
    import re
    import yaml

    text = WORKFLOW.read_text()
    workflow = yaml.safe_load(text)
    source = rollback_rewind_source()
    nodes = ast.parse(source)
    constants = [node.value.value for node in nodes.body
                 if isinstance(node, ast.Assign) and isinstance(node.value, ast.Constant)
                 and any(isinstance(target, ast.Name) and target.id == "N" for target in node.targets)]
    assert constants == [20]
    assert "${{" not in source
    assert "inputs." not in source
    assert "GIT_NO_REPLACE_OBJECTS" in source
    assert '"core.hooksPath=/dev/null"' in source
    assert "--is-shallow-repository" in source
    assert "refs/replace/" in source and "info/grafts" in source
    assert "GIT_CONFIG_GLOBAL" in source and "GIT_CONFIG_NOSYSTEM" in source
    assert 'candidate == os.environ["ROLLBACK_VERIFIED_BASE"]' in source
    assert text.count("# rollback-rewind-start") == 1
    assert text.count("# rollback-rewind-end") == 1

    jobs = workflow["jobs"]
    resolvers = []
    for job_name in ("rollback-proof", "validate"):
        job = jobs[job_name]
        steps = job["steps"]
        resolver = next(step for step in steps if step.get("id") == "rollback_rewind")
        resolvers.append(resolver)
        assert "python -I - <<'PY'" in resolver["run"]
        assert "inputs." not in json.dumps(resolver["env"])
        # Only event base/head identities and base ref enter the proof; the
        # other values are trusted event/repository context, never PR hints.
        fields = set(re.findall(r"github\.event\.([A-Za-z0-9_.]+)", json.dumps(resolver["env"])))
        assert fields <= {
            "pull_request.base.sha", "pull_request.head.sha", "pull_request.base.ref",
            "before",
        }, fields
        expected_env = {
            "ROLLBACK_EVENT_NAME", "ROLLBACK_BASE_SHA", "ROLLBACK_HEAD_SHA", "ROLLBACK_BASE_REF",
            "ROLLBACK_REF", "ROLLBACK_REPOSITORY", "ROLLBACK_VERIFIED_BASE", "ROLLBACK_VERIFIED_DEFAULT_BRANCH",
        }
        if job_name != "rollback-proof":
            assert resolver["env"]["ROLLBACK_VERIFIED_BASE"] == "${{ needs.rollback-proof.outputs.effective_base }}"
            assert resolver["env"]["ROLLBACK_VERIFIED_DEFAULT_BRANCH"] == "${{ needs.rollback-proof.outputs.default_branch }}"
            assert job["permissions"] == {"contents": "read"}
            needs = job["needs"] if isinstance(job["needs"], list) else [job["needs"]]
            assert "rollback-proof" in needs
        else:
            assert resolver["env"]["ROLLBACK_VERIFIED_BASE"] == "${{ steps.rollback_metadata.outputs.admitted_base }}"
            assert resolver["env"]["ROLLBACK_VERIFIED_DEFAULT_BRANCH"] == "${{ steps.rollback_metadata.outputs.default_branch }}"
            assert "permissions" not in job
            assert job["outputs"]["effective_base"] == "${{ steps.rollback_rewind.outputs.effective_base }}"
            assert job["outputs"]["default_branch"] == "${{ steps.rollback_rewind.outputs.default_branch }}"
            assert [step["name"] for step in steps] == [
                "Checkout rules repository", "Set up Python for rollback proof",
                "Look up protected-main rollback landing",
                "Install the rollback ledger parser",
                "Prove exact protected-main rollback rewind",
            ]
            assert steps[0]["with"]["persist-credentials"] is False
            assert steps[1]["with"]["python-version"] == "3.14"
        assert set(resolver["env"]) == expected_env
        checkout = next(step for step in steps if step.get("name") == "Checkout rules repository")
        assert checkout["with"]["fetch-depth"] == 0
        assert steps.index(checkout) < steps.index(resolver)
        parser = next(step for step in steps if step.get("name") == "Install the rollback ledger parser")
        assert parser["continue-on-error"] is True
        assert parser["working-directory"] == "${{ runner.temp }}"
        assert "python -I -m pip --isolated install" in parser["run"]
        # Hash-pinned: test_locked_site_packages_workflow.py pins the requirement.
        assert '--only-binary=:all: --no-deps --require-hashes -r "$requirements"' in parser["run"]
        assert "pyyaml==6.0.3 \\\n" in parser["run"]
        assert steps.index(checkout) < steps.index(parser) < steps.index(resolver)
        if job_name != "rollback-proof":
            assert steps.index(resolver) < next(index for index, step in enumerate(steps)
                                               if step.get("name") == "Install Python dependencies")
    assert all(resolver["run"] == resolvers[0]["run"] for resolver in resolvers)
    assert "permissions" not in workflow

    # I2: only outputs from the inline proof select comparison bases. No
    # candidate-written file, artifact, job environment or caller input does.
    expression = "${{ steps.rollback_rewind.outputs.effective_base }}"
    output_reference = "steps.rollback_rewind.outputs.effective_base"
    consumers = [step for job in jobs.values() for step in job.get("steps", [])
                 if output_reference in json.dumps(step)]
    assert {step["name"] for step in consumers} == {
        "Verify immutable retired-schema freeze", "Enforce validation waiver ratchet",
        "Reject manual RuleSpec changes",
    }
    steps = {step.get("name"): step for step in jobs["validate"]["steps"]}
    freeze = steps["Verify immutable retired-schema freeze"]
    supported = "(github.event_name == 'pull_request' || github.event_name == 'push' || github.event_name == 'schedule' || github.event_name == 'workflow_dispatch')"
    assert freeze["env"]["BASE_SHA"] == "${{ " + supported + " && steps.rollback_rewind.outputs.effective_base || (github.event.pull_request.base.sha || github.event.merge_group.base_sha || github.event.before) }}"
    audit = steps["Enforce validation waiver ratchet"]
    assert audit["env"]["EFFECTIVE_BASE"] == "${{ " + supported + " && steps.rollback_rewind.outputs.effective_base || '' }}"
    assert 'comparison_base="$EFFECTIVE_BASE"' in audit["run"]
    assert 'comparison_base="$base_ref"' in audit["run"]
    assert 'git show "$comparison_base:known-validation-gaps.yaml"' in audit["run"]
    assert 'git show "$comparison_base:.axiom/toolchain.toml"' in audit["run"]
    assert '"$base_ref" "$GITHUB_SHA"' in audit["run"]
    assert '--protected-base "$protected_base"' in audit["run"]
    assert '--changed-paths "$audit_changed_paths"' in audit["run"]
    assert "validation-waivers audit" in audit["run"]
    assert "--allow-expired" not in audit["run"]
    guard = steps["Reject manual RuleSpec changes"]
    assert output_reference in guard["env"]["EFFECTIVE_BASE"]
    assert guard["env"]["EFFECTIVE_BASE"] == audit["env"]["EFFECTIVE_BASE"]
    assert 'base_ref="$EFFECTIVE_BASE"' in guard["run"]
    assert '--base-ref "$base_ref"' in guard["run"]
    assert expression not in json.dumps(steps["Select RuleSpec validation targets"])
    assert expression not in json.dumps(steps["Resolve RuleSpec toolchain"])
    assert expression not in json.dumps(next(step for step in jobs["shards"]["steps"]
                                           if step.get("id") == "dependency_inputs"))


def test_rollback_rewind_keeps_pyyaml_separate_from_authenticated_lookup() -> None:
    import ast
    import yaml

    workflow = yaml.safe_load(WORKFLOW.read_text())
    assert "GH_TOKEN" not in workflow.get("env", {})
    jobs = workflow["jobs"]
    proof_steps = jobs["rollback-proof"]["steps"]
    metadata = next(step for step in proof_steps if step.get("id") == "rollback_metadata")
    assert metadata["env"]["GH_TOKEN"] == "${{ github.token }}"
    assert set(metadata["env"]) == {
        "ROLLBACK_EVENT_NAME", "ROLLBACK_BASE_SHA", "ROLLBACK_REPOSITORY", "GH_TOKEN",
    }
    assert "python -I -S - <<'PY'" in metadata["run"]
    source = rollback_metadata_source()
    imports = {alias.name.split(".")[0] for node in ast.walk(ast.parse(source))
               if isinstance(node, ast.Import) for alias in node.names}
    imports |= {node.module.split(".")[0] for node in ast.walk(ast.parse(source))
                if isinstance(node, ast.ImportFrom)}
    assert imports <= {"json", "os", "re", "subprocess", "urllib"}, imports
    assert "urllib.request.urlopen" in source and 'timeout=30' in source
    assert '"Authorization": "Bearer " + os.environ["GH_TOKEN"]' in source
    assert "yaml" not in source and " -m pip " not in metadata["run"]
    for name in ("rollback-proof", "validate"):
        job = jobs[name]
        assert "GH_TOKEN" not in job.get("env", {})
        for step in job["steps"]:
            if step.get("id") == "rollback_metadata":
                continue
            assert "GH_TOKEN" not in step.get("env", {}), step.get("name")
            assert "github.token" not in json.dumps(step.get("env", {})), step.get("name")
        parser = next(step for step in job["steps"] if step.get("name") == "Install the rollback ledger parser")
        resolver = next(step for step in job["steps"] if step.get("id") == "rollback_rewind")
        assert "GH_TOKEN" not in resolver["run"]
        if name == "rollback-proof":
            assert proof_steps.index(metadata) < proof_steps.index(parser) < proof_steps.index(resolver)


def test_rollback_rewind_shards_has_no_unused_proof() -> None:
    import yaml

    shards = yaml.safe_load(WORKFLOW.read_text())["jobs"]["shards"]
    assert not any(step.get("id") == "rollback_rewind" for step in shards["steps"])
    assert "rollback-proof" not in json.dumps(shards)
    assert "rollback_rewind.outputs" not in json.dumps(shards)
    # Removing the unused proof must retain dependency-input protection.
    test_workflow_input_protection_precedes_dependency_checkout()


def test_rollback_rewind_caller_documents_scope_and_permissions() -> None:
    readme = (ROOT / "README.md").read_text()
    section = readme.split("### Exact rollback rewind\n", 1)[1].split("\n### ", 1)[0]
    for required in (
        "entire checked-out tree", "merged PR landing", "20 first-parent",
        "only modifications", "signing", "Partial reverts", "additions",
        "pull-requests: read", "contents: read", "lookup is denied",
        "companion `.test.yaml` files, test files, or file\nadditions",
        "ordinary base today", "planned next step", "expired waivers still fail",
        "`.json` under `.axiom/encoding-manifests/`",
        "across X..B", "between X and B only",
        "callers' pinned supervised audit", "skipped without an encoder loader",
        "15-minute timeout", "aggregate check fail",
    ):
        assert required in section, required
    assert "permissions:\n  contents: read\n  pull-requests: read\n" in readme


def run_rollback_rewind_tests() -> None:
    tests = (
        test_rollback_rewind_accepts_exact_suffixes_and_all_supported_events,
        test_rollback_rewind_rejects_selective_and_inexact_restorations,
        test_rollback_rewind_rejects_unlanded_and_non_first_parent_states,
        test_rollback_rewind_enforces_literal_twenty_commit_window,
        test_rollback_rewind_preserves_protected_configuration_and_inventories,
        test_rollback_rewind_rejects_non_digest_toolchain_changes,
        test_rollback_rewind_rejects_transient_disallowed_window_changes,
        test_rollback_rewind_rejects_module_additions_deletions_and_key_rotation,
        test_rollback_rewind_refuses_ledger_only_revocations_in_window,
        test_rollback_rewind_binds_each_ledger_change_to_its_own_module,
        test_rollback_rewind_binds_net_ledger_changes_to_net_module_changes,
        test_rollback_rewind_caches_ledger_parses_by_blob_id_within_one_proof,
        test_rollback_rewind_timeout_fails_closed_and_aggregate_reports_failure,
        test_rollback_rewind_accepts_yaml_ledger_with_matching_module_changes,
        test_rollback_rewind_keeps_ordinary_base_when_yaml_parser_unavailable,
        test_rollback_rewind_refuses_ledger_only_revocation_on_merged_side_branch,
        test_rollback_rewind_refuses_untrusted_history_and_event_context,
        test_rollback_rewind_later_descendant_uses_normal_ratchet,
        test_rollback_rewind_does_not_execute_candidate_python_or_read_authorization_files,
        test_rollback_rewind_consumer_recomputes_proof_using_only_trusted_job_outputs,
        test_rollback_rewind_waiver_comparison_requires_exact_lowercase_commit,
        test_rollback_rewind_preserves_pull_request_target_comparison_bases,
        test_rollback_rewind_preserves_merge_group_comparison_bases,
        test_merge_group_comparison_bases_use_the_queue_base_or_fail_closed,
        test_merge_group_ratchet_and_freeze_read_the_queue_base_tree,
        test_merge_group_prechecks_scan_the_whole_group_or_fail_closed,
        test_merge_group_runs_the_full_gate_and_reports_the_required_check,
        test_rollback_rewind_preserves_other_unsupported_event_comparison_bases,
        test_rollback_rewind_keeps_restored_waiver_expiry_enforced,
        test_rollback_rewind_static_trust_and_comparison_wiring,
        test_rollback_rewind_keeps_pyyaml_separate_from_authenticated_lookup,
        test_rollback_rewind_shards_has_no_unused_proof,
        test_rollback_rewind_caller_documents_scope_and_permissions,
    )
    import unittest
    skipped = []
    for test in tests:
        try:
            test()
        except unittest.SkipTest as reason:
            skipped.append(f"{test.__name__}: {reason}")
    print(f"rollback rewind: {len(tests) - len(skipped)} regression groups passed, {len(skipped)} skipped")
    for line in skipped:
        print(f"  skipped {line}")


# Mirrors safe_ref in axiom-encode scripts/provision_verification_supervisor.py,
# the trusted git wrapper the supervised generated guard runs under.
TRUSTED_GIT_SAFE_REF = r"(?:HEAD|main|origin/main|[0-9a-f]{40})(?:\^\{commit\})?"


def test_generated_guard_resolves_scheduled_base_to_exact_commit() -> None:
    import re

    workflow = WORKFLOW.read_text()
    start = workflow.index("      - name: Reject manual RuleSpec changes")
    end = workflow.index("      - name: Validate RuleSpec YAML", start)
    step = workflow[start:end]
    assert 'base_ref="HEAD~1"' not in step
    assert '--base-ref "$base_ref"' in step
    # HEAD~1 must exist in the validate job's clone for rev-parse to resolve it.
    validate_job = workflow.index("    name: validate\n")
    checkout = workflow.index("      - name: Checkout rules repository", validate_job)
    checkout_step = workflow[checkout : workflow.index("      - name:", checkout + 1)]
    assert "fetch-depth: 0" in checkout_step
    assert checkout < start

    def resolve(root: Path, *, event: str, pr_base: str = "", group_base: str = "", before: str = ""):
        source = (
            guard_base_ref_source()
            .replace("${{ github.event_name }}", event)
            .replace("${{ github.event.pull_request.base.sha }}", pr_base)
            .replace("${{ github.event.merge_group.base_sha }}", group_base)
            .replace("${{ github.event.before }}", before)
        )
        assert "${{" not in source
        return subprocess.run(
            ["bash", "-c", "set -euo pipefail\n" + source + 'printf %s "$base_ref"\n'],
            cwd=root,
            capture_output=True,
            text=True,
        )

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        (root / "file.txt").write_text("one\n")
        first = commit(root, "first")

        # A root commit has no parent: fail closed instead of passing HEAD~1.
        assert resolve(root, event="schedule").returncode != 0

        (root / "file.txt").write_text("two\n")
        second = commit(root, "second")
        for event in ("schedule", "workflow_dispatch"):
            result = resolve(root, event=event)
            assert result.returncode == 0, result.stderr
            assert result.stdout == first
            assert re.fullmatch(TRUSTED_GIT_SAFE_REF, result.stdout)
            assert not re.fullmatch(TRUSTED_GIT_SAFE_REF, "HEAD~1")
        # A push that created the branch reports an all-zero before SHA.
        result = resolve(root, event="push", before="0" * 40)
        assert result.returncode == 0, result.stderr
        assert result.stdout == first
        result = resolve(root, event="push", before=first)
        assert result.returncode == 0 and result.stdout == first
        result = resolve(root, event="pull_request", pr_base=second)
        assert result.returncode == 0 and result.stdout == second
        result = resolve(root, event="merge_group", group_base=second)
        assert result.returncode == 0 and result.stdout == second
        # Anything that is not an exact commit identity is refused up front.
        assert resolve(root, event="pull_request", pr_base="main").returncode != 0
        assert resolve(root, event="merge_group", group_base="main").returncode != 0
        assert resolve(root, event="merge_group", group_base="0" * 40).returncode != 0
        assert resolve(root, event="merge_group", group_base="").returncode != 0
        assert resolve(root, event="push", before="HEAD~1").returncode != 0


def test_unmanifested_precheck_guards_programs_only_on_opt_in() -> None:
    import yaml

    workflow = yaml.safe_load(WORKFLOW.read_text())
    steps = [
        step
        for job in workflow["jobs"].values()
        for step in job.get("steps", [])
    ]
    step = next(s for s in steps if s.get("name") == "Reject unmanifested RuleSpec content")
    # The opt-in must reach the step from the same input that adds
    # `programs` to the validate roots, and the shape check's parser must be
    # installed before the step runs.
    assert step["env"]["GUARD_PROGRAMS_ROOT"] == "${{ inputs.guard-programs-root }}"
    assert "${{" not in step["run"]
    install = steps.index(next(s for s in steps if s.get("name") == "Install the ProgramSpec shape-check parser"))
    assert "pyyaml==6.0.3" in steps[install]["run"]
    assert install < steps.index(step)

    def manifest(path: str, content: str) -> str:
        digest = hashlib.sha256(content.encode()).hexdigest()
        return json.dumps({"applied_files": [{"path": path, "sha256": digest}]})

    def write(root: Path, relative: str, content: str) -> None:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def link(root: Path, relative: str, destination: str) -> None:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.symlink_to(destination)

    def precheck(root: Path, base: str, head: str, guard_programs: str | None):
        env = {
            key: value
            for key, value in os.environ.items()
            if key != "GUARD_PROGRAMS_ROOT"
        } | {
            "BASE_SHA": base,
            "GITHUB_SHA": head,
            "GITHUB_REPOSITORY": "TheAxiomFoundation/rulespec-us",
            "EVENT_NAME": "pull_request",
            "RUN_GENERATED_GUARD": "true",
        }
        if guard_programs is not None:
            env["GUARD_PROGRAMS_ROOT"] = guard_programs
        git(root, "checkout", "-q", head)
        return subprocess.run(
            ["bash", "-c", step["run"]],
            cwd=root,
            env=env,
            capture_output=True,
            text=True,
        )

    def program_spec(
        program: str,
        *,
        scope: str = "regulations/7-cfr/273/9",
        extra: str = "",
        header: str = "",
        state: str = "us-xx:policies/manual/page-1",
    ) -> str:
        return (
            f"program: {program}\n"
            "period: 2026-01\n"
            "outputs:\n  - snap_eligible\n"
            f"scope:\n{header}  federal:\n    - {scope}\n"
            f"  state:\n    - {state}\n"
            "  jurisdictions:\n    - us\n    - us-xx\n"
            "transformations:\n"
            "  - pattern: derived_formula\n"
            "    name: annual_snap_benefit\n"
            "    effective_from: '2026-01-01'\n"
            "    entity: Household\n"
            "    dtype: Money\n"
            "    period: Year\n"
            "    unit: USD\n"
            "    formula: snap_benefit * 12\n"
            "  - pattern: conditional_value\n"
            "    name: snap_benefit\n"
            "    effective_from: '2026-01-01'\n"
            "    condition: snap_eligible\n"
            "    when_true: snap_monthly_allotment\n"
            "    when_false: 0\n"
            "  - pattern: derived_formula\n"
            "    name: assistance_group_size\n"
            "    effective_from: '2026-01-01'\n"
            "    dtype: Count\n"
            "    source: 'FL ESS 2210.0301 (SFU = household); 7 CFR 273.1'\n"
            "    formula: |-\n"
            "      household_size  # Appendix A-1 rows 1-10 + 1 per member\n"
            "  - pattern: sum_terms\n"
            "    name: snap_gross_monthly_income\n"
            "    effective_from: '2026-01-01'\n"
            "    unit: USD\n"
            "    terms:\n      - snap_countable_earned_income\n      - snap_countable_unearned_income\n"
            "  - pattern: table_lookup_with_extension\n"
            "    name: bounded_limit\n"
            "    effective_from: '2026-01-01'\n"
            "    index: household_size\n"
            "    table: limit_table\n"
            "    extension: limit_each_additional_member\n"
            "    minimum_index: 1\n"
            "    maximum_index: 8\n"
            + extra
        )

    def branch(root: Path, base: str, name: str, files: dict[str, str], links: dict[str, str] | None = None) -> str:
        git(root, "checkout", "-q", base)
        git(root, "checkout", "-q", "-B", name)
        for relative, content in files.items():
            write(root, relative, content)
        for relative, destination in (links or {}).items():
            link(root, relative, destination)
        return commit(root, name)

    spec = "programs/us-xx/snap/fy-2026.yaml"
    federal = "regulations/7-cfr/273/9.yaml"
    statute = "statutes/7/2014/a.yaml"
    state = "us-xx/policies/manual/page-1.yaml"
    module = "format: rulespec/v1\nrules: []\n"
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        for relative, content, manifest_path, applied in [
            (spec, program_spec("us-xx/snap"), ".axiom/encoding-manifests/programs/us-xx/snap/fy-2026.json", spec),
            (federal, module, ".axiom/encoding-manifests/regulations/7-cfr/273/9.json", federal),
            (statute, module, ".axiom/encoding-manifests/statutes/7/2014/a.json", statute),
            (state, module, "us-xx/.axiom/encoding-manifests/policies/manual/page-1.json", "policies/manual/page-1.yaml"),
        ]:
            write(root, relative, content)
            write(root, manifest_path, manifest(applied, content))
        base = commit(root, "manifested base")

        # Assembled ProgramSpec edits: top-level and jurisdiction-nested, with
        # the root, `prefix:` and jurisdiction-prefixed entry forms, all
        # resolving to encoded modules. No manifest needed on the opt-out.
        program_edit = branch(root, base, "edit-program-specs", {
            spec: program_spec("us-xx/snap", scope="us-xx/policies/manual/page-1"),
            "programs/us-xx/tanf/fy-2026.yaml": program_spec("us-xx/tanf", scope="us:statutes/7/2014/a"),
            # An unqualified `state` entry resolves under the program's
            # jurisdiction (us-xx), not the federal prefix.
            # A transformation may end: its last day is a date, not an amount.
            "us-xx/programs/snap/fy-2027.yaml": program_spec(
                "us-xx/snap",
                state="policies/manual/page-1",
                extra="  - pattern: sum_terms\n    name: ends\n    effective_from: 2026-10-01\n    effective_to: '2027-09-30'\n    terms:\n      - snap_benefit\n",
            ),
        })
        for opt_out in ("false", None):
            result = precheck(root, base, program_edit, opt_out)
            assert result.returncode == 0, result.stderr
            assert "3 changed ProgramSpec file(s) have the ProgramSpec shape" in result.stdout
            assert "No guarded RuleSpec content in scope" in result.stdout
        result = precheck(root, base, program_edit, "true")
        assert result.returncode != 0
        assert f"{spec} content matches no sha256" in result.stderr
        assert "programs/us-xx/tanf/fy-2026.yaml has no tracked encoder apply manifest" in result.stderr
        assert "us-xx/programs/snap/fy-2027.yaml has no tracked encoder apply manifest" in result.stderr

        # Each case is a change a hand-written module or amount could ride in
        # on; every one must fail on the opt-out with the named reason.
        bbce = "format: rulespec/v1\nrules:\n  - name: bbce_limit\n    versions:\n      - formula: 2.0 * snap_poverty_line\n"
        cases = [
            (
                "smuggled-module",
                {"programs/us/helpers/bbce.yaml": bbce, spec: program_spec("us-xx/snap", scope="programs/us/helpers/bbce")},
                {},
                [
                    "programs/us/helpers/bbce.yaml lacks ProgramSpec keys: outputs, period, program",
                    "programs/us/helpers/bbce.yaml has keys a ProgramSpec does not take: format, rules",
                    f"{spec} scope.federal entry 'programs/us/helpers/bbce' resolves to programs/us/helpers/bbce.yaml, which is not an encoded module",
                ],
            ),
            (
                "scopeless",
                {"bulk/bbce.yaml": bbce, spec: "program: us-xx/snap\nperiod: 2026-01\noutputs:\n  - smuggled_bbce_eligible\n"},
                {},
                [f"{spec} has no import scope"],
            ),
            (
                "double-nested",
                {"us/us-xx/policies/bbce.yaml": bbce, spec: program_spec("us-xx/snap", scope="us-xx/policies/bbce")},
                {},
                ["entry 'us-xx/policies/bbce' resolves to us/us-xx/policies/bbce.yaml, which is not an encoded module"],
            ),
            (
                "symlinked-root",
                {"bulk/bbce.yaml": bbce, spec: program_spec("us-xx/snap", scope="policies/ext.json/bbce")},
                {"us/policies/ext.json": "../../bulk"},
                ["entry 'policies/ext.json/bbce' resolves to us/policies/ext.json/bbce.yaml, which is not an encoded module"],
            ),
            (
                "dangling-symlink-spec",
                {},
                {"programs/us-xx/dangling/fy-2026.yaml": "../../../nowhere.yaml"},
                ["programs/us-xx/dangling/fy-2026.yaml is a symlink or sits under one"],
            ),
            (
                "symlinked-spec",
                {"bulk/specs/tanf.yaml": program_spec("us-xx/tanf")},
                {"programs/us-xx/tanf/fy-2026.yaml": "../../../bulk/specs/tanf.yaml"},
                ["programs/us-xx/tanf/fy-2026.yaml is a symlink or sits under one"],
            ),
            (
                "scope-key-import",
                {
                    "programs/us-xx/snap/helpers/bbce.test.yaml": bbce,
                    spec: program_spec("us-xx/snap", header='  "us:programs/us-xx/snap/helpers/bbce.test#":\n    - statutes/7/2014/a\n'),
                },
                {},
                ["scope key 'us:programs/us-xx/snap/helpers/bbce.test#' is neither federal, state nor a jurisdiction"],
            ),
            ("relative-entry", {spec: program_spec("us-xx/snap", scope="policies/../programs/x")}, {}, ["entry 'policies/../programs/x' (import us:policies/../programs/x) does not resolve"]),
            # An import that resolves to a directory, not a module file.
            (
                "directory-import",
                {"regulations/directory.yaml/README.txt": "not a module\n", spec: program_spec("us-xx/snap", scope="regulations/directory")},
                {},
                ["entry 'regulations/directory' resolves to regulations/directory.yaml, which is not a regular file"],
            ),
            ("null-outputs", {spec: program_spec("us-xx/snap").replace("outputs:\n  - snap_eligible\n", "outputs:\n", 1)}, {}, [f"{spec} outputs must be a non-empty list of rule names"]),
            (
                "invalid-date",
                {spec: program_spec("us-xx/snap", extra="  - pattern: sum_terms\n    name: dated\n    effective_from: '2026-02-30'\n    terms:\n      - snap_benefit\n")},
                {},
                ["(dated) effective_from '2026-02-30' is not a date"],
            ),
            *(
                (
                    f"last-day-{index}",
                    {spec: program_spec("us-xx/snap", extra=f"  - pattern: sum_terms\n    name: dated\n    effective_to: {last}\n    terms:\n      - snap_benefit\n")},
                    {},
                    [f"(dated) effective_to {found} is not a date"],
                )
                for index, (last, found) in enumerate([
                    ("'2027-02-29'", "'2027-02-29'"),
                    ("2610", "2610"),
                    ("2027-09-30 + 2610", "'2027-09-30 + 2610'"),
                ])
            ),
            # A foreign prefix never falls back to the repo root, and the
            # engine's rulespec-<prefix>/ shadow is tried first and refused.
            ("foreign-prefix-root", {spec: program_spec("us-xx/snap", scope="us-yy:regulations/7-cfr/273/9")}, {}, ["entry 'us-yy:regulations/7-cfr/273/9' (import us-yy:regulations/7-cfr/273/9) does not resolve"]),
            (
                "foreign-prefix-shadow",
                {"rulespec-us-xx/policies/manual/page-1.yaml": bbce, spec: program_spec("us-xx/snap", scope="statutes/7/2014/a")},
                {},
                ["entry 'us-xx:policies/manual/page-1' resolves to rulespec-us-xx/policies/manual/page-1.yaml, which is not an encoded module"],
            ),
            ("missing-entry", {spec: program_spec("us-xx/snap", scope="regulations/7-cfr/999")}, {}, ["entry 'regulations/7-cfr/999' (import us:regulations/7-cfr/999) does not resolve"]),
            (
                "test-entry",
                {"us-xx/policies/manual/page-1.test.yaml": bbce, spec: program_spec("us-xx/snap", scope="us-xx/policies/manual/page-1.test")},
                {},
                ["resolves to us-xx/policies/manual/page-1.test.yaml, which is not an encoded module"],
            ),
            ("tools-entry", {"tools/bbce.yaml": bbce, spec: program_spec("us-xx/snap", scope="us:tools/bbce")}, {}, ["resolves to tools/bbce.yaml, which is not an encoded module"]),
            ("test-file", {"programs/us-xx/snap/fy-2026.test.yaml": "- name: not a spec\n"}, {}, ["programs/us-xx/snap/fy-2026.test.yaml is not a ProgramSpec mapping"]),
            ("program-prefix", {"us/bulk:policies/bbce.yaml": bbce, spec: program_spec("us:bulk/snap")}, {}, ["program 'us:bulk/snap' is not <jurisdiction>/<name>"]),
            (
                "entity-injection",
                {spec: program_spec("us-xx/snap", extra="  - pattern: derived_formula\n    name: injected\n    effective_from: '2026-01-01'\n    entity: \"Household\\n    from 2026-01-01:\\n        2610\"\n    formula: snap_monthly_allotment\n")},
                {},
                ["(injected) entity 'Household\\n    from 2026-01-01:\\n        2610' is not a plain identifier"],
            ),
            (
                "unknown-pattern",
                {spec: program_spec("us-xx/snap", extra="  - pattern: raw_rule\n    name: anything\n")},
                {},
                ["(anything) uses unknown pattern 'raw_rule'"],
            ),
            (
                "negative-when-false",
                {spec: program_spec("us-xx/snap", extra="  - pattern: conditional_value\n    name: floor\n    effective_from: '2026-01-01'\n    condition: snap_eligible\n    when_true: snap_monthly_allotment\n    when_false: -24\n")},
                {},
                ["(floor) when_false carries the literal -24"],
            ),
            (
                "literal-term",
                {spec: program_spec("us-xx/snap", extra="  - pattern: sum_terms\n    name: padded\n    effective_from: '2026-01-01'\n    terms:\n      - snap_benefit\n      - 2610\n")},
                {},
                ["(padded) terms carries the literal 2610"],
            ),
        ]
        # Formatting must not hide a literal: operators, slashes, digit
        # separators, exponents, decimals, a `#` inside a string, and a
        # trailing comment glued to the amount.
        for index, (formula, literal) in enumerate([
            ("snap_poverty_line/2", "2"),
            ("snap_poverty_line-24", "24"),
            ("snap_poverty_line * 2_00", "2_00"),
            ("snap_poverty_line * 2e0", "2"),
            ("min(snap_benefit, 23.99)", "23.99"),
            ("if snap_eligible: snap_monthly_allotment else:2610#x", "2610"),
            ('if snap_eligible == " #": snap_monthly_allotment else: 2610', "2610"),
        ]):
            cases.append((
                f"literal-{index}",
                {spec: program_spec("us-xx/snap", extra=f"  - pattern: derived_formula\n    name: smuggled\n    effective_from: '2026-01-01'\n    formula: {json.dumps(formula)}\n")},
                {},
                [f"(smuggled) formula carries the literal {literal}"],
            ))
        # No formula needs a string, so quotes and backslashes are refused:
        # the engine lexes all rules as one source with escapes, and an open
        # string could otherwise hide a `#` or a literal from this scan.
        for index, (formula, character) in enumerate([
            ('if "\\" #" == "": snap_monthly_allotment else: snap_monthly_allotment + 1', '\\'),
            ("if 'x' == '", "'"),
            ('snap_benefit # "', '"'),
        ]):
            cases.append((
                f"quoted-{index}",
                {spec: program_spec("us-xx/snap", extra=f"  - pattern: derived_formula\n    name: quoted\n    effective_from: '2026-01-01'\n    formula: {json.dumps(formula)}\n")},
                {},
                [f"(quoted) formula carries a quote or backslash {character!r}; formulas take no strings"],
            ))
        for name, files, links, messages in cases:
            head = branch(root, base, name, files, links)
            for guard_programs in ("false", "true", None):
                result = precheck(root, base, head, guard_programs)
                assert result.returncode != 0, (name, result.stdout)
                for message in messages:
                    assert message in result.stderr, (name, message, result.stderr)

        # A gitlink (submodule) named like a spec is not a regular file.
        git(root, "checkout", "-q", base)
        git(root, "checkout", "-q", "-B", "gitlink-spec")
        git(root, "update-index", "--add", "--cacheinfo", f"160000,{base},programs/us-xx/sub.yaml")
        (root / "programs/us-xx/sub.yaml").mkdir(parents=True)
        git(root, "commit", "-qm", "gitlink spec")
        gitlink = git(root, "rev-parse", "HEAD")
        for guard_programs in ("false", "true"):
            result = precheck(root, base, gitlink, guard_programs)
            assert result.returncode != 0, guard_programs
            assert "programs/us-xx/sub.yaml is not a regular file" in result.stderr

        # A gitlink at an import's resolved path is a directory, not a module.
        git(root, "checkout", "-q", base)
        git(root, "checkout", "-q", "-B", "gitlink-import")
        git(root, "update-index", "--add", "--cacheinfo", f"160000,{base},regulations/sub.yaml")
        (root / "regulations/sub.yaml").mkdir(parents=True)
        write(root, spec, program_spec("us-xx/snap", scope="regulations/sub"))
        git(root, "add", spec)
        git(root, "commit", "-qm", "gitlink import")
        gitlink_import = git(root, "rev-parse", "HEAD")
        for guard_programs in ("false", "true"):
            result = precheck(root, base, gitlink_import, guard_programs)
            assert result.returncode != 0, guard_programs
            assert "entry 'regulations/sub' resolves to regulations/sub.yaml, which is not a regular file" in result.stderr

        # Atomic modules stay manifest-guarded whatever the programs opt-in says.
        for relative in (federal, statute, state):
            atomic_edit = branch(root, base, f"edit-{relative.replace('/', '-')}", {
                relative: "format: rulespec/v1\nrules: []\n# edited\n",
            })
            for guard_programs in ("false", "true", None):
                result = precheck(root, base, atomic_edit, guard_programs)
                assert result.returncode != 0, (relative, guard_programs)
                assert f"{relative} content matches no sha256" in result.stderr

        # A re-manifested atomic edit still passes under the opt-out.
        edited = "format: rulespec/v1\nrules: []\n# edited\n"
        manifested_edit = branch(root, base, "re-manifested", {
            federal: edited,
            ".axiom/encoding-manifests/regulations/7-cfr/273/9.json": manifest(federal, edited),
        })
        result = precheck(root, base, manifested_edit, "false")
        assert result.returncode == 0, result.stderr
        assert "every one carries an encoder apply manifest" in result.stdout


def test_unmanifested_precheck_requires_a_manifest_record() -> None:
    import yaml

    step = next(
        step
        for job in yaml.safe_load(WORKFLOW.read_text())["jobs"].values()
        for step in job.get("steps", [])
        if step.get("name") == "Reject unmanifested RuleSpec content"
    )

    def sha(content: str) -> str:
        return hashlib.sha256(content.encode()).hexdigest()

    def applied(*entries: tuple[str, str]) -> str:
        return json.dumps({"applied_files": [{"path": path, "sha256": digest} for path, digest in entries]})

    module = "format: rulespec/v1\nrules: []\n"
    program = (
        "program: us-xx/tanf\nperiod: 2026-01\noutputs:\n  - eligible\n"
        "scope:\n  federal:\n    - statutes/imported\n"
        "transformations:\n  - pattern: derived_formula\n    name: eligible\n"
        "    effective_from: '2026-01-01'\n    formula: imported_eligible\n"
    )
    no_record = "is recorded by no encoder apply manifest"
    no_manifest = "has no tracked encoder apply manifest"
    stale = "content matches no sha256"
    # What a mirrored manifest can say about the file beside it, and the reason
    # the atomic roots then report (None passes). A body of None writes no
    # manifest. The pinned encoders write `deleted-entry`, which carries no
    # digest; only the `deleted-marker` shape skips the compare.
    states = {
        "records": (lambda path, content: applied((path, sha(content))), None),
        "one-digest-matches": (lambda path, content: applied((path, "0" * 64), (path, sha(content))), None),
        "deleted-marker": (lambda path, content: applied((path, "deleted")), None),
        "deleted-marker-and-stale": (lambda path, content: applied((path, "0" * 64), (path, "deleted")), None),
        "deleted-entry": (lambda path, content: json.dumps({"applied_files": [{"path": path, "deleted": True}]}), stale),
        "stale-digest": (lambda path, content: applied((path, "0" * 64)), stale),
        "companion-only": (lambda path, content: applied((path.removesuffix(".yaml") + ".test.yaml", sha(content))), no_record),
        "other-module": (lambda path, content: applied(("statutes/other.yaml", sha(content))), no_record),
        "empty": (lambda path, content: applied(), no_record),
        "no-applied-files": (lambda path, content: "{}", no_record),
        "not-a-mapping": (lambda path, content: "[]", no_record),
        "malformed": (lambda path, content: "{", no_record),
        "absent": (None, no_manifest),
    }
    # Each place the step looks: the file, its mirrored manifest, and the path
    # that manifest records it under.
    atomic = [
        location
        for root in ("statutes", "regulations", "policies")
        for location in (
            (f"{root}/{{}}.yaml", f".axiom/encoding-manifests/{root}/{{}}.json", f"{root}/{{}}.yaml"),
            (f"us-xx/{root}/{{}}.yaml", f".axiom/encoding-manifests/us-xx/{root}/{{}}.json", f"us-xx/{root}/{{}}.yaml"),
            (f"us-yy/{root}/{{}}.yaml", f"us-yy/.axiom/encoding-manifests/{root}/{{}}.json", f"{root}/{{}}.yaml"),
            # A `programs` directory inside an atomic root stays atomic.
            (f"{root}/programs/{{}}.yaml", f".axiom/encoding-manifests/{root}/programs/{{}}.json", f"{root}/programs/{{}}.yaml"),
        )
    ]
    programs = [
        ("programs/us-xx/{}.yaml", ".axiom/encoding-manifests/programs/us-xx/{}.json", "programs/us-xx/{}.yaml"),
        ("us-yy/programs/{}.yaml", ".axiom/encoding-manifests/us-yy/programs/{}.json", "us-yy/programs/{}.yaml"),
        ("us-zz/programs/{}.yaml", "us-zz/.axiom/encoding-manifests/programs/{}.json", "programs/{}.yaml"),
    ]
    # A manifest whose filename mirrors nothing still covers a module, even
    # when the manifest at the mirrored path does not list it.
    unmirrored = [
        ("statutes/bundled.yaml", ".axiom/encoding-manifests/bundle.json", "statutes/bundled.yaml"),
        ("us-xx/statutes/bundled.yaml", ".axiom/encoding-manifests/bundle-xx.json", "us-xx/statutes/bundled.yaml"),
        ("us-yy/statutes/bundled.yaml", "us-yy/.axiom/encoding-manifests/bundle.json", "statutes/bundled.yaml"),
    ]

    def findings(guard_programs: str, locations: list[tuple[str, str, str]]) -> dict[str, str]:
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def write(relative: str, content: str) -> None:
                target = root / relative
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(content)

            git(root, "init", "-q", "-b", "main")
            git(root, "config", "user.email", "workflow-test@example.com")
            git(root, "config", "user.name", "Workflow Test")
            write("statutes/imported.yaml", module)
            write(".axiom/encoding-manifests/statutes/imported.json", applied(("statutes/imported.yaml", sha(module))))
            base = commit(root, "manifested base")
            for path, manifest, record in unmirrored:
                write(path, module)
                write(manifest, applied((record, sha(module))))
            write(".axiom/encoding-manifests/statutes/bundled.json", applied(("statutes/bundled.test.yaml", sha(module))))
            for location in locations:
                path, manifest, record = location
                content = program if location in programs else module
                for state, (body, _) in states.items():
                    write(path.format(state), content)
                    if body is not None:
                        write(manifest.format(state), body(record.format(state), content))
            head = commit(root, "guarded head")
            result = subprocess.run(
                ["bash", "-c", step["run"]],
                cwd=root,
                env={
                    **os.environ,
                    "BASE_SHA": base,
                    "GITHUB_SHA": head,
                    "GITHUB_REPOSITORY": "TheAxiomFoundation/rulespec-us",
                    "EVENT_NAME": "pull_request",
                    "RUN_GENERATED_GUARD": "true",
                    "GUARD_PROGRAMS_ROOT": guard_programs,
                },
                capture_output=True,
                text=True,
            )
        assert result.returncode != 0, result.stdout
        total = len(locations) * len(states) + len(unmirrored)
        assert f"of {total} guarded files, scan=diff)" in result.stderr, result.stderr
        return {
            line.split(" ", 3)[2]: line.split(" ", 3)[3]
            for line in result.stderr.splitlines()
            if line.startswith("  ")
        }

    def assert_exactly(reported: dict[str, str], expected: dict[str, str]) -> None:
        assert reported.keys() == expected.keys(), sorted(reported.keys() ^ expected.keys())
        for path, reason in expected.items():
            assert reported[path].startswith(reason), (path, reported[path])

    expected = {
        path.format(state): reason
        for path, _, _ in atomic
        for state, (_, reason) in states.items()
        if reason is not None
    }
    reported = findings("false", atomic)
    assert_exactly(reported, expected)
    # The reason names the manifest that exists without listing the module.
    assert reported["statutes/companion-only.yaml"] == (
        "is recorded by no encoder apply manifest "
        "(.axiom/encoding-manifests/statutes/companion-only.json does not list it)"
    )
    assert reported["us-yy/statutes/companion-only.yaml"] == (
        "is recorded by no encoder apply manifest "
        "(us-yy/.axiom/encoding-manifests/statutes/companion-only.json does not list it)"
    )

    # In an ordinary change, only the legacy `programs/` check takes a mirrored
    # manifest at its word. It still requires one, and still compares any digest
    # a manifest records.
    assert_exactly(findings("true", atomic + programs), expected | {
        path.format(state): reason
        for path, _, _ in programs
        for state, reason in (("deleted-entry", stale), ("stale-digest", stale), ("absent", no_manifest))
    })


def test_unmanifested_precheck_leaves_restored_trees_to_the_supervised_guard() -> None:
    import yaml

    step = next(
        step
        for job in yaml.safe_load(WORKFLOW.read_text())["jobs"].values()
        for step in job.get("steps", [])
        if step.get("name") == "Reject unmanifested RuleSpec content"
    )
    module = RollbackRewindFixture.module
    manifest = RollbackRewindFixture.manifest

    def body(*applied: dict[str, str]) -> str:
        return json.dumps({"signature": {"key_id": "key-one"}, "applied_files": list(applied)}) + "\n"

    companion_only = body({"path": module.removesuffix(".yaml") + ".test.yaml", "sha256": "1" * 64})
    stale = body({"path": module, "sha256": "0" * 64})

    def records(content: str) -> str:
        return body({"path": module, "sha256": hashlib.sha256(content.encode()).hexdigest()})

    def verdict(root: Path, base: str, head: str, event: str = "pull_request") -> subprocess.CompletedProcess:
        git(root, "checkout", "-q", "--detach", head)
        return subprocess.run(
            ["bash", "-c", step["run"]],
            cwd=root,
            env={
                **{key: value for key, value in os.environ.items() if not key.startswith("GIT_")},
                "BASE_SHA": base,
                "GITHUB_SHA": head,
                "GITHUB_REPOSITORY": "example/rulespec",
                "EVENT_NAME": event,
                "RUN_GENERATED_GUARD": "true",
                "GUARD_PROGRAMS_ROOT": "false",
            },
            capture_output=True,
            text=True,
        )

    def write(root: Path, relative: str, content: str) -> None:
        target = root / relative
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    def proved_rollback(landed: dict[str, str], repair: dict[str, str]) -> subprocess.CompletedProcess:
        """Run the step on a rollback of `repair` that the real proof admits."""
        with RollbackRewindFixture() as fixture:
            if manifest not in landed:
                (fixture.root / manifest).unlink()
            for path, content in landed.items():
                fixture.write(path, content)
            fixture.x = commit(fixture.root, "landed module")
            fixture.base = fixture.x
            fixture.api_response.write_text(json.dumps([{
                "merge_commit_sha": fixture.x,
                "merged_at": "2026-10-01T00:00:00Z",
                "base": {"ref": "main", "repo": {"full_name": "example/rulespec"}},
            }]))
            for path, content in repair.items():
                fixture.write(path, content)
            fixture.base = commit(fixture.root, "landed repair")
            fixture.retirements.append(fixture.base)
            fixture.revert()
            assert fixture.run()[0] == fixture.x
            return verdict(fixture.root, fixture.base, fixture.head)

    repaired = "module: synthetic scratch fixture\nvalue: repaired\n"
    in_place = {module: repaired, manifest: records(repaired)}
    bundle = ".axiom/encoding-manifests/bundle.json"
    other = {"path": "us/statutes/26/other.yaml", "sha256": "3" * 64}

    def in_bundle(path: str) -> dict[str, str]:
        digest = hashlib.sha256(repaired.encode()).hexdigest()
        return {path: repaired, bundle: body(other, {"path": path, "sha256": digest})}

    # Repairing a module its manifest omits, then rolling the repair back, is
    # a rollback the real proof admits, so the step must not block it.
    result = proved_rollback({manifest: companion_only}, in_place)
    assert result.returncode == 0, result.stderr

    # The same goes for a manifest beside the jurisdiction's own roots.
    nested = "us-yy/statutes/4.yaml"
    result = proved_rollback(
        {
            nested: "value: landed\n",
            "us-yy/.axiom/encoding-manifests/statutes/4.json": body({"path": "statutes/4.test.yaml", "sha256": "1" * 64}),
            bundle: body(other),
        },
        in_bundle(nested),
    )
    assert result.returncode == 0, result.stderr

    # A stale digest stays the step's finding, and so does a module with no
    # manifest, which the proof admits when a bundle recorded the repair.
    result = proved_rollback({manifest: stale}, in_place)
    assert result.returncode != 0
    assert f"{module} content matches no sha256" in result.stderr
    result = proved_rollback({bundle: body(other)}, in_bundle(module))
    assert result.returncode != 0
    assert f"{module} has no tracked encoder apply manifest" in result.stderr

    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        write(root, "README.md", "history\n")
        write(root, module, "value: landed\n")
        write(root, manifest, companion_only)
        landed = commit(root, "module its manifest omits")

        def repair(content: str) -> str:
            write(root, module, content)
            write(root, manifest, records(content))
            return commit(root, f"repair to {content}")

        def restore(from_commit: str) -> str:
            git(root, "checkout", "-q", "--detach", from_commit)
            git(root, "read-tree", "-u", "--reset", landed)
            git(root, "commit", "-qm", "restore the landed tree")
            return git(root, "rev-parse", "HEAD")

        # The window ends at the rollback proof's twentieth first-parent commit.
        tips = [landed]
        for number in range(1, 22):
            tips.append(repair(f"value: {number}\n"))
        assert verdict(root, tips[20], restore(tips[20])).returncode == 0, "twentieth ancestor"
        result = verdict(root, tips[21], restore(tips[21]))
        assert result.returncode != 0, "twenty-first ancestor"
        assert f"{module} is recorded by no encoder apply manifest" in result.stderr

        # A head with any other tree gets no allowance, even when the module
        # and its manifest match the landed tree byte for byte.
        restore(tips[1])
        write(root, "README.md", "edited with the restoration\n")
        result = verdict(root, tips[1], commit(root, "partial restoration"))
        assert result.returncode != 0
        assert f"{module} is recorded by no encoder apply manifest" in result.stderr

        # The search follows first parents, as the proof does: a tree that
        # only ever sat on a merged side branch restores nothing.
        git(root, "checkout", "-q", "-b", "side", landed)
        write(root, "side.txt", "side\n")
        side = commit(root, "side-branch tree")
        git(root, "checkout", "-q", "-b", "trunk", landed)
        repair("value: trunk\n")
        git(root, "merge", "-q", "--no-edit", side)
        merged = git(root, "rev-parse", "HEAD")
        git(root, "read-tree", "-u", "--reset", side)
        git(root, "commit", "-qm", "restore the side-branch tree")
        result = verdict(root, merged, git(root, "rev-parse", "HEAD"))
        assert result.returncode != 0
        assert f"{module} is recorded by no encoder apply manifest" in result.stderr

        # A non-fast-forward push between identical trees changes nothing at
        # the endpoints, even though the merge-base diff selects the module.
        git(root, "checkout", "-q", "--detach", tips[1])
        git(root, "read-tree", "-u", "--reset", landed)
        write(root, module, "value: divergent\n")
        git(root, "add", "-A")
        tree = git(root, "write-tree")
        first = git(root, "commit-tree", tree, "-p", tips[1], "-m", "first divergent tip")
        second = git(root, "commit-tree", tree, "-p", tips[1], "-m", "second divergent tip")
        result = verdict(root, first, second, "push")
        assert result.returncode == 0, result.stderr

        # The allowance needs a manifest to take at its word: restoring a
        # module that has none still fails.
        git(root, "checkout", "-q", "--detach", tips[1])
        (root / manifest).unlink()
        write(root, module, "value: no manifest\n")
        bare = commit(root, "module with no manifest")
        write(root, module, "value: changed\n")
        changed = commit(root, "changed module")
        git(root, "read-tree", "-u", "--reset", bare)
        git(root, "commit", "-qm", "restore the module with no manifest")
        result = verdict(root, changed, git(root, "rev-parse", "HEAD"))
        assert result.returncode != 0
        assert f"{module} has no tracked encoder apply manifest" in result.stderr

        # A root commit has no earlier tree to restore, so a push of one takes
        # the whole tree as its change set with no allowance.
        git(root, "checkout", "-q", "--orphan", "fresh", landed)
        git(root, "commit", "-qm", "root commit")
        result = verdict(root, "0" * 40, git(root, "rev-parse", "HEAD"), "push")
        assert result.returncode != 0
        assert "scan=tree)" in result.stderr
        assert f"{module} is recorded by no encoder apply manifest" in result.stderr


def test_waiver_bootstrap_uses_authenticated_head_toolchain() -> None:
    workflow = WORKFLOW.read_text()
    start = workflow.index("      - name: Enforce validation waiver ratchet")
    end = workflow.index("      - name: Reject manual RuleSpec changes")
    audit_step = workflow[start:end]
    assert 'if [ -n "$BOOTSTRAP_SHA256" ]; then' in audit_step
    assert 'cp .axiom/toolchain.toml "$protected_base_toolchain"' in audit_step


def test_retired_schema_freeze_classifies_only_plural_citations() -> None:
    workflow = WORKFLOW.read_text()
    start = workflow.index("      - name: Verify immutable retired-schema freeze")
    end = workflow.index("      - name: Fetch pinned signed corpus release object")
    freeze_step = workflow[start:end]

    assert '"corpus_citation_paths" in source_verification' in freeze_step
    assert "upstream_source_check" not in freeze_step


def test_retired_schema_prefreeze_bridge_is_fail_closed() -> None:
    workflow = WORKFLOW.read_text()
    start = workflow.index("      - name: Verify immutable retired-schema freeze")
    end = workflow.index("      - name: Fetch pinned signed corpus release object")
    freeze_step = workflow[start:end]

    assert "allow-retired-schema-prefreeze" in workflow
    assert 'default: false' in workflow
    assert "pre-freeze compatibility is restricted to rulespec-us" in freeze_step
    assert "pre-freeze compatibility requires the generated guard" in freeze_step
    assert "pre-freeze compatibility cannot be used with a freeze" in freeze_step


def test_validation_waiver_audit_is_exhaustively_partitioned_across_matrix() -> None:
    workflow = WORKFLOW.read_text()
    start = workflow.index("      - name: Enforce validation waiver ratchet")
    # Check the waiver step itself; the following base-manifest preparation
    # deliberately runs once and must not be mistaken for waiver partitioning.
    end = workflow.index("\n      - name:", start + 1)
    audit_step = workflow[start:end]

    assert "matrix.shard == needs.shards.outputs.first" not in audit_step
    assert "needs.shards.outputs.first" not in audit_step
    assert 'SHADOW_SHARD: ${{ matrix.shard }}' in audit_step
    assert 'AUDIT_PARTITION_KEYS_JSON: ${{ needs.shards.outputs.audit-partition-keys || needs.shards.outputs.matrix }}' in audit_step
    assert '--partition-key "$SHADOW_SHARD"' in audit_step
    assert '--partition-keys-json "$AUDIT_PARTITION_KEYS_JSON"' in audit_step
    assert "${{" not in audit_step.split("\n        run: |", 1)[1]
    # rulespec-us names the worker count its legs run today (the encoder's
    # default on 4-CPU runners); no leg is singled out, because round-robin
    # partitions move the expensive tariff chapters between legs.
    assert (
        "AXIOM_ENCODE_WAIVER_AUDIT_WORKERS: "
        "${{ github.repository == 'TheAxiomFoundation/rulespec-us' "
        "&& '4' || '1' }}"
    ) in audit_step
    assert "matrix.shard ==" not in audit_step.split("AXIOM_ENCODE_WAIVER_AUDIT_WORKERS:", 1)[1].split("\n", 1)[0]


def test_lane_registry_regressions_run_from_shared_workflow_entrypoint() -> None:
    """The shared CI entry point must include the lane publication regressions."""
    import ast
    from types import SimpleNamespace

    entrypoint = ast.parse(Path(__file__).read_text()).body[-1]
    calls = []

    def record_registry(command, **options):
        calls.append(("registry", command, options))

    scope = {
        **globals(),
        "__name__": "__main__",
        "main": lambda: calls.append(("main",)),
        "subprocess": SimpleNamespace(run=record_registry),
    }
    exec(compile(ast.Module(body=[entrypoint], type_ignores=[]), __file__, "exec"), scope)
    assert calls == [
        ("main",),
        ("registry", [sys.executable, str(ROOT / "scripts/test_generate_lanes.py")],
         {"check": True, "timeout": 300}),
    ]
    assert calls[1][2]["check"] is True
    assert type(calls[1][2]["timeout"]) is int
    assert (ROOT / "scripts/test_generate_lanes.py").is_file()


def run_waiver_audit_cli(
    *,
    capability: str,
    shard: str = "uk",
    probe_status: int = 0,
    audit_status: int = 0,
) -> tuple[subprocess.CompletedProcess[str], list[dict]]:
    """Run the workflow's audit shell with strict old/new CLI stand-ins."""
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    step = next(step for step in steps if step.get("name") == "Enforce validation waiver ratchet")
    shell = step["run"].split("# waiver-ratchet-python-end\n", 1)[1]
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        protected = root / "protected"
        protected.mkdir()
        workspace = root / "rulespec-uk"
        workspace.mkdir()
        calls = root / "calls.jsonl"
        # No RuleSpec fixtures are needed: the fake CLI reports the modules
        # whose runtime checks it would perform under the supplied options.
        base = root / "protected-ledger.txt"
        base.write_text("protected base ledger\n")
        changed = root / "audit-changed-paths.txt"
        changed.write_text("known-validation-gaps.yaml\n")
        supervisor = protected / "axiom-encode-signing-supervisor"
        supervisor.write_text(
            f"#!{sys.executable}\n"
            + textwrap.dedent("""\
                import json
                import os
                import sys

                args = sys.argv[1:]
                with open(os.environ["AUDIT_CALLS"], "a") as log:
                    log.write(json.dumps({"supervisor": args}) + "\\n")
                boundary = args.index("--")
                protected = os.environ["PROTECTED_RUNTIME"]
                assert args[:boundary] == [
                    "--trusted-signing-roots", protected + "/signing-trust-roots.json",
                    "--trusted-python-runtime-root", protected + "/python",
                    "--trusted-python-import-root", protected + "/python/lib/python3.14/site-packages",
                    "--trusted-python-package-root", protected + "/python/lib/python3.14/site-packages/axiom_encode",
                ], args
                command = args[boundary + 1:]
                assert command[0] == protected + "/axiom-encode", command
                os.execv(command[0], command)
                """)
        )
        encoder = protected / "axiom-encode"
        encoder.write_text(
            f"#!{sys.executable}\n"
            + textwrap.dedent("""\
                import argparse
                import json
                import os
                from pathlib import Path
                import sys

                argv = sys.argv[1:]
                with open(os.environ["AUDIT_CALLS"], "a") as log:
                    log.write(json.dumps({"cli": argv}) + "\\n")
                assert argv[:2] == ["validation-waivers", "audit"], argv
                if argv[2:] == ["--help"]:
                    status = int(os.environ["PROBE_STATUS"])
                    if status:
                        print("protected CLI probe failed", file=sys.stderr)
                        sys.exit(status)
                    if os.environ["AUDIT_CAPABILITY"] == "empty":
                        sys.exit(0)
                parser = argparse.ArgumentParser(prog="axiom-encode validation-waivers audit")
                parser.add_argument("--json", action="store_true")
                for option in (
                    "--root", "--corpus-path", "--protected-base", "--changed-paths",
                    "--axiom-rules-engine-path",
                ):
                    parser.add_argument(option, required=True)
                capability = os.environ["AUDIT_CAPABILITY"]
                if capability in {"new", "key-only"}:
                    parser.add_argument("--partition-key")
                if capability in {"new", "keys-only"}:
                    parser.add_argument("--partition-keys-json")
                args = parser.parse_args(argv[2:])
                assert args.json
                assert args.root == os.environ["GITHUB_WORKSPACE"]
                assert args.corpus_path == os.environ["AXIOM_DEPENDENCY_ROOT"] + "/axiom-corpus"
                assert args.axiom_rules_engine_path == os.environ["AXIOM_DEPENDENCY_ROOT"] + "/axiom-rules-engine"
                assert Path(args.protected_base).read_text() == "protected base ledger\\n"
                assert Path(args.changed_paths).read_text() == "known-validation-gaps.yaml\\n"
                modules = [
                    "uk/statutes/active.yaml",
                    "uk-ashford/policies/pending.yaml",
                    "uk/statutes/removed.yaml",
                ]
                key = getattr(args, "partition_key", None)
                keys = getattr(args, "partition_keys_json", None)
                if key is not None:
                    assert json.loads(keys) == ["uk", "uk-ashford"]
                    modules = [module for module in modules if module.split("/")[0] == key]
                else:
                    assert keys is None
                print(json.dumps({"checked_modules": modules}))
                sys.exit(int(os.environ["AUDIT_STATUS"]))
                """)
        )
        supervisor.chmod(0o755)
        encoder.chmod(0o755)
        shell = shell.replace("/opt/axiom-verification", str(protected))
        assert "${{" not in shell
        env = {
            **os.environ,
            "RUNNER_TEMP": str(root),
            "GITHUB_WORKSPACE": str(workspace),
            "AXIOM_DEPENDENCY_ROOT": str(root / "dependencies with spaces"),
            "AXIOM_COMPOSE_REF": "",
            "PYTHON_VERSION": "3.14",
            "SHADOW_SHARD": shard,
            "AUDIT_PARTITION_KEYS_JSON": '["uk", "uk-ashford"]',
            "PROTECTED_RUNTIME": str(protected),
            "AUDIT_CALLS": str(calls),
            "AUDIT_CAPABILITY": capability,
            "PROBE_STATUS": str(probe_status),
            "AUDIT_STATUS": str(audit_status),
            "protected_base": str(base),
            "audit_changed_paths": str(changed),
        }
        result = subprocess.run(
            ["bash", "-c", "set -euo pipefail\n" + shell],
            cwd=workspace, env=env, capture_output=True, text=True,
        )
        return result, [json.loads(line) for line in calls.read_text().splitlines()]


def test_old_waiver_audit_cli_checks_complete_ledger_on_every_shard() -> None:
    for capability in ("old", "key-only", "keys-only"):
        for shard in ("uk", "uk-ashford"):
            result, calls = run_waiver_audit_cli(capability=capability, shard=shard)
            assert result.returncode == 0, result.stderr
            assert len(calls) == 4  # Both probe and audit use the supervisor.
            assert calls[1]["cli"] == ["validation-waivers", "audit", "--help"]
            assert not any(arg.startswith("--partition-") for arg in calls[3]["cli"])
            report = json.loads(result.stdout.splitlines()[-1])
            assert report["checked_modules"] == [
                "uk/statutes/active.yaml",
                "uk-ashford/policies/pending.yaml",
                "uk/statutes/removed.yaml",
            ]
            assert "complete unpartitioned waiver audit on this shard" in result.stdout


def test_new_waiver_audit_cli_preserves_partition_arguments_and_coverage() -> None:
    checked = []
    for shard in ("uk", "uk-ashford"):
        result, calls = run_waiver_audit_cli(capability="new", shard=shard)
        assert result.returncode == 0, result.stderr
        assert len(calls) == 4
        assert calls[1]["cli"] == ["validation-waivers", "audit", "--help"]
        args = calls[3]["cli"]
        assert args[args.index("--partition-key") + 1] == shard
        assert json.loads(args[args.index("--partition-keys-json") + 1]) == ["uk", "uk-ashford"]
        assert "unpartitioned" not in result.stdout
        checked.extend(json.loads(result.stdout)["checked_modules"])
    assert sorted(checked) == [
        "uk-ashford/policies/pending.yaml",
        "uk/statutes/active.yaml",
        "uk/statutes/removed.yaml",
    ]


def test_waiver_audit_probe_fails_closed_and_audit_failure_propagates() -> None:
    for capability in ("old", "new"):
        result, calls = run_waiver_audit_cli(capability=capability, probe_status=37)
        assert result.returncode == 37, result.stderr
        assert len(calls) == 2
        assert calls[1]["cli"] == ["validation-waivers", "audit", "--help"]
        assert "capability probe failed (exit 37)" in result.stderr
        assert "unpartitioned" not in result.stdout

        result, calls = run_waiver_audit_cli(capability=capability, audit_status=41)
        assert result.returncode == 41, result.stderr
        assert len(calls) == 4
        assert "--json" in calls[3]["cli"]

    result, calls = run_waiver_audit_cli(capability="empty")
    assert result.returncode != 0
    assert len(calls) == 2
    assert "capability probe returned no help" in result.stderr
    assert "unpartitioned" not in result.stdout


def test_validation_jobs_are_bounded_in_time_and_parallelism() -> None:
    import yaml

    runner_default_minutes = 360
    # Enterprise plan (the limit was 60 when max-parallel 20 was set).
    org_concurrent_jobs = 500
    # Minutes a leg spends before a long step starts (checkouts, toolchains,
    # engine build).
    setup_allowance_minutes = 20
    legacy = WORKFLOW.with_name("validate-rulespec-legacy-pending-safe.yml")
    for path in (WORKFLOW, legacy):
        jobs = yaml.safe_load(path.read_text())["jobs"]
        for name, job in jobs.items():
            timeout = job.get("timeout-minutes")
            assert type(timeout) is int, f"{path.name}:{name} needs timeout-minutes"
            assert 0 < timeout < runner_default_minutes, (path.name, name, timeout)

        validate = jobs["validate"]
        strategy = validate["strategy"]
        # Only the current workflow runs the partitioned waiver ratchet,
        # whose 210-minute step sets its job limit.
        assert validate["timeout-minutes"] == {WORKFLOW: 240, legacy: 180}[path], path.name
        # The current workflow lets a caller opt merge groups in to
        # fail-fast (fail-fast-merge-group); every other run keeps it off.
        assert strategy["fail-fast"] == {
            WORKFLOW: "${{ inputs.fail-fast-merge-group && github.event_name == 'merge_group' }}",
            legacy: False,
        }[path], path.name
        # The current workflow takes max-parallel from the caller input
        # matrix-max-parallel (default 20, the value before the input; the
        # shards job refuses values outside 1..64). The legacy workflow keeps 20.
        if path == WORKFLOW:
            assert strategy["max-parallel"] == "${{ inputs.matrix-max-parallel }}", path.name
            document = yaml.safe_load(path.read_text())
            inputs = document[True]["workflow_call"]["inputs"]
            assert inputs["matrix-max-parallel"]["default"] == 20, path.name
            # The largest value the shards-job guard admits.
            guard = next(
                step for step in jobs["shards"]["steps"]
                if step.get("name") == "Validate the matrix max-parallel input"
            )
            bounds = re.findall(r'\[ "\$value" -gt ([0-9]+) \]', guard["run"])
            assert len(bounds) == 1, guard["run"]
            largest = int(bounds[0])
            assert largest == 64, largest
        else:
            assert strategy["max-parallel"] == 20, path.name
            largest = strategy["max-parallel"]
        # Two concurrent runs of one repository must leave hosted runners for
        # every other repository in the org.
        assert 2 * largest < org_concurrent_jobs, path.name

        step_limits = {
            step["name"]: step["timeout-minutes"]
            for step in validate["steps"]
            if "timeout-minutes" in step
        }
        assert step_limits["Validate RuleSpec YAML"] == 120, path.name
        assert step_limits["Execute RuleSpec companion tests"] == 60, path.name
        for name, limit in step_limits.items():
            assert type(limit) is int, (path.name, name)
            assert 0 < limit + setup_allowance_minutes <= validate["timeout-minutes"], (
                path.name,
                name,
                limit,
            )

    validate = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]
    ratchet = [
        step
        for step in validate["steps"]
        if step.get("name") == "Enforce validation waiver ratchet"
    ]
    assert len(ratchet) == 1
    assert ratchet[0]["timeout-minutes"] == 210


def test_parallel_validation_workers_are_bounded_and_fail_closed() -> None:
    workflow = WORKFLOW.read_text()
    start = workflow.index("      - name: Validate RuleSpec YAML")
    end = workflow.index("      - name: Execute RuleSpec companion tests")
    validate_step = workflow[start:end]

    assert "validation-workers:" in workflow
    assert "default: 1" in workflow
    assert '[[ "$VALIDATION_WORKERS" =~ ^[1-4]$ ]]' in validate_step
    # Each worker's exit status is kept, any failure fails the step, and
    # every worker log is printed.
    assert 'wait "$pid" || chunk_status=$?' in validate_step
    assert 'if [ "$chunk_status" -ne 0 ]; then\n              status=1' in validate_step
    assert 'cat "${logs[$worker]}"' in validate_step
    assert 'exit "$status"' in validate_step


def write_authorization(root: Path, *, topic: str) -> None:
    path = root / ".axiom/reviewed-migrations.json"
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(
        json.dumps(
            {
                "format": "axiom/reviewed-migrations/v1",
                "migrations": [
                    {
                        "pull_request": 911,
                        "head": topic,
                        "retired_schema_bootstrap_sha256": RETIRED,
                        "validation_waiver_bootstrap_sha256": WAIVER,
                    }
                ],
            }
        )
        + "\n"
    )


def fixture() -> tuple[tempfile.TemporaryDirectory[str], Path, str, str]:
    temp = tempfile.TemporaryDirectory()
    root = Path(temp.name)
    git(root, "init", "-q", "-b", "main")
    git(root, "config", "user.email", "workflow-test@example.com")
    git(root, "config", "user.name", "Workflow Test")
    (root / "base.txt").write_text("initial\n")
    common = commit(root, "common")
    git(root, "switch", "-qc", "topic")
    (root / "topic.txt").write_text("reviewed\n")
    topic = commit(root, "reviewed topic")
    git(root, "switch", "-q", "main")
    git(root, "reset", "--hard", common)
    write_authorization(root, topic=topic)
    base = commit(root, "authorize exact topic")
    return temp, root, base, topic


def run_authorization(
    root: Path,
    *,
    base: str,
    event: str,
    pr_head: str = "",
    pr_number: str = "911",
    github_sha: str = "",
    github_ref: str = "refs/pull/911/merge",
    pr_base_ref: str = "main",
    repository: str = "TheAxiomFoundation/rulespec-us",
    retired: str = RETIRED,
    waiver: str = WAIVER,
    guard: str = "false",
) -> subprocess.CompletedProcess[str]:
    env = {
        **os.environ,
        "AUTHORIZATION_PATH": ".axiom/reviewed-migrations.json",
        "BASE_SHA": base,
        "EVENT_NAME": event,
        "PR_BASE_REF": pr_base_ref,
        "PR_HEAD_SHA": pr_head,
        "PR_NUMBER": pr_number,
        "RETIRED_SCHEMA_BOOTSTRAP": retired,
        "VALIDATION_WAIVER_BOOTSTRAP": waiver,
        "RUN_GENERATED_GUARD": guard,
        "GITHUB_REPOSITORY": repository,
        "GITHUB_REF": github_ref,
        "GITHUB_SHA": github_sha or pr_head,
    }
    return subprocess.run(
        [sys.executable, "-c", authorization_source()],
        cwd=root,
        env=env,
        capture_output=True,
        text=True,
    )


def test_conflicted_merge_is_rejected() -> None:
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        git(root, "init", "-q", "-b", "main")
        git(root, "config", "user.email", "workflow-test@example.com")
        git(root, "config", "user.name", "Workflow Test")
        conflict = root / "conflict.txt"
        conflict.write_text("common\n")
        common = commit(root, "common")
        git(root, "switch", "-qc", "topic")
        conflict.write_text("topic\n")
        topic = commit(root, "conflicting topic")
        git(root, "switch", "-q", "main")
        git(root, "reset", "--hard", common)
        conflict.write_text("main\n")
        write_authorization(root, topic=topic)
        base = commit(root, "authorize conflicting topic")
        forged_merge = subprocess.run(
            [
                "git",
                "commit-tree",
                git(root, "rev-parse", f"{base}^{{tree}}"),
                "-p",
                base,
                "-p",
                topic,
            ],
            cwd=root,
            check=True,
            input="forged conflicted merge\n",
            capture_output=True,
            text=True,
        ).stdout.strip()
        result = run_authorization(
            root,
            base=base,
            event="push",
            github_sha=forged_merge,
            github_ref="refs/heads/main",
        )
        assert result.returncode != 0


RETIRED_ROOT_STEPS = (
    "Provision protected verification supervisor",
    "Prepare protected-base manifest audit",
)


def retired_root_block(run: str) -> str:
    lines = run.splitlines()
    start = next(i for i, line in enumerate(lines) if line.strip() == "retired_root_args=()")
    end = next(i for i in range(start, len(lines)) if lines[i].strip() == "fi")
    return "\n".join(line.strip() for line in lines[start : end + 1])


BASE_RETIRED_ROOT_GATE = "retired-root-base-gate"
# axiom-encode #1233, which added --retired-corpus-release-root to the provisioner.
RETIRED_ROOT_PROVISIONER_COMMIT = "b9d376684cfb5e86202daa3451b8fc716703ed19"


def retired_root_gate(run: str) -> str | None:
    start, end = f"# {BASE_RETIRED_ROOT_GATE}-start\n", f"# {BASE_RETIRED_ROOT_GATE}-end\n"
    lines = [line.strip() + "\n" for line in run.splitlines()]
    text = "".join(lines)
    if text.count(start) == 0 and text.count(end) == 0:
        return None
    assert (text.count(start), text.count(end)) == (1, 1), BASE_RETIRED_ROOT_GATE
    return text.split(start, 1)[1].split(end, 1)[0]


def retired_root_gate_through_array(run: str) -> str:
    """The workflow's lines from the gate's start marker through the fi that
    closes the retired-root array, so nothing between them escapes the probe."""
    lines = [line.strip() for line in run.splitlines()]
    start = lines.index(f"# {BASE_RETIRED_ROOT_GATE}-start")
    array = next(i for i in range(start, len(lines)) if lines[i] == "retired_root_args=()")
    end = next(i for i in range(array, len(lines)) if lines[i] == "fi")
    return "\n".join(lines[start : end + 1]) + "\n"


def test_retired_corpus_release_root_is_passed_only_when_set() -> None:
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    by_name = {step.get("name"): step for step in steps}
    for name in RETIRED_ROOT_STEPS:
        run = by_name[name]["run"]
        # The flag appears only inside the conditional array, never as a bare argument.
        assert run.count("--retired-corpus-release-root") == 1, name
        assert "retired_root_args=(--retired-corpus-release-root" in run, name
        assert '${retired_root_args[@]+"${retired_root_args[@]}"}' in run, name
        block = retired_root_block(run)
        gate = retired_root_gate(run)
        # Only the base audit provisions a runtime from an encoder other than
        # the pin, so only it checks that the encoder takes the flag. Here the
        # gate is bypassed as if the base encoder contains #1233;
        # test_base_audit_passes_retired_root_only_to_encoders_that_take_it
        # runs the gate itself.
        if name == "Prepare protected-base manifest audit":
            assert gate is not None, name
            assert '[ "$base_takes_retired_root" = true ]' in block, name
            block = "base_takes_retired_root=true\n" + block
        else:
            assert gate is None, name
        # Expand the array exactly as the workflow passes it to the provisioner, then
        # report the argument count and each argument, so an empty argument cannot
        # pass for no argument.
        probe = (
            block
            + '\nshow() { echo "n=$#"; for arg in "$@"; do printf "<%s>\\n" "$arg"; done; }'
            + '\nshow ${retired_root_args[@]+"${retired_root_args[@]}"}'
        )
        absent = "n=0\n"
        cases = {
            None: absent,
            "": absent,
            RETIRED: f"n=2\n<--retired-corpus-release-root>\n<{RETIRED}>\n",
        }
        for value, expected in cases.items():
            env = {k: v for k, v in os.environ.items() if k != "TRUST_RETIRED_CORPUS_RELEASE_ROOT"}
            if value is not None:
                env["TRUST_RETIRED_CORPUS_RELEASE_ROOT"] = value
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", probe],
                env=env, capture_output=True, text=True, timeout=30, check=False,
            )
            assert result.returncode == 0, (name, value, result.stderr)
            assert result.stdout == expected, (name, value, result.stdout)
    print("optional retired corpus release root: ok")


def test_base_audit_passes_retired_root_only_to_encoders_that_take_it() -> None:
    import yaml

    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    run = next(step["run"] for step in steps if step.get("name") == "Prepare protected-base manifest audit")
    gate = retired_root_gate(run)
    assert gate is not None
    assert gate.count(RETIRED_ROOT_PROVISIONER_COMMIT) == 1
    # The gate must run before the array it controls, and the array before the
    # provisioner call that expands it.
    assert run.index(f"# {BASE_RETIRED_ROOT_GATE}-end") < run.index("retired_root_args=()")
    assert run.index("retired_root_args=()") < run.index("# base-runtime-provision-start")
    with tempfile.TemporaryDirectory(prefix="retired-root-base-gate-") as directory:
        root = Path(directory)
        encoder = root / "dependencies with spaces" / "axiom-encode"
        encoder.mkdir(parents=True)
        git(encoder, "init", "-q", "-b", "main")
        git(encoder, "config", "user.name", "Workflow Test")
        git(encoder, "config", "user.email", "workflow-test@example.com")
        git(encoder, "commit", "-q", "--allow-empty", "-m", "older encoder")
        older = git(encoder, "rev-parse", "HEAD")
        git(encoder, "commit", "-q", "--allow-empty", "-m", "add the retired root flag")
        flag_commit = git(encoder, "rev-parse", "HEAD")
        git(encoder, "commit", "-q", "--allow-empty", "-m", "newer encoder")
        newer = git(encoder, "rev-parse", "HEAD")
        # The fixture repository cannot hold the real commit, so the gate tests
        # its own copy, pointed at the fixture's commit that adds the flag.
        span = retired_root_gate_through_array(run)
        assert span.count(RETIRED_ROOT_PROVISIONER_COMMIT) == 1
        fixture_span = span.replace(RETIRED_ROOT_PROVISIONER_COMMIT, flag_commit)
        probe = (
            fixture_span
            + '\nshow() { echo "n=$#"; for arg in "$@"; do printf "<%s>\\n" "$arg"; done; }'
            + '\nshow ${retired_root_args[@]+"${retired_root_args[@]}"}'
        )
        passed = f"n=2\n<--retired-corpus-release-root>\n<{RETIRED}>\n"
        cases = (
            # (base encoder ref, retired root, exit status, stdout, stderr fragment)
            (newer, RETIRED, 0, passed, ""),
            (flag_commit, RETIRED, 0, passed, ""),
            (older, RETIRED, 0,
             f"::notice::Base encoder {older} predates axiom-encode #1233; its runtime gets no retired corpus release root.\nn=0\n", ""),
            # No retired root: the gate runs no Git command at all.
            ("not-a-commit", None, 0, "n=0\n", ""),
            ("not-a-commit", "", 0, "n=0\n", ""),
            # A ref Git cannot resolve stops the audit instead of guessing.
            ("f" * 40, RETIRED, 1, "", "ManifestAuditError: base encoder #1233 ancestry check failed (status 128)"),
        )
        for ref, value, status, stdout, stderr in cases:
            env = {k: v for k, v in os.environ.items() if k != "TRUST_RETIRED_CORPUS_RELEASE_ROOT"}
            env.update({
                "BASE_DEPENDENCY_ROOT": str(encoder.parent), "BASE_ENCODER_REF": ref,
                "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            })
            if value is not None:
                env["TRUST_RETIRED_CORPUS_RELEASE_ROOT"] = value
            result = subprocess.run(
                ["bash", "-euo", "pipefail", "-c", probe],
                env=env, capture_output=True, text=True, timeout=30, check=False,
            )
            label = (ref, value)
            assert result.returncode == status, (label, result.stdout, result.stderr)
            assert result.stdout == stdout, (label, result.stdout)
            assert stderr in result.stderr, (label, result.stderr)
    print("base audit retired root gate: ok")


# GitHub turns each workflow string that contains a ${{ }} expression into one
# format() expression and rejects the whole workflow, before any job starts,
# when that expression exceeds 21,000 characters ("Exceeded max expression
# length 21000"). Strings without an expression have no such limit. The check
# keeps 1,000 characters of headroom in case this model of GitHub's conversion
# undercounts.
GITHUB_MAX_EXPRESSION_LENGTH = 21_000
EXPRESSION_LENGTH_HEADROOM = 1_000
TEMPLATE_EXPRESSION = re.compile(r"\$\{\{(.*?)\}\}", re.S)


def github_template_expression_length(value: str) -> int:
    """Return the length of the format() expression GitHub builds from a template.

    Literal text doubles quotes and braces, and each ${{ }} becomes {N} in the
    format string plus one argument.
    """
    literal: list[str] = []
    arguments: list[str] = []
    position = 0
    for index, match in enumerate(TEMPLATE_EXPRESSION.finditer(value)):
        text = value[position:match.start()]
        literal.append(text.replace("'", "''").replace("{", "{{").replace("}", "}}"))
        literal.append("{%d}" % index)
        arguments.append(match.group(1).strip())
        position = match.end()
    text = value[position:]
    literal.append(text.replace("'", "''").replace("{", "{{").replace("}", "}}"))
    return len("format('" + "".join(literal) + "'" + "".join(", " + argument for argument in arguments) + ")")


def test_workflow_expression_templates_fit_github_limit() -> None:
    import yaml

    assert github_template_expression_length("a'{b}${{ x }}") == len("format('a''{{b}}{0}', x)")
    assert github_template_expression_length("${{ x }}-${{ y }}") == len("format('{0}-{1}', x, y)")
    limit = GITHUB_MAX_EXPRESSION_LENGTH - EXPRESSION_LENGTH_HEADROOM
    workflows = sorted((ROOT / ".github/workflows").glob("*.y*ml"))
    assert WORKFLOW in workflows
    checked = 0
    for path in workflows:
        pending = [yaml.compose(path.read_text(), Loader=yaml.SafeLoader)]
        while pending:
            node = pending.pop()
            if isinstance(node, yaml.MappingNode):
                for key, value in node.value:
                    pending.extend((key, value))
            elif isinstance(node, yaml.SequenceNode):
                pending.extend(node.value)
            elif isinstance(node, yaml.ScalarNode) and "${{" in node.value:
                checked += 1
                length = github_template_expression_length(node.value)
                assert length <= limit, (
                    f"{path.relative_to(ROOT)}:{node.start_mark.line + 1}: a string with ${{{{ }}}} expands to a "
                    f"{length}-character expression; GitHub rejects more than {GITHUB_MAX_EXPRESSION_LENGTH}. "
                    "Pass the value through env: so the script carries no expression."
                )
    assert checked
    print(f"workflow expression templates: {checked} within GitHub's length limit")


def test_whole_repo_oracle_coverage_fails_on_empty_only_on_opt_in() -> None:
    import shutil

    import yaml

    workflow = yaml.safe_load(WORKFLOW.read_text())
    inputs = workflow.get("on", workflow.get(True))["workflow_call"]["inputs"]
    flag = inputs["oracle-coverage-fail-on-empty"]
    assert flag["type"] == "boolean", flag
    assert flag["required"] is False and flag["default"] is False, flag
    steps = {step.get("name"): step for step in workflow["jobs"]["validate"]["steps"]}
    step = steps["Validate PolicyEngine oracle coverage classification"]
    assert step["env"] == {
        "ORACLE_COVERAGE_FAIL_ON_EMPTY": "${{ inputs.oracle-coverage-fail-on-empty }}",
        # split-legs: the whole-repo check runs in chunk 1 only
        # (scripts/test_split_legs.py); unset, it runs as before.
        "SPLIT_LEGS_CHUNK": "${{ steps.resolve_roots.outputs.split-chunk }}",
    }, step["env"]
    assert "${{" not in step["run"]
    bash = shutil.which("bash")
    assert bash, "bash is required"
    with tempfile.TemporaryDirectory() as raw:
        temp = Path(raw)
        stubs = temp / "bin"
        stubs.mkdir()
        argv_log = temp / "argv"
        (stubs / "python").write_text("#!/bin/sh\nexit 0\n")
        (stubs / "axiom-encode").write_text(
            f'#!/bin/sh\nprintf \'%s\\n\' "$@" > {shlex.quote(str(argv_log))}\n'
        )
        for stub in stubs.iterdir():
            stub.chmod(0o755)
        for value, opted_in in (("true", True), ("false", False), ("", False)):
            argv_log.unlink(missing_ok=True)
            env = {
                "PATH": f"{stubs}:/usr/bin:/bin",
                "GITHUB_WORKSPACE": str(temp),
                "ORACLE_COVERAGE_FAIL_ON_EMPTY": value,
            }
            subprocess.run([bash, "-c", step["run"]], env=env, check=True, timeout=60)
            # Compare the whole ordered argument list. The stub writes one
            # argument per line, so an extra empty argument shows up as an
            # extra empty line and an unexpected option as an extra line.
            expected = [
                "oracle-coverage",
                "--root",
                str(temp),
                "--fail-on-unmapped",
                "--fail-on-untested-comparable",
                *(["--fail-on-empty"] if opted_in else []),
                "--limit",
                "50",
            ]
            text = argv_log.read_text()
            assert text.endswith("\n"), (value, text)
            argv = text[:-1].split("\n")
            assert argv == expected, (value, argv, expected)
    print("whole-repo oracle coverage: --fail-on-empty only on opt-in")


def main() -> None:
    if any(argument != "--selectors-only" for argument in sys.argv[1:]):
        raise SystemExit("usage: test_validate_rulespec_workflow.py [--selectors-only]")
    run_selector_tests()
    if "--selectors-only" in sys.argv[1:]:
        return
    test_workflow_expression_templates_fit_github_limit()
    test_retired_corpus_release_root_is_passed_only_when_set()
    test_base_audit_passes_retired_root_only_to_encoders_that_take_it()
    test_caller_scalar_loader_matches_ruleset_guard()
    test_literal_numeric_looking_pins_keep_exact_string_identity()
    test_binding_rejects_caller_pin_lines_outside_printable_ascii_lf()
    test_literal_pin_only_binds_proposed_pin_and_selects_every_target()
    test_table_pin_only_binds_proposed_pin_and_selects_every_target()
    test_proposed_pin_exception_rejects_content_and_helper_changes()
    test_pin_changes_with_other_files_cannot_skip_proposed_pin_audit()
    test_indirect_script_encoder_pin_cannot_validate_changed_module()
    test_reusable_workflow_input_default_cannot_validate_changed_module()
    test_reusable_workflow_env_pin_cannot_validate_changed_module()
    test_every_effective_dependency_matches_protected_workflow_toolchain()
    test_protected_workflow_toolchain_fails_closed()
    test_pin_only_candidate_uses_protected_base_and_landed_pin_uses_new_base()
    test_legacy_literal_workflow_inputs_preserve_old_encoder_compatibility()
    test_workflow_input_protection_precedes_dependency_checkout()
    test_dependency_checkout_protection_rejects_early_install_and_unbound_refs()
    test_protected_workflow_yaml_cannot_disguise_active_composer()
    test_protected_workflow_inputs_reject_untrusted_event_sources()
    test_protected_workflow_input_imports_ignore_candidate_python()
    print("protected effective workflow inputs: regression checks passed")
    test_workflow_edits_without_dependency_pin_changes_use_changed_guard()
    test_manifest_audit_flag_tracks_actual_dependency_and_validator_refs()
    test_corpus_release_metadata_companion_preserves_proposed_pin_binding()
    test_legacy_binding_validator_adoption_keeps_encoder_pin_and_enables_ratchet()
    test_corpus_placement_runs_before_supervised_gates_with_step_only_credentials()
    test_pre_switch_corpus_skips_placement_without_invoking_old_encoder()
    test_post_switch_corpus_rejects_encoder_without_corpus_fetch()
    test_post_switch_corpus_places_pinned_release_with_read_credentials()
    test_post_switch_corpus_accepts_local_artifacts_without_credentials()
    test_post_switch_corpus_fetch_failure_preserves_missing_artifact_diagnostic()
    test_corpus_placement_reruns_after_transient_r2_failures()
    test_corpus_placement_gives_up_after_three_transient_runs()
    test_corpus_placement_never_reruns_a_failure_no_rerun_can_fix()
    test_corpus_placement_checks_integrity_before_each_run_and_stops_on_a_failed_check()
    test_corpus_placement_stops_when_its_checkpoint_fails()
    test_corpus_placement_checkpoints_partial_placements_under_the_real_integrity_check()
    test_corpus_release_object_fetches_retry_and_still_verify()
    test_release_object_fetch_bounds_agree_and_leave_room_for_every_retry()
    test_pinned_release_registry_headers()
    test_protected_base_and_earlier_release_registry_headers()
    test_release_object_fetch_retries_transient_failures_and_still_verifies_over_https()
    test_protected_base_placement_reruns_the_same_way_with_its_credentials()
    print("pinned corpus placement: 18 regression checks passed")
    test_waiver_ratchet_rejects_invalid_ledger_schema()
    test_waiver_ratchet_metadata_comparisons_are_type_strict()
    test_waiver_ratchet_growth_entry_shape_property()
    test_release_pin_companion_requires_strict_retirement()
    test_release_pin_companion_accepts_exact_staged_consumption()
    run_rollback_rewind_tests()
    test_generated_guard_resolves_scheduled_base_to_exact_commit()
    test_unmanifested_precheck_guards_programs_only_on_opt_in()
    test_whole_repo_oracle_coverage_fails_on_empty_only_on_opt_in()
    test_unmanifested_precheck_requires_a_manifest_record()
    test_unmanifested_precheck_leaves_restored_trees_to_the_supervised_guard()
    test_parallel_validation_workers_are_bounded_and_fail_closed()
    test_validation_jobs_are_bounded_in_time_and_parallelism()
    test_validation_waiver_audit_is_exhaustively_partitioned_across_matrix()
    test_lane_registry_regressions_run_from_shared_workflow_entrypoint()
    test_old_waiver_audit_cli_checks_complete_ledger_on_every_shard()
    test_new_waiver_audit_cli_preserves_partition_arguments_and_coverage()
    test_waiver_audit_probe_fails_closed_and_audit_failure_propagates()
    print("waiver audit CLI compatibility: 13 regression cases passed")
    test_retired_schema_freeze_classifies_only_plural_citations()
    test_retired_schema_prefreeze_bridge_is_fail_closed()
    test_pending_waiver_requires_exact_digest_only_toolchain_companion()
    test_waiver_bootstrap_uses_authenticated_head_toolchain()
    temp, root, base, topic = fixture()
    try:
        ordinary = run_authorization(
            root,
            base=base,
            event="pull_request",
            pr_head=topic,
            retired="",
            waiver="",
            guard="true",
        )
        assert ordinary.returncode == 0, ordinary.stderr
        assert ordinary.stdout.splitlines() == ["authorized=false", "candidate="]

        approved = run_authorization(
            root, base=base, event="pull_request", pr_head=topic
        )
        assert approved.returncode == 0, approved.stderr
        assert approved.stdout.splitlines() == [
            "authorized=true",
            f"candidate={topic}",
        ]

        wrong_head = run_authorization(
            root, base=base, event="pull_request", pr_head=base
        )
        assert wrong_head.returncode != 0
        wrong_base = run_authorization(
            root,
            base=base,
            event="pull_request",
            pr_head=topic,
            pr_base_ref="release",
        )
        assert wrong_base.returncode != 0
        wrong_digest = run_authorization(
            root,
            base=base,
            event="pull_request",
            pr_head=topic,
            waiver="3" * 64,
        )
        assert wrong_digest.returncode != 0
        wrong_retired = run_authorization(
            root,
            base=base,
            event="pull_request",
            pr_head=topic,
            retired="3" * 64,
        )
        assert wrong_retired.returncode != 0
        wrong_pr = run_authorization(
            root,
            base=base,
            event="pull_request",
            pr_head=topic,
            pr_number="912",
        )
        assert wrong_pr.returncode != 0
        wrong_repository = run_authorization(
            root,
            base=base,
            event="pull_request",
            pr_head=topic,
            repository="example/fork",
        )
        assert wrong_repository.returncode != 0

        authorization = root / ".axiom/reviewed-migrations.json"
        duplicate = authorization.read_text().replace(
            f'"head": "{topic}"',
            f'"head": "{"0" * 40}", "head": "{topic}"',
        )
        authorization.write_text(duplicate)
        duplicate_base = commit(root, "duplicate authorization key")
        duplicate_result = run_authorization(
            root, base=duplicate_base, event="pull_request", pr_head=topic
        )
        assert duplicate_result.returncode != 0

        authorization.write_text("{\"format\":")
        malformed_base = commit(root, "malformed authorization")
        malformed_result = run_authorization(
            root, base=malformed_base, event="pull_request", pr_head=topic
        )
        assert malformed_result.returncode != 0

        write_authorization(root, topic=topic)
        authorization.write_bytes(authorization.read_text().encode("utf-16"))
        utf16_base = commit(root, "non-UTF-8 authorization")
        utf16_result = run_authorization(
            root, base=utf16_base, event="pull_request", pr_head=topic
        )
        assert utf16_result.returncode != 0

        authorization.unlink()
        target = root / "authorization-target.json"
        target.write_text("{}\n")
        authorization.symlink_to(Path("..") / target.name)
        symlink_base = commit(root, "symlink authorization")
        symlink_result = run_authorization(
            root, base=symlink_base, event="pull_request", pr_head=topic
        )
        assert symlink_result.returncode != 0

        git(root, "switch", "-q", "main")
        git(root, "reset", "--hard", base)
        non_merge = run_authorization(
            root,
            base=base,
            event="push",
            github_sha=topic,
            github_ref="refs/heads/main",
        )
        assert non_merge.returncode != 0

        altered_tree = subprocess.run(
            [
                "git",
                "commit-tree",
                git(root, "rev-parse", f"{base}^{{tree}}"),
                "-p",
                base,
                "-p",
                topic,
            ],
            cwd=root,
            check=True,
            input="altered merge tree\n",
            capture_output=True,
            text=True,
        ).stdout.strip()
        altered_result = run_authorization(
            root,
            base=base,
            event="push",
            github_sha=altered_tree,
            github_ref="refs/heads/main",
        )
        assert altered_result.returncode != 0

        octopus = subprocess.run(
            [
                "git",
                "commit-tree",
                git(root, "rev-parse", f"{base}^{{tree}}"),
                "-p",
                base,
                "-p",
                topic,
                "-p",
                duplicate_base,
            ],
            cwd=root,
            check=True,
            input="octopus\n",
            capture_output=True,
            text=True,
        ).stdout.strip()
        octopus_result = run_authorization(
            root,
            base=base,
            event="push",
            github_sha=octopus,
            github_ref="refs/heads/main",
        )
        assert octopus_result.returncode != 0

        git(root, "merge", "--no-ff", "-qm", "merge reviewed topic", topic)
        merge = git(root, "rev-parse", "HEAD")
        approved_push = run_authorization(
            root,
            base=base,
            event="push",
            github_sha=merge,
            github_ref="refs/heads/main",
        )
        assert approved_push.returncode == 0, approved_push.stderr
        wrong_first_parent = run_authorization(
            root,
            base=git(root, "rev-parse", f"{base}^"),
            event="push",
            github_sha=merge,
            github_ref="refs/heads/main",
        )
        assert wrong_first_parent.returncode != 0

        (root / "later.txt").write_text("later\n")
        later_base = commit(root, "later base")
        replay_tree = git(root, "rev-parse", f"{later_base}^{{tree}}")
        replay = subprocess.run(
            ["git", "commit-tree", replay_tree, "-p", later_base, "-p", topic],
            cwd=root,
            check=True,
            input="replay\n",
            capture_output=True,
            text=True,
        ).stdout.strip()
        replayed = run_authorization(
            root,
            base=later_base,
            event="push",
            github_sha=replay,
            github_ref="refs/heads/main",
        )
        assert replayed.returncode != 0
    finally:
        temp.cleanup()

    test_conflicted_merge_is_rejected()

    workflow = WORKFLOW.read_text()
    assert "migration-authorization-path" in workflow
    assert "bootstrap is not bound to an exact protected authorization" in workflow
    print("exact reviewed-migration authorization: ok")


if __name__ == "__main__":
    main()
    # Keep registry regressions in the existing shared-workflow CI entry point.
    subprocess.run([sys.executable, str(ROOT / "scripts/test_generate_lanes.py")], check=True, timeout=300)

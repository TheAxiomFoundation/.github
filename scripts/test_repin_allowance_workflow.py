"""Tests of the staged re-pin manifest allowance in validate-rulespec.yml.

The encoder (axiom-encode repin-allowance) decides what a record admits; these
tests prove the workflow's side: the record and toolchains are read from Git
objects of the protected base and the validated commit, the lifecycle check
runs whenever either side holds a record, and the manifest audit ratchet
admits only what the encoder returns for single literal diagnostics, and
nothing when the call fails.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/validate-rulespec.yml"
STEP = "Reject manual RuleSpec changes"
CHECK = "Check staged re-pin manifest allowances"
RECORD = ".axiom/repin-manifest-allowances.yaml"
MANIFEST_PATH = ".axiom/encoding-manifests/us/regulations/7-cfr/273/4.json"
# sha256 of rulespec-us .axiom/repin-manifest-allowances.yaml (7 CFR 273.4).
LISTED = "940ecdf849bf8bcf510995ab8fa03b65f7a2b8dc6eb67875e4ca08e366142b44"
ISSUE = ".axiom/encoding-manifests/us/regulations/7-cfr/273/4.json source_attestation.row does not match"
OTHER = ".axiom/encoding-manifests/us/regulations/7-cfr/273/4.json source_attestation.source_sha256 does not match"


def steps() -> list[dict]:
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]


def step(name: str) -> dict:
    return next(item for item in steps() if item.get("name") == name)


def step_run(name: str = STEP) -> str:
    return step(name)["run"]


def between(text: str, start: str, end: str) -> str:
    return text[text.index(start) : text.index(end) + len(end)]


def ratchet_script() -> str:
    run = step_run()
    body = run.split("<<'PYRATCHET'\n", 1)[1]
    return body.split("\nPYRATCHET", 1)[0]


def git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], check=True, capture_output=True, text=True
    ).stdout.strip()


class WorkflowShape(unittest.TestCase):
    def test_check_runs_before_the_carry_placement_and_the_guard(self) -> None:
        names = [item.get("name") for item in steps()]
        at = names.index(CHECK)
        self.assertEqual(names[at + 1 : at + 3], ["Stage the carry base-release placement", STEP])
        self.assertEqual(step(CHECK)["if"], step(STEP)["if"])
        ids = [item.get("id") for item in steps()]
        self.assertLess(ids.index("rollback_rewind"), at)

    def test_check_uses_the_guard_comparison_base(self) -> None:
        mine = between(step_run(CHECK), "# repin-allowance-base-ref-start", "# repin-allowance-base-ref-end")
        guard = between(step_run(), "# generated-guard-base-ref-start", "# generated-guard-base-ref-end")
        strip = lambda text: text.split("\n", 1)[1].rsplit("\n", 1)[0]  # noqa: E731
        self.assertEqual(strip(mine), strip(guard))
        self.assertEqual(step(CHECK)["env"]["EFFECTIVE_BASE"], step(STEP)["env"]["EFFECTIVE_BASE"])

    def test_ratchet_reads_the_checked_directory(self) -> None:
        self.assertEqual(step(STEP)["env"]["REPIN_ALLOWANCE_DIR"], "${{ runner.temp }}/repin-allowance")
        self.assertIn('REPIN_ALLOWANCE_DIR="$RUNNER_TEMP/repin-allowance"', step_run(CHECK))

    def test_record_and_toolchains_are_read_from_git_objects(self) -> None:
        block = between(step_run(CHECK), "# repin-allowance-start", "# repin-allowance-end")
        self.assertIn('git -C "$GITHUB_WORKSPACE" show "$revision:$allowance_path"', block)
        self.assertIn('git -C "$GITHUB_WORKSPACE" show "$revision:.axiom/toolchain.toml"', block)
        self.assertIn('revision="$base_ref"', block)
        self.assertNotIn("$GITHUB_WORKSPACE/$allowance_path", block)
        self.assertNotIn("BASE_RULESPEC_ROOT", block)

    def test_the_encoder_runs_under_the_signing_supervisor(self) -> None:
        block = between(step_run(CHECK), "# repin-allowance-start", "# repin-allowance-end")
        self.assertIn("/opt/axiom-verification/axiom-encode-signing-supervisor", block)
        self.assertIn("-- /opt/axiom-verification/axiom-encode repin-allowance", block)

    def test_admission_sits_between_the_issue_sets_and_the_failure(self) -> None:
        script = ratchet_script()
        self.assertLess(script.index("added = after - before"), script.index("added -= staged_allowance_admitted(added)"))
        self.assertLess(script.index("added -= staged_allowance_admitted(added)"), script.index("if added:"))


class LifecycleBlock(unittest.TestCase):
    """Run the step's block in a scratch repository with a stub encoder."""

    def run_block(
        self,
        base_record: bytes | None,
        head_record: bytes | None,
        *,
        symlink=False,
        event="pull_request",
        manifest: bytes | None = None,
    ):
        tmp = Path(tempfile.mkdtemp())
        repo = tmp / "repo"
        repo.mkdir()
        git(repo, "init", "-q")
        git(repo, "config", "user.email", "t@example.invalid")
        git(repo, "config", "user.name", "t")
        (repo / ".axiom").mkdir()
        (repo / ".axiom/toolchain.toml").write_text('[toolchain]\naxiom_corpus_release = "a"\n')
        if base_record is not None:
            (repo / RECORD).write_bytes(base_record)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "base")
        base = git(repo, "rev-parse", "HEAD")
        (repo / ".axiom/toolchain.toml").write_text('[toolchain]\naxiom_corpus_release = "b"\n')
        if manifest is not None:
            (repo / MANIFEST_PATH).parent.mkdir(parents=True, exist_ok=True)
            (repo / MANIFEST_PATH).write_bytes(manifest)
        if (repo / RECORD).exists():
            (repo / RECORD).unlink()
        if head_record is not None:
            if symlink:
                (repo / RECORD).symlink_to("toolchain.toml")
            else:
                (repo / RECORD).write_bytes(head_record)
        git(repo, "add", "-A")
        git(repo, "commit", "-qm", "head")
        head = git(repo, "rev-parse", "HEAD")
        block = between(step_run(CHECK), "# repin-allowance-start", "# repin-allowance-end")
        block = block.replace("${{ inputs.python-version }}", "3.13")
        block = block.replace("${{ github.event_name }}", event)
        self.assertNotIn("${{", block)
        script = (
            "set -euo pipefail\n"
            f'bash() {{ if [ "$2" = manifests ]; then echo {MANIFEST_PATH}; '
            f'printf "%s\\n" "$@" > "{tmp}/listed"; return; fi; '
            f'printf "%s\\n" "$@" > "{tmp}/called"; }}\n'
            f'base_ref="{base}"\nGITHUB_SHA="{head}"\nGITHUB_WORKSPACE="{repo}"\nRUNNER_TEMP="{tmp}"\n' + block
        )
        result = subprocess.run(["/bin/bash", "-c", script], cwd=repo, capture_output=True, text=True)
        return tmp, result

    def test_no_record_on_either_side_runs_nothing(self) -> None:
        tmp, result = self.run_block(None, None)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((tmp / "called").exists())
        self.assertEqual(json.loads((tmp / "repin-allowance/changed.json").read_text()), [".axiom/toolchain.toml"])

    def test_base_record_comes_from_the_base_commit(self) -> None:
        tmp, result = self.run_block(b"base bytes\n", b"head bytes\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        folder = tmp / "repin-allowance"
        self.assertEqual((folder / "base.yaml").read_bytes(), b"base bytes\n")
        self.assertEqual((folder / "head.yaml").read_bytes(), b"head bytes\n")
        self.assertIn('axiom_corpus_release = "a"', (folder / "base-toolchain.toml").read_text())
        self.assertIn('axiom_corpus_release = "b"', (folder / "head-toolchain.toml").read_text())
        called = (tmp / "called").read_text().split("\n")
        self.assertEqual(called[1], "check-change")
        self.assertIn("--base-allowances", called)
        self.assertIn("--head-allowances", called)

    def test_a_record_added_by_the_head_is_checked(self) -> None:
        tmp, result = self.run_block(None, b"head bytes\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        called = (tmp / "called").read_text().split("\n")
        self.assertNotIn("--base-allowances", called)
        self.assertFalse((tmp / "repin-allowance/base.yaml").exists())

    def test_a_symlinked_record_fails(self) -> None:
        _tmp, result = self.run_block(None, b"x", symlink=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("must be a regular file", result.stderr)

    def test_named_manifests_are_read_from_the_validated_commit(self) -> None:
        tmp, result = self.run_block(b"base\n", b"head\n", manifest=b"stale manifest\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        folder = tmp / "repin-allowance"
        self.assertEqual((folder / "head-manifests" / MANIFEST_PATH).read_bytes(), b"stale manifest\n")
        listed = (tmp / "listed").read_text().split("\n")
        self.assertEqual(listed[1], "manifests")
        self.assertIn(str(folder / "base.yaml"), listed)
        called = (tmp / "called").read_text().split("\n")
        self.assertIn("--base-toolchain", called)
        self.assertIn("--head-manifest-root", called)

    def test_an_absent_manifest_is_not_invented(self) -> None:
        tmp, result = self.run_block(b"base\n", b"head\n")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((tmp / "repin-allowance" / "head-manifests" / MANIFEST_PATH).exists())

    def test_pull_request_target_with_a_record_is_refused(self) -> None:
        _tmp, result = self.run_block(b"base\n", b"head\n", event="pull_request_target")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("pull_request_target", result.stderr)

    def test_pull_request_target_without_a_record_is_untouched(self) -> None:
        tmp, result = self.run_block(None, None, event="pull_request_target")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((tmp / "called").exists())


class RatchetAdmission(unittest.TestCase):
    """Run the ratchet's Python with a stub encoder command."""

    def run_ratchet(
        self,
        added,
        admitted,
        *,
        base_record=True,
        encoder_status=0,
        encoder_out=None,
        listed=LISTED,
    ):
        tmp = Path(tempfile.mkdtemp())
        folder = tmp / "repin-allowance"
        folder.mkdir()
        if base_record:
            (folder / "base.yaml").write_text("record\n")
        out = encoder_out if encoder_out is not None else json.dumps({"admitted": admitted, "reasons": []})
        (tmp / "out.json").write_text(out)
        (folder / "run.sh").write_text(
            f'printf "%s\\n" "$@" > "{tmp}/argv"\ncat "{tmp}/out.json"\nexit {encoder_status}\n'
        )
        (tmp / "base.json").write_text(json.dumps({"passed": True, "issues": []}))
        (tmp / "head.json").write_text(json.dumps({"passed": not added, "issues": added}))
        result = subprocess.run(
            [sys.executable, "-I", "-", str(tmp / "base.json"), "0", str(tmp / "head.json"),
             "1" if added else "0", "/base", "/head", "/bdeps", "/hdeps"],
            input=ratchet_script(), capture_output=True, text=True,
            env={**os.environ, "REPIN_ALLOWANCE_DIR": str(folder), "REPIN_ALLOWANCE_RECORD_SHA256S": listed},
        )  # fmt: skip
        return tmp, result

    def test_admitted_issue_passes(self) -> None:
        tmp, result = self.run_ratchet([ISSUE], [ISSUE])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("Admitted by the staged re-pin allowance", result.stdout)
        self.assertEqual(json.loads((tmp / "repin-allowance/added.json").read_text()), [ISSUE])
        argv = (tmp / "argv").read_text().split("\n")
        self.assertEqual(argv[0], "admit")
        self.assertIn("--head-manifest-root", argv)
        self.assertEqual(argv[argv.index("--allowed-record-sha256") + 1], LISTED)

    def test_an_issue_the_encoder_does_not_admit_fails(self) -> None:
        _tmp, result = self.run_ratchet([ISSUE, OTHER], [ISSUE])
        self.assertEqual(result.returncode, 1)
        self.assertIn(OTHER, result.stderr)

    def test_without_a_base_record_nothing_is_admitted(self) -> None:
        tmp, result = self.run_ratchet([ISSUE], [ISSUE], base_record=False)
        self.assertEqual(result.returncode, 1)
        self.assertFalse((tmp / "argv").exists())

    def test_a_failed_encoder_call_admits_nothing(self) -> None:
        _tmp, result = self.run_ratchet([ISSUE], [ISSUE], encoder_status=2)
        self.assertEqual(result.returncode, 1)
        self.assertIn("nothing admitted", result.stderr)
        self.assertIn("merge group of one", result.stderr)

    def test_an_unparseable_encoder_answer_admits_nothing(self) -> None:
        _tmp, result = self.run_ratchet([ISSUE], [ISSUE], encoder_out="not json")
        self.assertEqual(result.returncode, 1)

    def test_an_admitted_text_that_was_not_added_admits_nothing(self) -> None:
        _tmp, result = self.run_ratchet([ISSUE], [OTHER])
        self.assertEqual(result.returncode, 1)

    def test_a_path_diagnostic_is_never_admissible(self) -> None:
        issue = "/head/us/x.yaml cannot be read safely: Could not safely open encoder apply manifest: /head/y"
        tmp, result = self.run_ratchet([issue], [issue])
        self.assertEqual(result.returncode, 1)
        self.assertEqual(json.loads((tmp / "repin-allowance/added.json").read_text()), [])

    def test_without_a_listed_digest_nothing_is_admitted(self) -> None:
        for listed in ("", "not-a-digest", LISTED + " zz"):
            tmp, result = self.run_ratchet([ISSUE], [ISSUE], listed=listed)
            self.assertEqual(result.returncode, 1)
            self.assertFalse((tmp / "argv").exists())

    def test_the_listed_digest_is_the_real_record(self) -> None:
        env = step(STEP)["env"]["REPIN_ALLOWANCE_RECORD_SHA256S"]
        self.assertEqual(env.split(), [LISTED])

    def test_no_new_issue_never_calls_the_encoder(self) -> None:
        tmp, result = self.run_ratchet([], [])
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((tmp / "argv").exists())


if __name__ == "__main__":
    unittest.main()

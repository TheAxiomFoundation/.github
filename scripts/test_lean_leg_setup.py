"""Tests for the opt-in `lean-leg-setup` input of validate-rulespec.yml.

The input must shorten setup without removing a check: the corpus ancestry
proof still refuses a pin that is not on the default branch, only the corpus
history is fetched without file contents, and the disk cleanup removes the
same paths."""
import os
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/validate-rulespec.yml"
TEXT = WORKFLOW.read_text()
DATA = yaml.safe_load(TEXT)
INPUTS = DATA[True]["workflow_call"]["inputs"]
STEPS = DATA["jobs"]["validate"]["steps"]
NAMES = [step.get("name") for step in STEPS]
AUTH = STEPS[NAMES.index("Authenticate dependency commits")]
DISK = STEPS[NAMES.index("Free runner disk space")]


def git(*args, cwd=None):
    return subprocess.run(["git", *args], cwd=cwd, check=True, capture_output=True, text=True).stdout.strip()


def verifier_functions():
    run = AUTH["run"]
    start = run.index("# network-retry-start")
    end = run.index('verify_ancestor "${AXIOM_DEPENDENCY_ROOT}/axiom-encode"')
    return run[start:end]


class Repository:
    """An origin with a protected main and a side commit, and a shallow checkout."""

    def __init__(self, base):
        self.origin = base / "origin"
        self.origin.mkdir()
        git("init", "-q", "-b", "main", cwd=self.origin)
        git("config", "uploadpack.allowFilter", "true", cwd=self.origin)
        git("config", "uploadpack.allowAnySHA1InWant", "true", cwd=self.origin)
        for number in range(4):
            (self.origin / "data.json").write_text("x" * 50000 + str(number))
            git("add", ".", cwd=self.origin)
            git("-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qm", f"c{number}", cwd=self.origin)
        self.old = git("rev-list", "--max-parents=0", "HEAD", cwd=self.origin)
        self.main = git("rev-parse", "HEAD", cwd=self.origin)
        git("checkout", "-q", "-b", "side", cwd=self.origin)
        (self.origin / "data.json").write_text("side")
        git("-c", "user.email=t@e", "-c", "user.name=t", "commit", "-qam", "side", cwd=self.origin)
        self.side = git("rev-parse", "HEAD", cwd=self.origin)
        git("checkout", "-q", "main", cwd=self.origin)

    def checkout(self, base, name, sha):
        target = base / name
        target.mkdir()
        git("init", "-q", cwd=target)
        git("remote", "add", "origin", "file://" + str(self.origin), cwd=target)
        git("fetch", "-q", "--depth=1", "origin", sha, cwd=target)
        git("checkout", "-q", "--detach", "FETCH_HEAD", cwd=target)
        return target


def verify(repo, sha, *, lean, mode=""):
    script = "set -euo pipefail\n" + verifier_functions() + f'\nverify_ancestor "{repo}" "{sha}" {mode}\n'
    env = {**os.environ, "LEAN_LEG_SETUP": "true" if lean else "false"}
    return subprocess.run(["bash", "-c", script], env=env, capture_output=True, text=True)


class AncestryProof(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.base = Path(self.temp.name)
        self.repository = Repository(self.base)

    def tearDown(self):
        self.temp.cleanup()

    def test_lean_corpus_history_has_no_file_contents_and_is_complete(self):
        checkout = self.repository.checkout(self.base, "corpus", self.repository.old)
        result = verify(checkout, self.repository.old, lean=True, mode="commits-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(git("config", "--get", "remote.origin.partialclonefilter", cwd=checkout), "blob:none")
        self.assertEqual(git("rev-parse", "--is-shallow-repository", cwd=checkout), "false")
        # The checkout keeps every file of the pin.
        self.assertEqual(git("status", "--porcelain", cwd=checkout), "")
        self.assertTrue((checkout / "data.json").read_text().endswith("0"))

    def test_known_bad_a_pin_off_the_default_branch_still_fails_in_lean_mode(self):
        checkout = self.repository.checkout(self.base, "corpus", self.repository.side)
        result = verify(checkout, self.repository.side, lean=True, mode="commits-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("is not an ancestor of protected default branch main", result.stderr)

    def test_known_bad_a_checkout_of_another_commit_still_fails_in_lean_mode(self):
        checkout = self.repository.checkout(self.base, "corpus", self.repository.main)
        result = verify(checkout, self.repository.old, lean=True, mode="commits-only")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not check out expected SHA", result.stderr)

    def test_without_the_input_the_history_is_fetched_in_full(self):
        checkout = self.repository.checkout(self.base, "corpus", self.repository.old)
        result = verify(checkout, self.repository.old, lean=False, mode="commits-only")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(subprocess.run(["git", "config", "--get", "remote.origin.partialclonefilter"],
                                        cwd=checkout, capture_output=True).returncode, 1)

    def test_other_dependencies_are_fetched_in_full_in_lean_mode(self):
        checkout = self.repository.checkout(self.base, "encoder", self.repository.old)
        result = verify(checkout, self.repository.old, lean=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(subprocess.run(["git", "config", "--get", "remote.origin.partialclonefilter"],
                                        cwd=checkout, capture_output=True).returncode, 1)
        # Later steps check out older encoder commits from this history.
        git("cat-file", "-e", f"{self.repository.main}:data.json", cwd=checkout)


class Wiring(unittest.TestCase):
    def test_input_is_opt_in(self):
        self.assertEqual(INPUTS["lean-leg-setup"]["type"], "boolean")
        self.assertIs(INPUTS["lean-leg-setup"]["default"], False)

    def test_only_the_corpus_proof_is_commits_only(self):
        calls = re.findall(r'^verify_ancestor "\$\{AXIOM_DEPENDENCY_ROOT\}/([a-z-]+)" "\$[A-Z_]+"(.*)$',
                           AUTH["run"], re.MULTILINE)
        self.assertEqual(calls, [("axiom-encode", ""), ("axiom-rules-engine", ""),
                                 ("axiom-corpus", " commits-only"), ("rulespec-us", "")])
        self.assertEqual(AUTH["env"]["LEAN_LEG_SETUP"], "${{ inputs.lean-leg-setup }}")

    def test_background_cleanup_removes_the_same_paths(self):
        run = DISK["run"]
        lean, full = run.split('echo "Disk cleanup continues in the background."')
        paths = lambda text: re.findall(r"(/usr/local/lib/android|/usr/share/dotnet|/opt/ghc|/usr/local/\.ghcup|/opt/hostedtoolcache/CodeQL)", text)
        self.assertEqual(paths(lean), paths(full))
        self.assertEqual(len(paths(full)), 5)
        self.assertIn("docker image prune --all --force", lean)
        self.assertIn("nohup sudo bash -c", lean)
        self.assertIn("< /dev/null &", lean)
        self.assertEqual(DISK["env"]["LEAN_LEG_SETUP"], "${{ inputs.lean-leg-setup }}")

    def test_background_cleanup_does_not_hold_the_step(self):
        run = DISK["run"]
        temp = Path(tempfile.mkdtemp())
        bin_dir = temp / "bin"
        bin_dir.mkdir()
        # Stand-ins: `sudo` sleeps 30 s, as a slow cleanup would; `df` prints.
        (bin_dir / "sudo").write_text("#!/bin/sh\nsleep 30\n")
        (bin_dir / "df").write_text("#!/bin/sh\necho disk\n")
        for tool in bin_dir.iterdir():
            tool.chmod(0o755)
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "LEAN_LEG_SETUP": "true"}
        result = subprocess.run(["bash", "-c", run], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("continues in the background", result.stdout)


if __name__ == "__main__":
    unittest.main()

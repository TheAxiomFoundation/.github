#!/usr/bin/env python3
"""Exercise the bounded network retry of validate-rulespec.yml.

rulespec-us run 50426749573 lost three of 60 legs to github.com stalls: two in
the dependency-commit fetch (connect timeout after 300 s) and one in pip's lazy
blob fetch of axiom-oracles. These tests run the workflow's own retry function,
its own "Authenticate dependency commits" step and its own axiom-oracles mirror
block against local repositories, and check that:

* a command that fails once and then succeeds passes, after one 10 s wait;
* a command that always fails stops after four tries (waits 10, 30 and 90 s)
  with the command's own exit status, and a hung try is ended by its bound;
* the dependency step still refuses a checkout at a different commit, and still
  fails when the remote stays unreachable;
* the axiom-oracles mirror holds exactly the pinned commit, refuses a commit the
  remote does not have, and makes pip's partial clone complete;
* every network command of a validation leg runs through the retry, every
  copy of the function is identical, and every leg checkout has a low-speed
  bound.
"""

from __future__ import annotations

import os
import re
import subprocess
import tempfile
import textwrap
import time
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/validate-rulespec.yml"
TEXT = WORKFLOW.read_text()
JOBS = yaml.safe_load(TEXT)["jobs"]
START = "# network-retry-start\n"
END = "# network-retry-end\n"
ORACLE_PIN = "9" * 40

# Steps that hold a copy of the retry function. A new network step must be
# added here and wrap its commands, or the coverage test below fails.
RETRY_STEPS = {
    ("shards", "Resolve the encoder-main verifier and its scope"),
    ("validate", "Authenticate dependency commits"),
    ("validate", "Authenticate composer commit"),
    ("validate", "Authenticate signed corpus provenance commit"),
    ("validate", "Prepare protected-base manifest audit"),
    ("validate", "Install changed-file oracle coverage classifier"),
}
# A Git network command anywhere on a shell line, with any global options.
# Local clones and reads do not match; a match must come after the retry call
# on the same line. The locked uv and pip installs keep their exact command
# lines, which test_locked_site_packages_workflow.py holds to an allowlist;
# INSTALL_STEPS bounds their Git transfers with the step environment.
NETWORK = re.compile(r"\bgit(?:\s+(?:-[Cc]\s+\S+|--\S+))*\s+(?:fetch|ls-remote|pull|clone\s+\S*https?:)")
INSTALL_STEPS = (
    "Install Python dependencies",
    "Build protected axiom-compose runtime",
    "Prepare protected-base manifest audit",
)
# Tests never read the user's or the system's Git configuration.
GIT_ENV = {"GIT_CONFIG_GLOBAL": "/dev/null", "GIT_CONFIG_NOSYSTEM": "1"}


def step(job: str, name: str) -> dict:
    return next(s for s in JOBS[job]["steps"] if s.get("name") == name)


def retry_function(run: str) -> str:
    start = run.index(START)
    return textwrap.dedent(run[start:run.index(END, start) + len(END)])


def write_executable(path: Path, body: str) -> Path:
    path.write_text("#!/bin/bash\n" + body)
    path.chmod(0o755)
    return path


def git(*args: str, cwd: Path | None = None) -> str:
    return subprocess.run(
        ["git", "-c", "user.name=Test", "-c", "user.email=test@example.org",
         "-c", "init.defaultBranch=main", *args],
        cwd=cwd, check=True, capture_output=True, text=True, env={**os.environ, **GIT_ENV},
    ).stdout.strip()


# Record waits instead of sleeping; the bound itself (`timeout`) stays real.
SLEEP_STUB = 'sleep() { echo "$1" >> "$SLEEP_LOG"; }\n'


class RetryFunctionTests(unittest.TestCase):
    def run_retry(self, command: str, *, limit: str = "30", fail_first: int = 0):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            counter = root / "count"
            counter.write_text("0")
            fake = write_executable(root / "fake-net", textwrap.dedent(f"""\
                n=$(( $(cat "{counter}") + 1 )); echo "$n" > "{counter}"
                echo "try $n output"
                {command}
                """).replace("FAIL_FIRST", str(fail_first)))
            log = root / "sleeps"
            log.touch()
            shell = (SLEEP_STUB + retry_function(step("validate", "Authenticate dependency commits")["run"])
                     + f'axiom_network_retry {limit} "{fake}"\n')
            result = subprocess.run(["bash", "-c", "set -euo pipefail\n" + shell],
                                    env={**os.environ, **GIT_ENV, "SLEEP_LOG": str(log)},
                                    capture_output=True, text=True, timeout=120)
            return result, int(counter.read_text()), log.read_text().split()

    def test_passes_after_one_transient_failure(self):
        result, tries, waits = self.run_retry('[ "$n" -gt FAIL_FIRST ] || exit 128', fail_first=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((tries, waits), (2, ["10"]))
        # Only the successful try's standard output reaches the caller.
        self.assertEqual(result.stdout, "try 2 output\n")
        self.assertIn("::warning::Network command", result.stderr)

    def test_permanent_failure_stops_after_the_bound_with_its_status(self):
        result, tries, waits = self.run_retry("exit 128")
        self.assertEqual(result.returncode, 128)
        self.assertEqual((tries, waits), (4, ["10", "30", "90"]))
        self.assertEqual(result.stdout, "")
        self.assertIn("::error::Network command", result.stderr)

    def test_a_hung_try_is_ended_by_its_bound_and_retried(self):
        result, tries, waits = self.run_retry('[ "$n" -gt FAIL_FIRST ] || exec /bin/sleep 30',
                                              limit="1", fail_first=2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((tries, waits), (3, ["10", "30"]))
        self.assertIn("exit status 124", result.stderr)


    def test_a_try_that_ignores_the_end_signal_is_killed(self):
        started = time.monotonic()
        result, tries, waits = self.run_retry(
            '[ "$n" -gt FAIL_FIRST ] || { trap "" TERM; exec /bin/sleep 90; }', limit="1", fail_first=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((tries, waits), (2, ["10"]))
        # Killed 30 s after the bound, not left to finish its 90 s. The status
        # is 137 when timeout dies with its process group, 124 when it reports
        # the timeout itself; the elapsed time is what proves the kill.
        self.assertRegex(result.stderr, r"exit status (124|137)\b")
        self.assertLess(time.monotonic() - started, 60)

    def test_a_process_left_behind_by_a_try_does_not_hold_it_open(self):
        # A failed try leaves a child that keeps the try's standard output for
        # 90 s (as a killed command's grandchild can). With a pipe the retry
        # would wait for it; the try's output goes to a file instead.
        started = time.monotonic()
        result, tries, waits = self.run_retry(
            '[ "$n" -gt FAIL_FIRST ] || { /bin/sleep 90 2>/dev/null & exit 1; }', fail_first=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((tries, waits), (2, ["10"]))
        self.assertLess(time.monotonic() - started, 30)

    def test_a_failed_try_output_goes_to_the_log(self):
        result, _, _ = self.run_retry('[ "$n" -gt FAIL_FIRST ] || exit 1', fail_first=1)
        self.assertEqual(result.stdout, "try 2 output\n")
        self.assertIn("try 1 output", result.stderr)


class DependencyStepTests(unittest.TestCase):
    """Run the real "Authenticate dependency commits" step on local remotes."""

    NAMES = ("axiom-encode", "axiom-rules-engine", "axiom-corpus", "rulespec-us")

    def run_step(self, *, fail_fetches: int, wrong: str | None = None, ls_remote_down: bool = False,
                 fail_after_fetch: bool = False):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            dependencies = root / "dependencies"
            dependencies.mkdir()
            env = {**os.environ, **GIT_ENV, "ENCODER_VERIFIER": "pinned", "PRODUCER_FLOOR": "",
                   "AXIOM_DEPENDENCY_ROOT": str(dependencies), "SLEEP_LOG": str(root / "sleeps")}
            keys = ("AXIOM_ENCODE_SHA", "AXIOM_RULES_ENGINE_SHA", "AXIOM_CORPUS_SHA", "RULESPEC_US_SHA")
            for name, key in zip(self.NAMES, keys):
                work = root / f"{name}-work"
                git("init", "-q", str(work))
                for number in range(3):
                    (work / "file.txt").write_text(f"{name} {number}\n")
                    git("add", "file.txt", cwd=work)
                    git("commit", "-qm", f"commit {number}", cwd=work)
                origin = root / f"{name}.git"
                git("clone", "-q", "--bare", str(work), str(origin))
                clone = dependencies / name
                git("clone", "-q", "--depth", "1", f"file://{origin}", str(clone))
                env[key] = git("rev-parse", "HEAD", cwd=clone)
            if wrong:
                env[wrong] = "0" * 40
            # A fake git that fails the first N fetches (and every ls-remote when
            # asked), then hands each call to the real Git.
            real_git = subprocess.run(["which", "git"], capture_output=True, text=True).stdout.strip()
            counter = root / "fetches"
            counter.write_text("0")
            fake_bin = root / "bin"
            fake_bin.mkdir()
            write_executable(fake_bin / "git", textwrap.dedent(f"""\
                for arg in "$@"; do
                  if [ "$arg" = ls-remote ] && [ "{int(ls_remote_down)}" = 1 ]; then
                    echo "fatal: unable to access: Connection timed out after 300013 ms" >&2; exit 128
                  fi
                  if [ "$arg" = fetch ]; then
                    n=$(( $(cat "{counter}") + 1 )); echo "$n" > "{counter}"
                    if [ "$n" -le {fail_fetches} ]; then
                      if [ "{int(fail_after_fetch)}" = 1 ]; then "{real_git}" "$@" || exit 1; fi
                      echo "fatal: unable to access: Connection timed out after 300013 ms" >&2; exit 128
                    fi
                    break
                  fi
                done
                exec "{real_git}" "$@"
                """))
            env["PATH"] = f"{fake_bin}{os.pathsep}{env['PATH']}"
            (root / "sleeps").touch()
            run = step("validate", "Authenticate dependency commits")["run"]
            result = subprocess.run(["bash", "-c", SLEEP_STUB + run], env=env, capture_output=True,
                                    text=True, timeout=300)
            shallow = [git("-C", str(dependencies / n), "rev-parse", "--is-shallow-repository") for n in self.NAMES]
            return result, int(counter.read_text()), (root / "sleeps").read_text().split(), shallow

    def test_one_failed_fetch_is_retried_and_every_checkout_is_authenticated(self):
        result, fetches, waits, shallow = self.run_step(fail_fetches=1)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((fetches, waits), (5, ["10"]))
        self.assertEqual(shallow, ["false"] * 4)

    def test_a_retry_after_a_try_that_completed_the_history_passes(self):
        # The first fetch completes the history and then reports a failure;
        # --unshallow would refuse the retry ("complete repository").
        result, fetches, waits, shallow = self.run_step(fail_fetches=1, fail_after_fetch=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((fetches, waits), (5, ["10"]))
        self.assertEqual(shallow, ["false"] * 4)

    def test_a_checkout_at_another_commit_still_fails(self):
        result, fetches, _, _ = self.run_step(fail_fetches=0, wrong="AXIOM_ENCODE_SHA")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not check out expected SHA", result.stderr)
        self.assertEqual(fetches, 0)

    def test_a_retry_does_not_hide_a_later_checkout_at_another_commit(self):
        result, fetches, waits, _ = self.run_step(fail_fetches=1, wrong="RULESPEC_US_SHA")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("did not check out expected SHA", result.stderr)
        # Three fetches pass after one retry; the fourth checkout is refused before its fetch.
        self.assertEqual((fetches, waits), (4, ["10"]))

    def test_an_unreachable_remote_still_fails_after_the_bound(self):
        result, fetches, waits, _ = self.run_step(fail_fetches=99)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((fetches, waits), (4, ["10", "30", "90"]))
        result, fetches, waits, _ = self.run_step(fail_fetches=0, ls_remote_down=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual((fetches, waits), (0, ["10", "30", "90"]))


class OraclesMirrorTests(unittest.TestCase):
    """Run the classifier step's axiom-oracles mirror block on a local remote."""

    def mirror_block(self) -> str:
        run = step("validate", "Install changed-file oracle coverage classifier")["run"]
        start = run.index("# oracles-mirror-start\n")
        return textwrap.dedent(run[start:run.index("# oracles-mirror-end\n", start)])

    def run_block(self, *, pin: str | None = None, fail_fetches: int = 0, url_suffix: str = "",
                  serve_filter: bool = False):
        directory = tempfile.TemporaryDirectory()
        root = Path(directory.name)
        work = root / "oracles-work"
        git("init", "-q", str(work))
        (work / "pkg").mkdir()
        (work / "pkg" / "old.py").write_text("HISTORY_ONLY = 1\n")
        git("add", ".", cwd=work)
        git("commit", "-qm", "oracles 1", cwd=work)
        (work / "pkg" / "old.py").unlink()
        (work / "pkg" / "bridge.py").write_text("MAPPINGS = {}\n")
        git("add", "-A", ".", cwd=work)
        git("commit", "-qm", "oracles 2", cwd=work)
        commit = git("rev-parse", "HEAD", cwd=work)
        origin = root / "axiom-oracles.git"
        git("clone", "-q", "--bare", str(work), str(origin))
        git("-C", str(origin), "config", "uploadpack.allowAnySHA1InWant", "true")
        real_git = subprocess.run(["which", "git"], capture_output=True, text=True).stdout.strip()
        counter = root / "fetches"
        counter.write_text("0")
        fake_bin = root / "bin"
        fake_bin.mkdir()
        # Only the mirror's own fetch from github.com is redirected to the
        # local remote; pip's later clone must not reach it.
        write_executable(fake_bin / "git", textwrap.dedent(f"""\
            args=()
            for arg in "$@"; do
              case "$arg" in
                https://github.com/TheAxiomFoundation/axiom-oracles*)
                  n=$(( $(cat "{counter}") + 1 )); echo "$n" > "{counter}"
                  if [ "$n" -le {fail_fetches} ]; then
                    echo "fatal: unable to access: Connection timed out after 300013 ms" >&2; exit 128
                  fi
                  args+=("file://{origin}");;
                *) args+=("$arg");;
              esac
            done
            exec "{real_git}" "${{args[@]}}"
            """))
        (root / "sleeps").touch()
        runner_temp = root / "runner"
        runner_temp.mkdir()
        spec = (f"axiom-oracles @ git+https://github.com/TheAxiomFoundation/axiom-oracles{url_suffix}"
                f"@{pin or commit}")
        probe = root / "probe"
        block = self.mirror_block()
        if serve_filter:  # known-bad: a mirror that honours the clone's filter
            block = block.replace("config uploadpack.allowFilter false", "config uploadpack.allowFilter true")
        shell = (SLEEP_STUB + retry_function(step("validate", "Authenticate dependency commits")["run"])
                 + f"oracles_spec='{spec}'\n" + block
                 # As pip does: a partial clone of the same URL, then the pinned checkout.
                 + f'"{real_git}" clone --quiet --filter=blob:none '
                 + f'"https://github.com/TheAxiomFoundation/axiom-oracles{url_suffix}" "{probe}"\n'
                 + f'"{real_git}" -C "{probe}" checkout --quiet "{pin or commit}"\n')
        env = {**os.environ, **GIT_ENV, "RUNNER_TEMP": str(runner_temp), "SLEEP_LOG": str(root / "sleeps"),
               "PATH": f"{fake_bin}{os.pathsep}{os.environ['PATH']}", "GIT_ALLOW_PROTOCOL": "file"}
        result = subprocess.run(["bash", "-c", "set -euo pipefail\n" + shell], env=env,
                                capture_output=True, text=True, timeout=300)
        return directory, root, result, commit, probe, int(counter.read_text())

    def test_the_mirror_holds_the_pin_and_pip_clone_is_complete_and_local(self):
        for suffix in ("", ".git"):
            with self.subTest(suffix=suffix):
                directory, root, result, commit, probe, fetches = self.run_block(fail_fetches=1, url_suffix=suffix)
                with directory:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    # One failed fetch, one retry; the probe clone made no fetch of its own.
                    self.assertEqual(fetches, 2)
                    self.assertEqual((root / "sleeps").read_text().split(), ["10"])
                    self.assertEqual(git("-C", str(probe), "rev-parse", "HEAD"), commit)
                    self.assertEqual((probe / "pkg" / "bridge.py").read_text(), "MAPPINGS = {}\n")
                    self.assertEqual(self.missing_objects(probe), [])
                    mirror = next((root / "runner").glob("axiom-oracles-mirror.*"))
                    self.assertEqual(git("-C", str(mirror), "rev-parse", "refs/heads/main"), commit)

    @staticmethod
    def missing_objects(probe: Path) -> list[str]:
        listing = subprocess.run(
            ["git", "-C", str(probe), "rev-list", "--objects", "--missing=print", "--all"],
            capture_output=True, text=True, check=True, env={**os.environ, **GIT_ENV}).stdout
        return [line for line in listing.splitlines() if line.startswith("?")]

    def test_a_mirror_that_serves_the_filter_leaves_a_lazy_fetch(self):
        # Known-bad: without `uploadpack.allowFilter false` the clone is partial,
        # so the history-only blob would be fetched later from a remote.
        directory, _, result, _, probe, _ = self.run_block(serve_filter=True)
        with directory:
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertNotEqual(self.missing_objects(probe), [])

    def test_a_pin_the_remote_lacks_fails(self):
        directory, root, result, _, _, fetches = self.run_block(pin=ORACLE_PIN)
        with directory:
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(fetches, 4)
            self.assertEqual((root / "sleeps").read_text().split(), ["10", "30", "90"])
            self.assertFalse(list((root / "runner").glob("axiom-oracles-mirror.*/refs/heads/main")))

    def test_other_spec_forms_keep_the_previous_install_path(self):
        block = self.mirror_block()
        pattern = re.search(r"oracles_pin='([^']+)'", block).group(1)
        for spec, matches in (
            (f"axiom-oracles @ git+https://github.com/TheAxiomFoundation/axiom-oracles@{ORACLE_PIN}", True),
            (f"axiom-oracles @ git+https://github.com/TheAxiomFoundation/axiom-oracles.git@{ORACLE_PIN}", True),
            ("axiom-oracles @ git+https://github.com/TheAxiomFoundation/axiom-oracles@main", False),
            (f"axiom-oracles @ git+https://github.com/Other/axiom-oracles@{ORACLE_PIN}", False),
            (f"axiom-oracles @ git+https://github.com/TheAxiomFoundation/axiom-oracles@{ORACLE_PIN} ", False),
        ):
            result = subprocess.run(["bash", "-c", f'p=\'{pattern}\'; [[ "$1" =~ $p ]]', "_", spec])
            self.assertEqual(result.returncode == 0, matches, spec)


class CoverageTests(unittest.TestCase):
    def test_every_copy_is_identical(self):
        copies = {}
        for job_name, job in JOBS.items():
            for item in job.get("steps", []):
                run = item.get("run", "")
                if START in run:
                    self.assertEqual(run.count(START), 1, item["name"])
                    copies[(job_name, item["name"])] = retry_function(run)
        self.assertEqual(set(copies), RETRY_STEPS)
        self.assertEqual(len(set(copies.values())), 1)
        function = next(iter(copies.values()))
        for fragment in ("local waits=(10 30 90)", "GIT_HTTP_LOW_SPEED_LIMIT=1 ",
                         "GIT_HTTP_LOW_SPEED_TIME=120 ", 'timeout --kill-after=30 "$limit" "$@"'):
            self.assertIn(fragment, function)

    def test_every_leg_network_command_runs_through_the_retry(self):
        wrapped = 0
        for job_name in ("shards", "validate"):
            for item in JOBS[job_name]["steps"]:
                for line in item.get("run", "").splitlines():
                    if line.lstrip().startswith("#") or not NETWORK.search(line):
                        continue
                    match = NETWORK.search(line)
                    self.assertIn("axiom_network_retry ", line[:match.start()], (item["name"], line))
                    self.assertIn((job_name, item["name"]), RETRY_STEPS, line)
                    wrapped += 1
        self.assertEqual(wrapped, 8)
        # The detector sees Git network commands in the forms a future step may use.
        for line in ('git -c protocol.version=2 fetch origin', 'git --no-pager -C "$x" ls-remote origin',
                     'out="$(git -C "$repo" fetch --depth 1 origin)"'):
            self.assertTrue(NETWORK.search(line), line)
        for line in ('git -c core.hooksPath=/dev/null clone --shared --no-checkout "$a" "$b"',
                     'git -C "$repo" merge-base --is-ancestor "$a" "$b"'):
            self.assertFalse(NETWORK.search(line), line)

    def test_every_locked_install_step_bounds_a_stalled_git_transfer(self):
        for name in INSTALL_STEPS:
            env = step("validate", name).get("env", {})
            self.assertEqual(env.get("GIT_HTTP_LOW_SPEED_LIMIT"), "1", name)
            self.assertEqual(env.get("GIT_HTTP_LOW_SPEED_TIME"), "120", name)

    def test_every_leg_checkout_has_a_low_speed_bound(self):
        checkouts = [s for s in JOBS["validate"]["steps"] if str(s.get("uses", "")).startswith("actions/checkout@")]
        self.assertEqual(len(checkouts), 7)
        for item in checkouts:
            self.assertEqual(item.get("env", {}).get("GIT_HTTP_LOW_SPEED_LIMIT"), "1", item["name"])
            self.assertEqual(item.get("env", {}).get("GIT_HTTP_LOW_SPEED_TIME"), "120", item["name"])
            self.assertNotIn("filter", item.get("with", {}), item["name"])

    def test_pins_and_identity_checks_are_unchanged(self):
        auth = step("validate", "Authenticate dependency commits")["run"]
        self.assertIn('test "$(git -C "$repo" rev-parse HEAD)" = "$expected"', auth)
        self.assertIn('merge-base --is-ancestor "$expected" "refs/remotes/origin/$default_branch"', auth)
        install = step("validate", "Install Python dependencies")["run"]
        self.assertIn("axiom-oracles@[0-9a-f]{40}", install)
        self.assertIn('diff -u "$RUNNER_TEMP/axiom-verification-locked.freeze"', install)
        for job in JOBS.values():
            for item in job.get("steps", []):
                for line in item.get("run", "").splitlines():
                    if not line.lstrip().startswith("#"):
                        self.assertNotIn("--filter", line, item["name"])


def main() -> None:
    suite = unittest.defaultTestLoader.loadTestsFromModule(__import__(__name__))
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if not result.wasSuccessful():
        raise SystemExit(1)
    print(f"network retry: {result.testsRun} tests ok")


if __name__ == "__main__":
    main()

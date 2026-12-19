"""Tests for the opt-in `lean-leg-setup` input of validate-rulespec.yml.

The input must shorten setup without removing a check: the disk cleanup
removes exactly the same paths, in the background, and every other step is
unchanged."""
import os
import re
import subprocess
import tempfile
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
DISK = STEPS[NAMES.index("Free runner disk space")]


class Wiring(unittest.TestCase):
    def test_input_is_opt_in(self):
        self.assertEqual(INPUTS["lean-leg-setup"]["type"], "boolean")
        self.assertIs(INPUTS["lean-leg-setup"]["default"], False)

    def test_only_the_disk_steps_read_the_input(self):
        users = [step["name"] for step in STEPS if "lean-leg-setup" in str(step)]
        self.assertEqual(users, ["Free runner disk space", "Report the background disk cleanup"])
        report = STEPS[NAMES.index("Report the background disk cleanup")]
        self.assertEqual(report["if"], "${{ !cancelled() && inputs.lean-leg-setup }}")
        self.assertLess(NAMES.index("Report the background disk cleanup"),
                        NAMES.index("Enforce validation waiver ratchet"))

    def test_background_cleanup_removes_the_same_paths(self):
        run = DISK["run"]
        lean, full = run.split('echo "Disk cleanup continues in the background."')
        # The exact `rm -rf` argument list of both branches, joined over
        # continuation lines: no path is added or dropped.
        def removed(text):
            joined = re.sub(r"\\\n\s*", " ", text)
            return re.search(r"rm -rf ([^;|]*?)(?: \|\||;)", joined).group(1).split()
        self.assertEqual(removed(lean), removed(full))
        self.assertEqual(removed(full), ["/usr/local/lib/android", "/usr/share/dotnet", "/opt/ghc",
                                         "/usr/local/.ghcup", "/opt/hostedtoolcache/CodeQL"])
        self.assertIn("docker image prune --all --force", lean)
        self.assertIn("nohup sudo bash -c", lean)
        self.assertIn('> "$RUNNER_TEMP/background-disk-cleanup.log" 2>&1 < /dev/null &', lean)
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
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "LEAN_LEG_SETUP": "true",
               "RUNNER_TEMP": str(temp)}
        result = subprocess.run(["bash", "-c", run], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("continues in the background", result.stdout)

    def test_without_the_input_the_cleanup_runs_in_the_foreground(self):
        temp = Path(tempfile.mkdtemp())
        bin_dir = temp / "bin"
        bin_dir.mkdir()
        (bin_dir / "sudo").write_text("#!/bin/sh\necho \"sudo $*\"\n")
        (bin_dir / "df").write_text("#!/bin/sh\necho disk\n")
        for tool in bin_dir.iterdir():
            tool.chmod(0o755)
        env = {**os.environ, "PATH": f"{bin_dir}:{os.environ['PATH']}", "LEAN_LEG_SETUP": "false",
               "RUNNER_TEMP": str(temp)}
        result = subprocess.run(["bash", "-c", DISK["run"]], env=env, capture_output=True, text=True, timeout=20)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("sudo rm -rf /usr/local/lib/android", result.stdout)
        self.assertIn("Disk after cleanup:", result.stdout)
        self.assertNotIn("background", result.stdout)


if __name__ == "__main__":
    unittest.main()

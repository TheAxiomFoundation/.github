"""Tests for the `matrix-max-parallel` input of validate-rulespec.yml.

The input sets `max-parallel` of the validation matrix. Its default, 20, is
the value that the workflow had before the input existed, so a caller that
does not pass it gets the same run. The shards job refuses a value outside
1..64 before any leg starts."""
import os
import re
import subprocess
import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/validate-rulespec.yml"
TEXT = WORKFLOW.read_text()
DATA = yaml.safe_load(TEXT)
INPUTS = DATA[True]["workflow_call"]["inputs"]
JOBS = DATA["jobs"]
SHARD_STEPS = JOBS["shards"]["steps"]
SHARD_NAMES = [step.get("name") for step in SHARD_STEPS]
GUARD_NAME = "Validate the matrix max-parallel input"
EXPRESSION = "${{ inputs.matrix-max-parallel }}"


def guard():
    return SHARD_STEPS[SHARD_NAMES.index(GUARD_NAME)]


def run_guard(value):
    """Run the guard step's script with the value GitHub renders for the input."""
    return subprocess.run(
        ["bash", "-c", guard()["run"]],
        env={**os.environ, "MATRIX_MAX_PARALLEL": value},
        capture_output=True,
        text=True,
        timeout=20,
    )


def resolve(caller_with):
    """Resolve a caller's `with:` mapping the way GitHub does for this input:
    the caller's value when it passes one, otherwise the declared default."""
    declared = INPUTS["matrix-max-parallel"]
    if "matrix-max-parallel" in caller_with:
        return caller_with["matrix-max-parallel"]
    return declared["default"]


class Declaration(unittest.TestCase):
    def test_input_is_an_optional_number(self):
        declared = INPUTS["matrix-max-parallel"]
        self.assertEqual(declared["type"], "number")
        self.assertIs(declared["required"], False)

    def test_default_stays_20(self):
        default = INPUTS["matrix-max-parallel"]["default"]
        self.assertIs(type(default), int)
        self.assertEqual(default, 20)

    def test_missing_input_gives_20(self):
        self.assertEqual(resolve({}), 20)
        self.assertEqual(resolve({"lean-leg-setup": True}), 20)
        self.assertEqual(resolve({"matrix-max-parallel": 52}), 52)

    def test_the_default_passes_the_guard(self):
        result = run_guard(str(INPUTS["matrix-max-parallel"]["default"]))
        self.assertEqual(result.returncode, 0, result.stderr)


class Matrix(unittest.TestCase):
    def test_matrix_reads_the_input(self):
        self.assertEqual(JOBS["validate"]["strategy"]["max-parallel"], EXPRESSION)

    def test_only_the_matrix_and_the_guard_read_the_input(self):
        readers = sorted(
            f"{job_name}:{step.get('name', '')}"
            for job_name, job in JOBS.items()
            for step in job.get("steps", [])
            if "matrix-max-parallel" in str(step)
        )
        self.assertEqual(readers, [f"shards:{GUARD_NAME}"])
        # Outside the input declaration, the input name occurs in the guard
        # (env and messages) and once in the matrix strategy.
        strategy_lines = [line for line in TEXT.splitlines() if line.strip().startswith("max-parallel:")]
        self.assertEqual(strategy_lines, [f"      max-parallel: {EXPRESSION}"])


class Guard(unittest.TestCase):
    def test_guard_reads_the_input_and_always_runs(self):
        step = guard()
        self.assertEqual(step["env"], {"MATRIX_MAX_PARALLEL": EXPRESSION})
        self.assertNotIn("if", step)
        self.assertNotIn("continue-on-error", step)
        self.assertEqual(step.get("shell"), "bash")

    def test_guard_runs_before_the_matrix_is_computed(self):
        # First step of the shards job: a refused value fails the job before
        # checkout, and the validation matrix needs the shards job.
        self.assertEqual(SHARD_NAMES[0], GUARD_NAME)
        self.assertLess(SHARD_NAMES.index(GUARD_NAME), SHARD_NAMES.index("Compute validation shards"))
        self.assertIn("shards", JOBS["validate"]["needs"])

    def test_values_from_1_to_64_pass(self):
        for value in ("1", "2", "20", "40", "52", "60", "63", "64"):
            with self.subTest(value=value):
                result = run_guard(value)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn(f"max-parallel: {value}", result.stdout)

    def test_out_of_range_values_are_refused(self):
        refused = ("0", "65", "99", "100", "128", "1000", "-1", "-20", "", " ", "2.5",
                   "20.0", "1e2", "020", "abc", "20 ", " 20", "20\n", "0x10", "+5", "64; true")
        for value in refused:
            with self.subTest(value=value):
                result = run_guard(value)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                self.assertIn("matrix-max-parallel must be an integer from 1 to 64", result.stderr)

    def test_bound_leaves_two_full_runs_well_inside_the_org_pool(self):
        # Enterprise plan: 500 concurrent hosted jobs. Two runs of one
        # repository at the upper bound use about a quarter of the pool.
        org_concurrent_jobs = 500
        upper = 64
        self.assertIn(f"-gt {upper}", guard()["run"])
        self.assertLess(4 * upper, org_concurrent_jobs)


if __name__ == "__main__":
    unittest.main()

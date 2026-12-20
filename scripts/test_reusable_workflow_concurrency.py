"""The reusable validator declares no concurrency group of its own.

A caller (rulespec-us `Repository Checks`) owns its run's concurrency: a
pull_request run takes the group of its pull request number and cancels that
pull request's earlier run, and every merge_group, push and schedule run takes
a group of its own run id, so it is never cancelled, queued, or replaced as a
pending run. In a called workflow the `github` context is the caller's, so a
job-level group here would apply to the caller's events: a constant or
event-blind group would queue merge-group legs behind each other or replace
a pending one, and the caller's own tests cannot see it. Any concurrency here
must be opt-in, keyed per run and per matrix shard, and come with tests.
"""

from __future__ import annotations

import unittest
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
REUSABLE = (
    ROOT / ".github/workflows/validate-rulespec.yml",
    ROOT / ".github/workflows/validate-rulespec-legacy-pending-safe.yml",
)


def concurrency_keys(document: dict) -> list[str]:
    found = ["<workflow>"] if "concurrency" in document else []
    for name, job in (document.get("jobs") or {}).items():
        if isinstance(job, dict) and "concurrency" in job:
            found.append(name)
    return found


class ReusableConcurrencyTests(unittest.TestCase):
    def test_no_reusable_validator_declares_concurrency(self) -> None:
        for path in REUSABLE:
            with self.subTest(path=path.name):
                document = yaml.safe_load(path.read_text())
                self.assertIn("workflow_call", document[True])
                self.assertEqual(concurrency_keys(document), [])

    def test_the_check_sees_a_workflow_or_job_level_group(self) -> None:
        document = yaml.safe_load(REUSABLE[0].read_text())
        job = next(iter(document["jobs"]))
        with_job = {**document, "jobs": {**document["jobs"], job: {**document["jobs"][job], "concurrency": "x"}}}
        self.assertEqual(concurrency_keys(with_job), [job])
        self.assertEqual(concurrency_keys({**document, "concurrency": "x"}), ["<workflow>"])


if __name__ == "__main__":
    unittest.main()

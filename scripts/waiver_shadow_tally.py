#!/usr/bin/env python3
"""Tally the incremental waiver shadow over a caller's pull-request runs.

The "waiver shadow" job of validate-rulespec.yml prints one line

    WAIVER_SHADOW_TALLY {"matrix": 52, "records": 52, "verdicts": {...}, ...}

This script lists the caller workflow's pull_request runs (or, with
`--event merge_group`, its merge-group runs) in a date range,
reads the conclusion of each run's `validate / waiver shadow` job and that
line from its log, and prints per-run rows and totals, so that "zero
incremental_missed records over N complete runs" is a number:

    python scripts/waiver_shadow_tally.py --repo TheAxiomFoundation/rulespec-us \
        --workflow repository-checks.yml --since 2026-12-01 --until 2026-12-15

It only reads (gh api). A run counts as complete (evidence) only when the
collector's conclusion is success, the run is trusted (the pull request
changes nothing under .github/), every partition has a bound record, and
nothing was unsafe, missing or incomplete. A pull-request run that audited
only some legs (changed-legs-on-pull-request) is `narrowed`: its records are
counted by verdict, but the run is not a complete comparison and does not
count toward the number of complete runs. Totals name their event.

With the result store in the shadow, `store` totals the tally lines' store
blocks: the reuse rate is `would_reuse / unselected`, and
`runs_with_a_reuse_miss` (a reused result that the full audit of the same
leg contradicts) must stay at zero.

A complete run in which the full audit flagged no record agrees with every
selection by construction. `complete_runs_with_a_flagged_record` counts the
runs that could have shown a miss (the tally line's `full_flagged`); a tally
line without that field counts as none.

A merge-group run has no pull request. It is trusted only when, in addition
to the collector's own flag, the run is a `merge_group` run of a
`gh-readonly-queue/` branch and its head commit changes nothing under
.github/ (the commit's own file list, which is its difference from its first
parent). The head commit must be a merge commit of two parents: only then is
that list the whole queue entry. A queue with the squash or rebase method
gives no trusted merge-group run. A group of several entries is covered entry
by entry: each entry has its own run on its own head commit. The range is queried one UTC day
at a time because the runs API caps a filtered query at 1,000 results.
"""

from __future__ import annotations

import argparse
import json
import re
import subprocess
import sys
from collections import Counter
from typing import Callable, Iterable

JOB_NAME = "validate / waiver shadow"
# A job-log line is "<timestamp> <text>". The collector prints its tally line
# before any record-derived text, and escapes control characters in that text,
# so the FIRST line that is exactly a tally line is the collector's own.
TALLY = re.compile(r"^(?:\S+ )?WAIVER_SHADOW_TALLY (\{.*)$")
RUNS_API_CAP = 1000
# The events on which validate-rulespec.yml runs the shadow.
EVENTS = ("pull_request", "merge_group")
DATE = re.compile(r"\d{4}-\d{2}-\d{2}")


def parse_tally(log_text: str) -> dict | None:
    """Return the FIRST tally object in a job log, or None.

    A later line can only come from text the collector printed after its
    tally (record-derived), so it never wins.
    """

    for line in log_text.splitlines():
        match = TALLY.match(line.rstrip("\r"))
        if not match:
            continue
        try:
            value = json.loads(match.group(1))
        except json.JSONDecodeError:
            return None
        return value if isinstance(value, dict) else None
    return None


def classify(conclusion: str | None, tally: dict | None, *, assume_complete: bool = False) -> str:
    """One state per run: complete, narrowed, off, unsafe, missing, incomplete, untrusted, no-tally, not-run.

    `complete` (the evidence) needs the collector's conclusion `success`, a
    trusted run (no `.github/` change), a bound record on every partition,
    and a matrix that is the audit's complete key list. A run of fewer legs
    is `narrowed`. A tally line without the key count (an older collector)
    cannot prove a complete matrix, so it is `narrowed` too when the caller
    says the run may be narrowed (`assume_complete=False`).
    """

    if conclusion is None:
        return "not-run"
    if tally is None:
        return "no-tally"
    if tally.get("untrusted", True) is not False:
        return "untrusted"
    if tally.get("unsafe"):
        return "unsafe"
    if tally.get("missing"):
        return "missing"
    if tally.get("incomplete"):
        return "incomplete"
    if tally.get("off"):
        return "off"
    if conclusion == "success" and tally.get("matrix") and tally.get("records") == tally.get("matrix"):
        keys = tally.get("partition_keys")
        if tally.get("narrowed") is True or (
            isinstance(keys, int) and not isinstance(keys, bool) and keys != tally.get("matrix")
        ):
            return "narrowed"
        if not isinstance(keys, int) or isinstance(keys, bool) or tally.get("narrowed") is not False:
            # No key count: the collector is older than the count.
            return "complete" if assume_complete else "narrowed"
        return "complete"
    return "incomplete"


STORE_FIELDS = (
    "records",
    "unselected",
    "would_reuse",
    "audited_live",
    "refused",
    "undecided",
    "reused_but_live_differs",
)


def store_totals(rows: Iterable[dict]) -> dict:
    """Sum the tally lines' result store totals over the counted runs.

    Counted are the runs whose verdicts count (complete, narrowed, unsafe).
    A tally line without a `store` object (an older collector, or a run
    without the store) adds nothing, and so does a block with any field
    that is not a count. The reuse rate is would_reuse / unselected, or None with no
    unselected waiver. A run with a reused result that the full audit
    contradicts is a miss and must stay at zero.
    """

    totals = dict.fromkeys(STORE_FIELDS, 0)
    runs = 0
    runs_with_a_miss = 0
    for row in rows:
        if row["state"] not in ("complete", "narrowed", "unsafe"):
            continue
        block = (row.get("tally") or {}).get("store")
        if not isinstance(block, dict) or not block.get("records"):
            continue
        if not all(
            isinstance(block.get(name), int) and not isinstance(block.get(name), bool) and block[name] >= 0
            for name in STORE_FIELDS
        ):
            # One bad field skips the whole block, so the rate stays a ratio
            # of one set of runs.
            continue
        runs += 1
        for name in STORE_FIELDS:
            totals[name] += block[name]
        differs = block.get("reused_but_live_differs")
        if isinstance(differs, int) and not isinstance(differs, bool) and differs > 0:
            runs_with_a_miss += 1
    return {
        **totals,
        "runs": runs,
        "runs_with_a_reuse_miss": runs_with_a_miss,
        "reuse_rate": round(totals["would_reuse"] / totals["unselected"], 4) if totals["unselected"] else None,
    }


def summarize(rows: Iterable[dict], *, event: str = "pull_request") -> dict:
    rows = list(rows)
    states = Counter(row["state"] for row in rows)
    verdicts: Counter = Counter()
    for row in rows:
        tally = row.get("tally") or {}
        if row["state"] in ("complete", "narrowed", "unsafe"):
            verdicts.update({str(k): int(v) for k, v in (tally.get("verdicts") or {}).items()})
    seconds = [
        row["tally"]["selection_seconds_max"]
        for row in rows
        if row.get("tally")
        and isinstance(row["tally"].get("selection_seconds_max"), (int, float))
        and not isinstance(row["tally"].get("selection_seconds_max"), bool)
    ]
    return {
        "event": event,
        "runs": len(rows),
        "states": dict(sorted(states.items())),
        "complete_runs": states.get("complete", 0),
        "narrowed_runs": states.get("narrowed", 0),
        # Complete runs where the full audit flagged a record. Only these can
        # show a miss; the others agree by construction and do not count
        # toward "zero missed".
        "complete_runs_with_a_flagged_record": sum(
            1
            for row in rows
            if row["state"] == "complete"
            and isinstance((row.get("tally") or {}).get("full_flagged"), int)
            and not isinstance(row["tally"]["full_flagged"], bool)
            and row["tally"]["full_flagged"] > 0
        ),
        # The slowest shadow selection of one leg, over all runs with a time.
        "selection_seconds_max": max(seconds) if seconds else None,
        "runs_with_selection_seconds": len(seconds),
        "records_by_verdict": dict(sorted(verdicts.items())),
        "incremental_missed": verdicts.get("incremental_missed", 0),
        "inconclusive": verdicts.get("inconclusive", 0),
        "conclusions": dict(sorted(Counter(str(row.get("conclusion")) for row in rows).items())),
        "untrusted_runs": states.get("untrusted", 0),
        # Result store reuse measured by the shadow (report only).
        "store": store_totals(rows),
    }


def gh_json(args: list[str]) -> object:
    output = subprocess.run(["gh", "api", *args], check=True, capture_output=True, text=True).stdout
    return json.loads(output)


def gh_text(path: str) -> str:
    return subprocess.run(["gh", "api", path], check=True, capture_output=True, text=True).stdout


def days(since: str, until: str) -> list[str]:
    from datetime import date, timedelta

    start, end = date.fromisoformat(since), date.fromisoformat(until)
    if end < start:
        raise ValueError("--until is before --since")
    return [(start + timedelta(days=n)).isoformat() for n in range((end - start).days + 1)]


def collect(
    repo: str,
    workflow: str,
    since: str,
    until: str,
    *,
    event: str = "pull_request",
    fetch_json: Callable[[list[str]], object] = gh_json,
    fetch_text: Callable[[str], str] = gh_text,
    warn: Callable[[str], None] = lambda message: print(message, file=sys.stderr),
) -> list[dict]:
    """Rows for every run of one event, one UTC day per query.

    The runs API returns at most 1,000 results for a filtered query, so the
    range is queried day by day and a day that reaches the cap is reported.
    """

    rows = []
    for day in days(since, until):
        page = 1
        while True:
            runs = fetch_json([
                f"repos/{repo}/actions/workflows/{workflow}/runs"
                f"?event={event}&created={day}&per_page=100&page={page}"
            ])
            batch = runs.get("workflow_runs", []) if isinstance(runs, dict) else []
            total = runs.get("total_count", 0) if isinstance(runs, dict) else 0
            if page == 1 and isinstance(total, int) and total >= RUNS_API_CAP:
                warn(f"warning: {day} has {total} runs; the runs API returns at most {RUNS_API_CAP}, so this day is incomplete")
            for run in batch:
                rows.append(run_row(repo, run, fetch_json, fetch_text, event=event))
            if len(batch) < 100 or page * 100 >= RUNS_API_CAP:
                break
            page += 1
    return rows


def merge_group_distrust(repo, run, fetch_json) -> list[str]:
    """Reasons a merge-group run is not trusted evidence; empty when trusted.

    Independent of the collector's own flag, which runs inside the run.
    """

    reasons = []
    if run.get("event") != "merge_group":
        reasons.append("run is not a merge_group run")
    if not str(run.get("head_branch") or "").startswith("gh-readonly-queue/"):
        reasons.append("run is not on a merge queue branch")
    head = run.get("head_sha")
    if not isinstance(head, str) or not re.fullmatch(r"[0-9a-f]{40}", head):
        return [*reasons, "run names no head commit"]
    try:
        commit = fetch_json([f"repos/{repo}/commits/{head}"])
    except subprocess.CalledProcessError:
        return [*reasons, "head commit cannot be read"]
    # The file list of a commit is its difference from its first parent.
    # That is the whole queue entry only for a merge commit (a queue with
    # the merge method): the first parent is the entry's base. A squash or
    # rebase queue gives a commit of one parent, and for a pull request of
    # several commits its list is the last commit only.
    parents = commit.get("parents") if isinstance(commit, dict) else None
    if not isinstance(parents, list) or len(parents) != 2:
        return [*reasons, "head commit is not a merge commit of two parents"]
    files = commit.get("files") if isinstance(commit, dict) else None
    if not isinstance(files, list) or len(files) >= 300:
        # The commits API lists at most 300 files.
        return [*reasons, "head commit's file list is missing or not complete"]
    for item in files:
        names = [item.get("filename"), item.get("previous_filename")] if isinstance(item, dict) else [None]
        if any(not isinstance(name, str) and name is not None for name in names) or names[0] is None:
            return [*reasons, "head commit's file list cannot be read"]
        if any(name is not None and name.split("/", 1)[0] == ".github" for name in names):
            reasons.append(f"head commit changes .github/: {names[0]}")
            break
    return reasons


def run_row(repo, run, fetch_json, fetch_text, *, event: str = "pull_request") -> dict:
    jobs = fetch_json([f"repos/{repo}/actions/runs/{run['id']}/jobs?per_page=100&filter=latest"])
    job = next(
        (item for item in (jobs.get("jobs", []) if isinstance(jobs, dict) else []) if item.get("name") == JOB_NAME),
        None,
    )
    conclusion = job.get("conclusion") if job else None
    tally = None
    if job and job.get("status") == "completed" and conclusion not in (None, "skipped", "cancelled"):
        try:
            tally = parse_tally(fetch_text(f"repos/{repo}/actions/jobs/{job['id']}/logs"))
        except subprocess.CalledProcessError:
            tally = None
    conclusion_for_state = None if (job and conclusion in ("skipped", "cancelled")) else conclusion
    # A merge group always runs every leg; a pull request can be narrowed.
    state = classify(conclusion_for_state, tally, assume_complete=event == "merge_group")
    distrust: list[str] = []
    if event == "merge_group" and state in ("complete", "narrowed", "unsafe", "missing", "incomplete", "off"):
        distrust = merge_group_distrust(repo, run, fetch_json)
        if distrust:
            state = "untrusted"
    return {
        "run_id": run["id"],
        "event": event,
        "untrusted_reasons": distrust,
        "pr": [item.get("number") for item in run.get("pull_requests") or []],
        "head_sha": run.get("head_sha"),
        "created_at": run.get("created_at"),
        "conclusion": conclusion,
        "tally": tally,
        "state": state,
    }


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--repo", required=True)
    parser.add_argument("--workflow", default="repository-checks.yml")
    parser.add_argument("--since", required=True, help="YYYY-MM-DD (UTC, inclusive)")
    parser.add_argument("--until", required=True, help="YYYY-MM-DD (UTC, inclusive)")
    parser.add_argument(
        "--event",
        choices=EVENTS,
        default="pull_request",
        help="which runs to tally: pull requests (default) or merge groups",
    )
    parser.add_argument("--json", action="store_true", help="print rows and totals as JSON")
    args = parser.parse_args(argv)
    if not DATE.fullmatch(args.since) or not DATE.fullmatch(args.until):
        parser.error("--since and --until must be YYYY-MM-DD")
    try:
        rows = collect(args.repo, args.workflow, args.since, args.until, event=args.event)
    except ValueError as error:
        parser.error(str(error))
    totals = summarize(rows, event=args.event)
    if args.json:
        print(json.dumps({"rows": rows, "totals": totals}, indent=1, sort_keys=True))
    else:
        for row in rows:
            tally = row["tally"] or {}
            print(f"{row['created_at']} run {row['run_id']} PR {row['pr']} {row['state']:<10} "
                  f"{row['conclusion']} verdicts={tally.get('verdicts', {})}")
        print(json.dumps(totals, sort_keys=True))
    return 0


if __name__ == "__main__":
    sys.exit(main())

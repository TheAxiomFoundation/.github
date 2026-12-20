"""Checks for scripts/waiver_shadow_tally.py (no network: fake gh fetchers)."""

from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))

import waiver_shadow_tally as tally  # noqa: E402


def line(**values) -> str:
    base = {
        "matrix": 52, "partition_keys": 52, "narrowed": False, "event": "pull_request",
        "records": 52, "verdicts": {"agree": 52}, "unavailable": 0, "off": False,
        "unsafe": 0, "missing": 0, "incomplete": 0, "validate_result": "success", "untrusted": False,
    }
    base.update(values)
    return "2026-12-01T00:00:00.0Z WAIVER_SHADOW_TALLY " + json.dumps(base) + "\n"


def test_parse_takes_the_first_exact_tally_line() -> None:
    log = "noise\n" + line(records=1) + line(records=52)
    assert tally.parse_tally(log)["records"] == 1
    # A tally text inside another line is not a tally line.
    assert tally.parse_tally("2026Z - us: missed WAIVER_SHADOW_TALLY {}\n" + line(records=7))["records"] == 7
    assert tally.parse_tally("no tally here\n") is None
    assert tally.parse_tally("WAIVER_SHADOW_TALLY [1, 2]\n") is None
    # A broken first tally line is not replaced by a later one.
    assert tally.parse_tally("WAIVER_SHADOW_TALLY {broken\n" + line()) is None


def test_classify_orders_unsafe_before_everything() -> None:
    assert tally.classify(None, None) == "not-run"
    assert tally.classify("success", None) == "no-tally"
    assert tally.classify("failure", json.loads(line(unsafe=1, missing=1).split(" ", 2)[2])) == "unsafe"
    assert tally.classify("failure", json.loads(line(missing=1).split(" ", 2)[2])) == "missing"
    assert tally.classify("success", json.loads(line(incomplete=3).split(" ", 2)[2])) == "incomplete"
    assert tally.classify("success", json.loads(line(off=True, records=0, unavailable=52).split(" ", 2)[2])) == "off"
    assert tally.classify("success", json.loads(line().split(" ", 2)[2])) == "complete"
    assert tally.classify("success", json.loads(line(records=51).split(" ", 2)[2])) == "incomplete"
    # Evidence needs the collector's success and a trusted run.
    assert tally.classify("failure", json.loads(line().split(" ", 2)[2])) == "incomplete"
    assert tally.classify("success", json.loads(line(untrusted=True).split(" ", 2)[2])) == "untrusted"
    assert tally.classify("success", {k: v for k, v in json.loads(line().split(" ", 2)[2]).items() if k != "untrusted"}) == "untrusted"


def parsed(**values) -> dict:
    return json.loads(line(**values).split(" ", 2)[2])


# Known-bad: a pull request narrowed to 3 of 52 legs has a record on each of
# its 3 legs. It was counted as a complete comparison.
def test_a_run_of_some_legs_is_narrowed_and_not_complete() -> None:
    narrowed = parsed(matrix=3, records=3, verdicts={"agree": 3}, narrowed=True)
    assert tally.classify("success", narrowed) == "narrowed"
    # The key count alone decides too, and wins over a wrong flag.
    assert tally.classify("success", parsed(matrix=3, records=3, narrowed=False)) == "narrowed"
    assert tally.classify("success", parsed(narrowed=True)) == "narrowed"
    for bad in (True, "52", None, 52.0):
        assert tally.classify("success", parsed(partition_keys=bad)) == "narrowed"
    # A tally line of a collector older than the key count proves no
    # complete matrix for a pull request; a merge group runs every leg.
    old = {k: v for k, v in parsed().items() if k not in ("partition_keys", "narrowed", "event")}
    assert tally.classify("success", old) == "narrowed"
    assert tally.classify("success", old, assume_complete=True) == "complete"
    assert tally.classify("success", narrowed, assume_complete=True) == "narrowed"
    # A narrowed run is still unsafe, missing or untrusted first.
    assert tally.classify("failure", parsed(matrix=3, records=3, narrowed=True, unsafe=1)) == "unsafe"
    assert tally.classify("success", parsed(matrix=3, records=3, narrowed=True, untrusted=True)) == "untrusted"

    runs = [{"id": 1, "head_sha": "a", "created_at": "t1"}, {"id": 2, "head_sha": "b", "created_at": "t2"}]
    logs = {11: line(), 12: line(matrix=3, records=3, verdicts={"agree": 2, "incremental_extra": 1}, narrowed=True)}
    fetch_json, fetch_text = fake(runs, {1: [job(11, "success")], 2: [job(12, "success")]}, logs)
    rows = tally.collect("o/r", "w.yml", "2026-12-01", "2026-12-01", fetch_json=fetch_json, fetch_text=fetch_text)
    totals = tally.summarize(rows)
    assert [row["state"] for row in rows] == ["complete", "narrowed"]
    assert totals["complete_runs"] == 1 and totals["narrowed_runs"] == 1
    assert totals["event"] == "pull_request"
    assert totals["selection_seconds_max"] is None and totals["runs_with_selection_seconds"] == 0
    timed = tally.summarize([
        {"state": "complete", "tally": parsed(selection_seconds_max=3.5)},
        {"state": "narrowed", "tally": parsed(selection_seconds_max=61.0)},
        {"state": "complete", "tally": parsed(selection_seconds_max=True)},
        {"state": "not-run", "tally": None},
    ])
    assert timed["selection_seconds_max"] == 61.0 and timed["runs_with_selection_seconds"] == 2
    # The narrowed run's records are still counted by verdict.
    assert totals["records_by_verdict"] == {"agree": 54, "incremental_extra": 1}


def test_only_a_complete_run_with_a_flagged_record_can_show_a_miss() -> None:
    rows = [
        {"state": "complete", "tally": parsed(full_flagged=0)},
        {"state": "complete", "tally": parsed(full_flagged=2)},
        {"state": "complete", "tally": parsed()},  # an older collector
        {"state": "complete", "tally": parsed(full_flagged=True)},
        {"state": "narrowed", "tally": parsed(full_flagged=3)},
        {"state": "unsafe", "tally": parsed(full_flagged=1)},
        {"state": "not-run", "tally": None},
    ]
    totals = tally.summarize(rows)
    assert totals["complete_runs"] == 4
    assert totals["complete_runs_with_a_flagged_record"] == 1


def store_block(**values) -> dict:
    block = {"records": 3, "unselected": 100, "would_reuse": 60, "audited_live": 40,
             "refused": 0, "undecided": 0, "reused_but_live_differs": 0}
    block.update(values)
    return block


def test_store_totals_give_the_reuse_rate_and_the_reuse_misses() -> None:
    rows = [
        {"state": "complete", "tally": parsed(store=store_block())},
        {"state": "narrowed", "tally": parsed(store=store_block(unselected=50, would_reuse=40, audited_live=10))},
        {"state": "unsafe", "tally": parsed(store=store_block(would_reuse=10, reused_but_live_differs=2))},
        {"state": "complete", "tally": parsed(store=store_block(records=0, unselected=0, would_reuse=0))},
        {"state": "complete", "tally": parsed()},  # an older collector
        {"state": "complete", "tally": parsed(store=store_block(unselected="9", undecided=1))},
        {"state": "complete", "tally": parsed(store=store_block(refused=True))},
        {"state": "untrusted", "tally": parsed(store=store_block(unselected=1000))},
        {"state": "not-run", "tally": None},
    ]
    found = tally.summarize(rows)["store"]
    assert found == {
        "records": 9, "unselected": 250, "would_reuse": 110, "audited_live": 90,
        "refused": 0, "undecided": 0, "reused_but_live_differs": 2,
        "runs": 3, "runs_with_a_reuse_miss": 1, "reuse_rate": 0.44,
    }
    assert tally.summarize([])["store"]["reuse_rate"] is None


HEAD = "c" * 40
TWO = [{"sha": "a" * 40}, {"sha": "b" * 40}]


def merge_group_run(**values) -> dict:
    run = {"id": 1, "head_sha": HEAD, "created_at": "t1", "event": "merge_group",
           "head_branch": "gh-readonly-queue/main/pr-7-" + "d" * 40, "pull_requests": []}
    run.update(values)
    return run


def merge_group_rows(run: dict, files, log: str | None = None) -> list[dict]:
    fetch_json, fetch_text = fake([run], {1: [job(11, "success")]}, {11: log or line(event="merge_group")})

    def with_commits(args):
        if "/commits/" in args[0]:
            if isinstance(files, Exception):
                raise files
            return files
        return fetch_json(args)

    return tally.collect("o/r", "w.yml", "2026-12-01", "2026-12-01", event="merge_group",
                         fetch_json=with_commits, fetch_text=fetch_text)


def test_a_merge_group_run_is_trusted_by_its_own_rule() -> None:
    clean = {"parents": TWO, "files": [{"filename": "us-az/policies/x.yaml"}]}
    row = merge_group_rows(merge_group_run(), clean)[0]
    assert row["state"] == "complete" and row["untrusted_reasons"] == [] and row["event"] == "merge_group"
    assert tally.summarize([row], event="merge_group")["event"] == "merge_group"
    cases = [
        (merge_group_run(), {"parents": TWO, "files": [{"filename": ".github/workflows/repository-checks.yml"}]}, "changes .github/"),
        (merge_group_run(), {"parents": TWO, "files": [{"filename": "a", "previous_filename": ".github/a"}]}, "changes .github/"),
        (merge_group_run(event="pull_request"), clean, "not a merge_group run"),
        (merge_group_run(head_branch="main"), clean, "not on a merge queue branch"),
        (merge_group_run(head_sha="abc"), clean, "names no head commit"),
        (merge_group_run(), {"parents": TWO, "files": [{"filename": "a"}] * 300}, "not complete"),
        (merge_group_run(), {"parents": TWO}, "missing or not complete"),
        # Known-bad: a squash or rebase queue. The commit's file list is not
        # the whole entry, so a clean list proves nothing.
        (merge_group_run(), {"parents": TWO[:1], "files": [{"filename": "a"}]}, "not a merge commit"),
        (merge_group_run(), {"parents": [*TWO, TWO[0]], "files": [{"filename": "a"}]}, "not a merge commit"),
        (merge_group_run(), {"files": [{"filename": "a"}]}, "not a merge commit"),
        (merge_group_run(), {"parents": "2", "files": []}, "not a merge commit"),
        (merge_group_run(), {"parents": TWO, "files": [{"name": "a"}]}, "cannot be read"),
        (merge_group_run(), tally.subprocess.CalledProcessError(1, "gh"), "cannot be read"),
    ]
    for run, files, reason in cases:
        row = merge_group_rows(run, files)[0]
        assert row["state"] == "untrusted", (reason, row)
        assert any(reason in item for item in row["untrusted_reasons"]), (reason, row)
    # The collector's own flag still counts.
    assert merge_group_rows(merge_group_run(), clean, line(untrusted=True))[0]["state"] == "untrusted"
    # A pull-request run is not judged by this rule.
    fetch_json, fetch_text = fake([merge_group_run()], {1: [job(11, "success")]}, {11: line()})
    rows = tally.collect("o/r", "w.yml", "2026-12-01", "2026-12-01", fetch_json=fetch_json, fetch_text=fetch_text)
    assert rows[0]["state"] == "complete" and rows[0]["untrusted_reasons"] == []


def fake(runs: list[dict], jobs: dict[int, list[dict]], logs: dict[int, str], *, total: int | None = None):
    def fetch_json(args):
        path = args[0]
        if "/workflows/" in path:
            page = int(path.rsplit("page=", 1)[1])
            day = path.split("created=", 1)[1].split("&", 1)[0]
            todays = [run for run in runs if run.get("day", "2026-12-01") == day]
            return {"workflow_runs": todays if page == 1 else [], "total_count": total if total is not None else len(todays)}
        run_id = int(path.split("/runs/", 1)[1].split("/", 1)[0])
        return {"jobs": jobs.get(run_id, [])}

    def fetch_text(path):
        return logs[int(path.split("/jobs/", 1)[1].split("/", 1)[0])]

    return fetch_json, fetch_text


def job(job_id: int, conclusion: str | None, status: str = "completed", name: str = tally.JOB_NAME) -> dict:
    return {"id": job_id, "name": name, "status": status, "conclusion": conclusion}


def test_collect_and_summarize_count_runs_and_verdicts() -> None:
    runs = [
        {"id": 1, "head_sha": "a", "created_at": "t1", "pull_requests": [{"number": 10}]},
        {"id": 2, "head_sha": "b", "created_at": "t2", "pull_requests": []},
        {"id": 3, "head_sha": "c", "created_at": "t3", "pull_requests": []},
        {"id": 4, "head_sha": "d", "created_at": "t4", "pull_requests": []},
        {"id": 5, "head_sha": "e", "created_at": "t5", "pull_requests": []},
    ]
    jobs = {
        1: [job(11, "success"), job(99, "success", name="validate / validate")],
        2: [job(12, "failure")],
        3: [job(13, "cancelled")],
        4: [],
        5: [job(15, "success")],
    }
    logs = {
        11: line(),
        12: line(verdicts={"agree": 51, "incremental_missed": 1}, unsafe=1),
        15: line(off=True, records=0, unavailable=52, verdicts={}),
    }
    fetch_json, fetch_text = fake(runs, jobs, logs)
    rows = tally.collect("o/r", "repository-checks.yml", "2026-12-01", "2026-12-02",
                         fetch_json=fetch_json, fetch_text=fetch_text)
    assert [row["state"] for row in rows] == ["complete", "unsafe", "not-run", "not-run", "off"]
    assert rows[0]["pr"] == [10]
    totals = tally.summarize(rows)
    assert totals["runs"] == 5
    assert totals["complete_runs"] == 1
    assert totals["incremental_missed"] == 1
    assert totals["records_by_verdict"] == {"agree": 103, "incremental_missed": 1}
    assert totals["states"] == {"complete": 1, "not-run": 2, "off": 1, "unsafe": 1}


def test_collect_queries_one_day_at_a_time_and_warns_at_the_cap() -> None:
    runs = [
        {"id": 1, "day": "2026-12-01", "head_sha": "a", "created_at": "t1"},
        {"id": 2, "day": "2026-12-03", "head_sha": "b", "created_at": "t2"},
    ]
    fetch_json, fetch_text = fake(runs, {1: [job(11, "success")], 2: [job(12, "success")]},
                                  {11: line(), 12: line()}, total=1000)
    warnings = []
    rows = tally.collect("o/r", "w.yml", "2026-12-01", "2026-12-03",
                         fetch_json=fetch_json, fetch_text=fetch_text, warn=warnings.append)
    assert [row["run_id"] for row in rows] == [1, 2]
    assert len(warnings) == 3 and "at most 1000" in warnings[0]


def test_collect_lists_the_runs_of_the_event_it_is_given() -> None:
    queries = []
    fetch_json, fetch_text = fake(
        [{"id": 1, "head_sha": "a", "created_at": "t1"}], {1: [job(11, "success")]}, {11: line()}
    )

    def recording(args):
        queries.append(args[0])
        return fetch_json(args)

    for event in (None, "pull_request"):
        queries.clear()
        options = {} if event is None else {"event": event}
        rows = tally.collect("o/r", "repository-checks.yml", "2026-12-01", "2026-12-01",
                             fetch_json=recording, fetch_text=fetch_text, **options)
        assert [row["state"] for row in rows] == ["complete"]
        listed = [query for query in queries if "/workflows/" in query]
        assert listed and all(f"?event={event or 'pull_request'}&" in query for query in listed)
    assert rows[0]["pr"] == []
    queries.clear()
    rows = merge_group_rows_recording(queries)
    assert any("?event=merge_group&" in query for query in queries)
    # A merge-group run has no pull request numbers; the row still counts.
    assert rows[0]["pr"] == [] and rows[0]["state"] == "complete"


def merge_group_rows_recording(queries: list) -> list[dict]:
    fetch_json, fetch_text = fake([merge_group_run()], {1: [job(11, "success")]}, {11: line(event="merge_group")})

    def recording(args):
        queries.append(args[0])
        if "/commits/" in args[0]:
            return {"parents": TWO, "files": []}
        return fetch_json(args)

    return tally.collect("o/r", "w.yml", "2026-12-01", "2026-12-01", event="merge_group",
                         fetch_json=recording, fetch_text=fetch_text)


def test_main_takes_only_the_two_shadow_events() -> None:
    assert tally.EVENTS == ("pull_request", "merge_group")
    try:
        tally.main(["--repo", "o/r", "--since", "2026-12-01", "--until", "2026-12-01", "--event", "push"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("an event without a shadow was accepted")


def test_main_refuses_bad_dates() -> None:
    try:
        tally.main(["--repo", "o/r", "--since", "yesterday", "--until", "2026-12-01"])
    except SystemExit as exc:
        assert exc.code == 2
    else:
        raise AssertionError("bad date accepted")


def main() -> None:
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            function()
            print(f"{name}: ok")


if __name__ == "__main__":
    main()

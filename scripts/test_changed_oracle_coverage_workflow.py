#!/usr/bin/env python3
"""Exercise validate-rulespec.yml's changed-file PolicyEngine oracle coverage gate.

The filter matches selected atomic modules to ``items[].file`` relative to the
report's ``root``. The fixtures exercise both checkout-relative paths and paths
that include the repository name when the root is the checkout's parent.

In the generated scenarios, "changed" means selected for coverage.

* The gate fails if and only if a changed module that defines executable
  outputs matched no report item, or a matched item is unmapped, or a matched
  item is comparable but untested. Otherwise it passes and reports the number
  of matched outputs.
* A passing gate matched at least one item for every changed
  module that defines executable outputs.
* The verdict is identical whether the classifier ran on
  the exact checkout (repo-relative paths) or on the parent workspace
  (``<repo>/...`` paths, the nested rulespec-us/rulespec-us layout).
* Items for unselected modules and for sibling checkouts never
  change the verdict.
* When every module changed and was classified, compare with the encoder's
  whole-repository decision when installed. The standalone CI job uses a
  reference model of the same two flags.
* On the parent-workspace layout, where
  validate-rulespec-legacy-pending-safe.yml keeps its ``<repo>/<path>`` keys,
  the gate and the legacy filter pick the same items and reach the same
  verdict for the statuses both handle alike.
"""

from __future__ import annotations

import contextlib
import io
import json
import os
import re
import subprocess
import sys
import tempfile
import unittest
from dataclasses import dataclass
from importlib.util import find_spec
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch

from hypothesis import example, given, settings
from hypothesis import strategies as st

from test_validate_rulespec_workflow import (
    CALLER_INPUTS_BASELINE,
    SELECTOR_WORKFLOW_TOOLCHAIN,
    VALIDATION_CALLER,
    WORKFLOW_TOOLCHAIN,
    run_import_aware_selection,
    run_validation_targets,
    selection_workflow,
)

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / ".github/workflows/validate-rulespec.yml"
STEP = "Validate changed PolicyEngine oracle coverage classification"
PUSH_STEP = "Validate PolicyEngine oracle coverage classification"
ET_MODULE = "et/regulations/dir-1021-2024/vat-electricity-water-exemption-directive.yaml"
STATUSES = (
    "comparable",
    "unmapped",
    "known_not_comparable",
    "pending_classification",
    "incomplete_comparable",
)


def step_source(workflow: str, name: str, next_name: str) -> str:
    start = workflow.index(f"      - name: {name}\n")
    end = workflow.index(f"      - name: {next_name}\n", start)
    return workflow[start:end]


def heredoc_source(step: str, command: str) -> str:
    marker = f"{command}\n"
    start = step.index(marker) + len(marker)
    end = step.index("\n          PY", start)
    return "\n".join(
        line.removeprefix("          ") for line in step[start:end].splitlines()
    )


WORKFLOW_TEXT = WORKFLOW.read_text()
GATE_STEP = step_source(WORKFLOW_TEXT, STEP, "Run repository tests")
# The gate runs its filter in isolated mode (-I), so the extraction marker
# carries the flag; dropping it from the workflow fails this test.
GATE_SOURCE = heredoc_source(
    GATE_STEP,
    '          python -I - "$coverage_json" "$RULESPEC_FILE_LIST" <<\'PY\'',
)
GATE_CODE = compile(GATE_SOURCE, "<changed-oracle-coverage-gate>", "exec")

# The legacy workflow keeps the parent-workspace root and its `<repo>/<path>`
# keys. It is a second implementation of the same item attribution, so the
# differential property below runs both on that layout.
LEGACY_WORKFLOW = ROOT / ".github/workflows/validate-rulespec-legacy-pending-safe.yml"
LEGACY_TEXT = LEGACY_WORKFLOW.read_text()
LEGACY_STEP = LEGACY_TEXT[
    LEGACY_TEXT.index(f"      - name: {STEP}\n") : LEGACY_TEXT.index("\n  validate-complete:")
]
LEGACY_CODE = compile(
    heredoc_source(
        LEGACY_STEP,
        '          python - "$coverage_json" "$RULESPEC_FILE_LIST" <<\'PY\'',
    ),
    "<legacy-changed-oracle-coverage-filter>",
    "exec",
)


@dataclass
class Result:
    status: int
    stdout: str
    stderr: str


def write_module(workspace: Path, path: str, rules: list[dict], *, fmt: str = "rulespec/v1") -> None:
    target = workspace / path
    target.parent.mkdir(parents=True, exist_ok=True)
    lines = [f"format: {fmt}", "rules:"] if rules else [f"format: {fmt}", "rules: []"]
    for rule in rules:
        lines.append(f"  - name: {rule.get('name', '')!r}")
        lines.append(f"    kind: {rule['kind']}")
    target.write_text("\n".join(lines) + "\n")


def layout(base: Path, repo: str, root_kind: str) -> tuple[Path, Path]:
    """Return (workspace, classifier root) the way GitHub Actions lays them out."""
    workspace = base / repo / repo
    workspace.mkdir(parents=True, exist_ok=True)
    return workspace, workspace if root_kind == "exact" else workspace.parent


def display(workspace: Path, root: Path, path: str) -> str:
    """Mirror axiom-oracles' _display_file_path: relative to the --root."""
    return (workspace / path).relative_to(root).as_posix()


def item(file: str, legal_id: str, status: str, tested: bool = True, repo: str = "") -> dict:
    return {
        "file": file,
        "legal_id": legal_id,
        "repo": repo,
        "status": status,
        "tested": tested,
    }


def run_gate(
    workspace: Path,
    *,
    root: Path | str | None,
    items: list[dict],
    changed: list[str],
    code=GATE_CODE,
) -> Result:
    with tempfile.TemporaryDirectory() as scratch:
        coverage = Path(scratch) / "coverage.json"
        payload: dict = {"items": items}
        if root is not None:
            payload["root"] = str(root)
        coverage.write_text(json.dumps(payload))
        file_list = Path(scratch) / "rulespec-files.txt"
        file_list.write_text("".join(f"{path}\n" for path in changed))
        stdout, stderr = io.StringIO(), io.StringIO()
        previous_argv = sys.argv
        previous_workspace = os.environ.get("GITHUB_WORKSPACE")
        sys.argv = ["-", str(coverage), str(file_list)]
        os.environ["GITHUB_WORKSPACE"] = str(workspace)
        status = 0
        try:
            with contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                exec(code, {"__name__": "__main__"})
        except SystemExit as exc:
            status = exc.code if isinstance(exc.code, int) else (0 if exc.code is None else 1)
        finally:
            sys.argv = previous_argv
            if previous_workspace is None:
                os.environ.pop("GITHUB_WORKSPACE", None)
            else:
                os.environ["GITHUB_WORKSPACE"] = previous_workspace
        return Result(status, stdout.getvalue(), stderr.getvalue())


def five_output_fixture(base: Path, root_kind: str, status: str, tested: bool = True):
    workspace, root = layout(base, "rulespec-et", root_kind)
    names = [f"output_{index}" for index in range(5)]
    write_module(workspace, ET_MODULE, [{"name": name, "kind": "derived"} for name in names])
    legal = ET_MODULE.removesuffix(".yaml")
    items = [
        item(display(workspace, root, ET_MODULE), f"{legal}#{name}", status, tested, "rulespec-et")
        for name in names
    ]
    return workspace, root, items


# --- Example regressions -------------------------------------------------


def test_nested_programs_module_reaches_changed_coverage() -> None:
    module = "il/statutes/programs/benefit.yaml"
    paths = [module, "il/programs/benefit.yaml", "programs/benefit.yaml"]
    # Explicit roots put both ProgramSpec locations in scope for the selector.
    mode, selected, companions = run_validation_targets(
        dict.fromkeys(paths, ""), roots="il programs", roots_input="il programs"
    )
    with tempfile.TemporaryDirectory() as temp:
        workspace, root = layout(Path(temp), "rulespec-il", "exact")
        for path in paths:
            (workspace / path).parent.mkdir(parents=True, exist_ok=True)
            (workspace / path).touch()
        report = [item(module, "il:statutes/programs/benefit#output_0", "unmapped")]
        result = run_gate(workspace, root=root, items=report, changed=selected)
    assert (mode, selected, companions) == ("changed", [module], []), (selected, result)
    assert result.status == 1 and "#output_0: unmapped" in result.stderr, result


def guard_program_spec_path():
    """Load the workflow's own predicate and its jurisdiction expression."""
    steps = selection_workflow(WORKFLOW_TEXT)["jobs"]["shards"]["steps"]
    guard = next(s["run"] for s in steps if "def program_spec_path(" in s.get("run", ""))
    jurisdiction = next(line for line in guard.splitlines() if line.startswith("JURISDICTION ="))
    predicate = guard[guard.index("def program_spec_path("):guard.index("def encoded_module_path(")]
    namespace = {"re": re}
    exec(jurisdiction + "\n" + predicate, namespace)
    return namespace["program_spec_path"]


def money_scan(temp: str, roots: str, mode: str) -> list[str]:
    steps = selection_workflow(WORKFLOW_TEXT)["jobs"]["validate"]["steps"]
    money = next(s for s in steps if s.get("name") == "Require money proof atoms")
    source = money["run"]
    scan = source[source.index("atomic_roots=()"):source.index('if [ "${#money_atom_files[@]}"')]
    scan += 'if [ "${#money_atom_files[@]}" -gt 0 ]; then printf "%s\\n" "${money_atom_files[@]}"; fi'
    return sorted(subprocess.run(
        ["bash", "-euc", scan],
        cwd=temp, text=True, check=True, capture_output=True,
        env={**os.environ, **money["env"], "RUNNER_TEMP": temp,
             "VALIDATE_ROOTS": roots, "VALIDATE_ROOTS_INPUT": mode},
    ).stdout.splitlines())


def target_scan(temp: str, roots: str, *paths: str) -> None:
    steps = selection_workflow(WORKFLOW_TEXT)["jobs"]["validate"]["steps"]
    selector = next(s for s in steps if s.get("id") == "validation_targets")
    source = selector["run"]
    functions = source[source.index("rulespec_file_list="):source.index("classify_toolchain_change()")]
    command = 'for path do add_rulespec_target "$path"; done' if paths else "add_all_rulespec_targets"
    subprocess.run(
        ["bash", "-euc", functions + command, "bash", *paths], cwd=temp,
        text=True, check=True, capture_output=True,
        env={**os.environ, **selector["env"], "RUNNER_TEMP": temp,
             "VALIDATE_ROOTS": roots, "VALIDATE_ROOTS_INPUT": "explicit"},
    )


@settings(max_examples=12, deadline=None, database=None)
@example("0", 1)
@given(st.text(alphabet="ab09_-", min_size=1, max_size=8), st.integers(1, 4))
def test_programs_exclusions_match_guard(suffix: str, depth: int) -> None:
    directories = [
        "il/statutes", "programs", "il/programs", "il/programs/nested",
        "il/statutes/programs", "statutes/programs",
        "us-ca-1_x/programs", "uk--x/programs", f"fr-{suffix}/programs",
        "il/statutes/" + "part/" * depth + "programs",
    ]
    # Distinct stems require discovery of both modules and companions.
    modules = [f"{directory}/benefit.yaml" for directory in directories]
    companions = [f"{directory}/other.test.yml" for directory in directories]
    program_spec_path = guard_program_spec_path()
    expected = sorted(path for path in modules if not program_spec_path(path))
    expected_tests = sorted(path for path in companions if not program_spec_path(path))
    roots = " ".join(sorted({path.split("/")[0] for path in modules}))
    with tempfile.TemporaryDirectory() as temp:
        for path in modules + companions:
            target = Path(temp) / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch()

        target_scan(temp, roots, *modules)
        direct = sorted((Path(temp) / "rulespec-files.txt").read_text().splitlines())
        target_scan(temp, roots)
        full = sorted((Path(temp) / "rulespec-files.txt").read_text().splitlines())
        tests = sorted((Path(temp) / "rulespec-test-files.txt").read_text().splitlines())
        atoms = money_scan(temp, roots, "explicit")
    assert direct == expected, (direct, expected)
    assert full == expected, (full, expected)
    assert tests == expected_tests, (tests, expected_tests)
    assert atoms == expected, (atoms, expected)


ROOT_SPELLINGS = {
    "il": "il", "./il": "il", "il/": "il", "./il/": "il", "il//": "il",
    "il ./il il//": "il", "./programs": "programs", "./il ./programs": "il programs",
}
ATOMIC = "il/statutes/programs/benefit.yaml"
COMPANION = "il/statutes/programs/benefit.test.yaml"
PROGRAM_PATHS = [
    f"{directory}/other{suffix}"
    for directory in ("programs", "il/programs", "il/programs/nested")
    for suffix in (".yaml", ".test.yml")
]


def test_explicit_root_scans_use_git_paths() -> None:
    files = dict.fromkeys([ATOMIC, COMPANION, *PROGRAM_PATHS], "")
    with tempfile.TemporaryDirectory() as temp:
        for path in files:
            target = Path(temp) / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.touch()
        for spelling, canonical in ROOT_SPELLINGS.items():
            result = run_import_aware_selection({}, files=files, roots_input=spelling, event="push")
            roots = result.get("caller-validation-roots") or result["roots"]
            atoms = money_scan(temp, roots, result.get("caller-roots-mode", "explicit"))
            mode, modules, companions = result["targets"]["__all__"]
            expected = [] if canonical == "programs" else [ATOMIC]
            actual = (modules, companions, atoms)
            assert actual == (expected, [COMPANION] if expected else [], expected), (spelling, actual)
            assert mode == "full-push" and roots == result["roots"] == canonical, (spelling, roots)


def test_changed_module_and_companion_use_git_paths() -> None:
    for spelling, canonical in ROOT_SPELLINGS.items():
        selected = {}
        for changed, unchanged in ((ATOMIC, COMPANION), (COMPANION, ATOMIC)):
            result = run_import_aware_selection(
                {changed: "", **dict.fromkeys(PROGRAM_PATHS, "")},
                files={unchanged: ""}, roots_input=spelling,
            )
            selected[changed] = result["targets"]["__all__"]
        expected = ("changed", [], []) if canonical == "programs" else ("changed", [ATOMIC], [COMPANION])
        assert selected == {ATOMIC: expected, COMPANION: expected}, (spelling, selected)
        assert result["roots"] == canonical, (spelling, result["roots"])


def assert_layout_refuses_roots(spelling: str, directory: str = "il") -> None:
    files = {VALIDATION_CALLER: CALLER_INPUTS_BASELINE, "known-validation-gaps.yaml": "",
             f"{directory}/statutes/benefit.yaml": "", f"{directory}/statutes/benefit.test.yaml": ""}
    result = run_import_aware_selection(
        {}, files=files, roots_input=spelling, event="push", check_layout=True, guard_programs=True,
    )
    with tempfile.TemporaryDirectory() as temp:
        for name in files:
            path = Path(temp) / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.touch()
        roots = result["caller-validation-roots"] or result["roots"]
        atoms = money_scan(temp, roots, result["caller-roots-mode"])
    layout = result["layout"]
    assert layout.returncode != 0 and "validate-roots" in layout.stderr, (
        spelling, layout.returncode, layout.stderr, result["targets"], atoms,
    )
    assert result["targets"] == {"__all__": ("full-push", [], [])}, result["targets"]
    assert not roots and not atoms, (spelling, roots, atoms)


def test_layout_refuses_repository_root() -> None:
    for spelling in ("", ".", "./"):
        assert_layout_refuses_roots(spelling)


def test_layout_refuses_leading_dash() -> None:
    for spelling in ("./-il", "-il"):
        assert_layout_refuses_roots(spelling, "-il")


@settings(max_examples=8, deadline=None, database=None)
@example(23)
@given(st.integers(1, 125))
def test_property_find_errors_stop_both_scans(status: int) -> None:
    with tempfile.TemporaryDirectory() as temp:
        (Path(temp) / "il").mkdir()
        find = Path(temp) / "find"
        find.write_text(f"#!/bin/sh\necho il/partial.yaml\nexit {status}\n")
        find.chmod(0o755)
        codes = []
        with patch.dict(os.environ, PATH=temp + os.pathsep + os.environ["PATH"]):
            for scan, args in ((target_scan, ()), (money_scan, ("explicit",))):
                try:
                    scan(temp, "il", *args)
                except subprocess.CalledProcessError as error:
                    codes.append(error.returncode)
                else:
                    codes.append(0)
        assert codes == [status, status], codes


def test_root_spelling_change_preserves_caller_scope() -> None:
    def caller(roots: str) -> str:
        return CALLER_INPUTS_BASELINE.replace("validate-roots: auto", f"validate-roots: {roots}")

    result = run_import_aware_selection(
        {VALIDATION_CALLER: caller("il/")},
        files={VALIDATION_CALLER: caller("./il"), WORKFLOW_TOOLCHAIN: SELECTOR_WORKFLOW_TOOLCHAIN,
               ATOMIC: "", COMPANION: "", "il/programs/benefit.yaml": ""},
        roots_input="il/", bind_workflow_inputs=True, check_layout=True,
    )
    assert result["layout"].returncode == 0, result["layout"]
    assert result["caller-validation-roots"] == result["roots"] == "il"
    assert result["targets"] == {"__all__": ("full-caller-inputs", [ATOMIC], [COMPANION])}


def test_auto_scalar_styles_select_changed_and_money_files() -> None:
    with tempfile.TemporaryDirectory() as temp:
        path = Path(temp) / ATOMIC
        path.parent.mkdir(parents=True)
        path.touch()
        for scalar in ("|\n  auto", "|-\n  auto", ">\n  auto", '" \\t auto\\r\\n "', "auto"):
            value = selection_workflow(f"validate-roots: {scalar}\n")["validate-roots"]
            result = run_import_aware_selection(
                {ATOMIC: ""}, files={COMPANION: ""}, roots_input=value, enabled=False,
            )
            atoms = money_scan(temp, result["roots"], result["caller-roots-mode"])
            assert result["targets"] == {"il": ("changed", [ATOMIC], [COMPANION])}, (value, result["targets"])
            assert atoms == [ATOMIC], (value, atoms)
            gate = run_gate(Path(temp), root=Path(temp), changed=result["targets"]["il"][1],
                            items=[item(ATOMIC, "il:benefit", "unmapped")])
            assert gate.status == 1 and "il:benefit: unmapped" in gate.stderr, (value, gate)


def caller_root_lists(effective: str, base: str, candidate: str) -> list[str]:
    """Exercise the shard step's input handling without setting up a Git tree per example."""
    steps = selection_workflow(WORKFLOW_TEXT)["jobs"]["shards"]["steps"]
    compute = next(s["run"] for s in steps if s.get("id") == "compute")
    source = compute.split("python3 -I <<'CALLER_ROOTS'\n", 1)[1].split("\nCALLER_ROOTS", 1)[0]
    env = {
        "VALIDATE_ROOTS_INPUT": effective,
        "AUTO_LAYOUT": "",
        "EFFECTIVE_AUTO_ROOTS": "",
        "CALLER_INPUTS_CHANGED": "true",
        "CALLER_VALIDATION_ROOTS": json.dumps({"base": [base], "candidate": [candidate]}),
        "PR_BASE_SHA": "base", "HEAD_SHA": "candidate",
    }
    output = io.StringIO()
    with patch.dict(os.environ, env), contextlib.redirect_stdout(output):
        exec(source, {})
    return output.getvalue().splitlines()


@settings(max_examples=24, deadline=None, database=None)
@example("\v", "\r\n")
@given(st.text(" \t\r\n\v\f"), st.text(" \t\r\n\v\f"))
def test_property_auto_whitespace_preserves_caller_scope(before: str, after: str) -> None:
    auto = before + "auto" + after
    with patch("subprocess.check_output", return_value=b"il/statutes\0"):
        assert caller_root_lists(auto, "us", "us") == ["", "us"]
        for revisions in ((auto, "us"), ("us", auto)):
            assert caller_root_lists("us", *revisions) == ["us", "us il/statutes"]


@settings(max_examples=16, deadline=None, database=None)
@example("", 0)
@example("il ./", 1)
@given(st.text(" \t\r\n\v\f") | st.integers(1, 5).map(lambda n: "il " + "./" * n), st.integers(0, 2))
def test_property_repository_root_clears_all_scopes(spelling: str, index: int) -> None:
    values = ["il"] * 3
    values[index] = spelling
    assert caller_root_lists(*values) == []


@settings(max_examples=16, deadline=None, database=None)
@example(1, "il", 0)
@given(st.integers(0, 4), st.text("il-09", max_size=6), st.integers(0, 2))
def test_property_only_first_segment_rejects_dash(dots: int, suffix: str, index: int) -> None:
    values = ["il"] * 3
    values[index] = "il " + "./" * dots + f"-{suffix}/statutes"
    assert caller_root_lists(*values) == []
    nested = f"il/-{suffix}"
    assert caller_root_lists(nested, nested, nested) == [nested, nested]


def test_invalid_validation_roots_fail_at_compute() -> None:
    for invalid in ("/il", "//il", "..", "../il", "il/../statutes", "./il//.."):
        for index in range(3):
            values = ["il"] * 3
            values[index] = f"il {invalid}"
            with unittest.TestCase().assertRaisesRegex(SystemExit, "validate-roots") as error:
                caller_root_lists(*values)
            assert invalid in str(error.exception)


@settings(max_examples=64, deadline=None, database=None)
@given(st.integers(0, 3), st.integers(1, 4), st.integers(0, 3))
def test_property_equivalent_roots_select_one_canonical_target(leading: int, middle: int, trailing: int) -> None:
    spelling = "./" * leading + "il" + "/" * middle + "statutes" + "/" * trailing
    assert caller_root_lists(spelling, "./il/statutes/", "il/statutes") == [
        "il/statutes", "il/statutes",
    ]


def test_checkout_relative_unmapped_outputs_fail_on_the_pull_request() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root, items = five_output_fixture(Path(temp), "exact", "unmapped")
        # The pre-fix key set never intersected repo-relative report paths.
        assert not {f"rulespec-et/{ET_MODULE}"} & {entry["file"] for entry in items}
        result = run_gate(workspace, root=root.resolve(), items=items, changed=[ET_MODULE])
        assert result.status == 1, result
        assert result.stderr.count(": unmapped") == 5, result.stderr
        assert "passed for" not in result.stdout


def test_parent_workspace_root_gives_the_same_verdict() -> None:
    for status, expected in (("unmapped", 1), ("comparable", 0)):
        with tempfile.TemporaryDirectory() as temp:
            workspace, root, items = five_output_fixture(Path(temp), "parent", status)
            assert items[0]["file"] == f"rulespec-et/{ET_MODULE}"
            result = run_gate(workspace, root=root.resolve(), items=items, changed=[ET_MODULE])
            assert result.status == expected, result
            if expected == 0:
                assert "passed for 5 output(s) in 1 changed RuleSpec file(s)" in result.stdout


def test_sibling_checkout_items_never_match() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root, items = five_output_fixture(Path(temp), "parent", "comparable")
        # A sibling rulespec-us symlink in the parent workspace contributes
        # items whose path differs from a changed file only in its first part.
        sibling = [
            item(f"rulespec-us/{ET_MODULE}", "et:sibling#x", "unmapped", False, "rulespec-us"),
            item(f"../rulespec-et/{ET_MODULE}", "et:dotdot#x", "unmapped"),
            item(f"/abs/rulespec-et/{ET_MODULE}", "et:absolute#x", "unmapped"),
        ]
        result = run_gate(workspace, root=root.resolve(), items=items + sibling, changed=[ET_MODULE])
        assert result.status == 0, result
        assert "passed for 5 output(s)" in result.stdout


def test_nested_rulespec_us_layout_in_both_roots() -> None:
    module = "us-ca/regulations/mpp/63-300/1.yaml"
    for root_kind in ("exact", "parent"):
        with tempfile.TemporaryDirectory() as temp:
            workspace, root = layout(Path(temp), "rulespec-us", root_kind)
            write_module(workspace, module, [{"name": "benefit", "kind": "derived"}])
            file = display(workspace, root, module)
            assert file == (module if root_kind == "exact" else f"rulespec-us/{module}")
            unmapped = [item(file, "us-ca:regulations/mpp/63-300/1#benefit", "unmapped")]
            result = run_gate(workspace, root=root.resolve(), items=unmapped, changed=[module])
            assert result.status == 1 and "#benefit: unmapped" in result.stderr, result
            mapped = [item(file, "us-ca:regulations/mpp/63-300/1#benefit", "comparable")]
            result = run_gate(workspace, root=root.resolve(), items=mapped, changed=[module])
            assert result.status == 0 and "passed for 1 output(s)" in result.stdout, result


def test_unresolved_root_spelling_is_accepted() -> None:
    with tempfile.TemporaryDirectory() as temp:
        real = Path(temp) / "real"
        real.mkdir()
        link = Path(temp) / "link"
        link.symlink_to(real, target_is_directory=True)
        workspace, root, items = five_output_fixture(link, "exact", "comparable")
        result = run_gate(workspace, root=root, items=items, changed=[ET_MODULE])
        assert result.status == 0, result


def test_untested_comparable_fails() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root, items = five_output_fixture(Path(temp), "exact", "comparable", tested=False)
        result = run_gate(workspace, root=root.resolve(), items=items, changed=[ET_MODULE])
        assert result.status == 1, result
        assert "comparable but not covered by companion tests" in result.stderr


def test_statuses_outside_the_push_gate_do_not_fail() -> None:
    for status in ("known_not_comparable", "pending_classification", "incomplete_comparable"):
        with tempfile.TemporaryDirectory() as temp:
            workspace, root, items = five_output_fixture(Path(temp), "exact", status, tested=False)
            result = run_gate(workspace, root=root.resolve(), items=items, changed=[ET_MODULE])
            assert result.status == 0, (status, result)


def test_changed_module_missing_from_report_fails_loudly() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root, items = five_output_fixture(Path(temp), "exact", "comparable")
        for report_items in ([], [dict(entry, file=f"rulespec-et/{entry['file']}") for entry in items]):
            result = run_gate(workspace, root=root.resolve(), items=report_items, changed=[ET_MODULE])
            assert result.status == 1, result
            assert f"{ET_MODULE}: defines 5 executable output(s) but matched no" in result.stderr


def test_module_without_executable_outputs_needs_no_item() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root = layout(Path(temp), "rulespec-et", "exact")
        modules = {
            "et/statutes/empty.yaml": ([], "rulespec/v1"),
            "et/statutes/other-format.yaml": ([{"name": "x", "kind": "derived"}], "other/v1"),
            "et/statutes/unnamed.yaml": ([{"name": " ", "kind": "parameter"}], "rulespec/v1"),
            "et/statutes/non-executable.yaml": ([{"name": "x", "kind": "enum"}], "rulespec/v1"),
        }
        for path, (rules, fmt) in modules.items():
            write_module(workspace, path, rules, fmt=fmt)
        result = run_gate(workspace, root=root.resolve(), items=[], changed=sorted(modules))
        assert result.status == 0, result
        assert "passed for 0 output(s) in 4 changed RuleSpec file(s)" in result.stdout


def test_executable_kinds_and_counts_match_the_classifier() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root = layout(Path(temp), "rulespec-et", "exact")
        path = "et/policies/mixed.yaml"
        write_module(
            workspace,
            path,
            [
                {"name": "a", "kind": "parameter"},
                {"name": "b", "kind": "derived"},
                {"name": "c", "kind": "derived_relation"},
                {"name": "d", "kind": "enum"},
            ],
        )
        result = run_gate(workspace, root=root.resolve(), items=[], changed=[path])
        assert result.status == 1
        assert "defines 3 executable output(s)" in result.stderr


def test_unchanged_module_items_do_not_gate_the_pull_request() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root, items = five_output_fixture(Path(temp), "exact", "comparable")
        write_module(workspace, "et/statutes/old.yaml", [{"name": "x", "kind": "derived"}])
        stale = [item("et/statutes/old.yaml", "et:statutes/old#x", "unmapped")]
        result = run_gate(workspace, root=root.resolve(), items=items + stale, changed=[ET_MODULE])
        assert result.status == 0, result


def test_report_root_must_be_stated_and_contain_the_workspace() -> None:
    with tempfile.TemporaryDirectory() as temp, tempfile.TemporaryDirectory() as other:
        workspace, _, items = five_output_fixture(Path(temp), "exact", "comparable")
        missing = run_gate(workspace, root=None, items=items, changed=[ET_MODULE])
        assert missing.status == 1 and "coverage report has no root" in missing.stderr
        elsewhere = run_gate(workspace, root=Path(other).resolve(), items=items, changed=[ET_MODULE])
        assert elsewhere.status == 1 and "does not contain" in elsewhere.stderr


def test_unreadable_changed_module_fails_closed() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root = layout(Path(temp), "rulespec-et", "exact")
        path = "et/statutes/broken.yaml"
        (workspace / path).parent.mkdir(parents=True)
        (workspace / path).write_text("rules: [\n")
        result = run_gate(workspace, root=root.resolve(), items=[], changed=[path])
        assert result.status == 1 and "cannot read changed RuleSpec file" in result.stderr


def test_belgium_remains_skipped() -> None:
    with tempfile.TemporaryDirectory() as temp:
        workspace, root = layout(Path(temp), "rulespec-be", "exact")
        result = run_gate(workspace, root=None, items=[], changed=["be/statutes/x.yaml"])
        assert result.status == 0 and "skipped for Belgium" in result.stdout


def step_condition(step: str) -> str:
    return re.search(r"if: \$\{\{ (.+) \}\}\n", step).group(1)


def test_gate_wiring_matches_the_push_gate() -> None:
    assert '--root "$GITHUB_WORKSPACE" \\\n            --json > "$coverage_json"' in GATE_STEP
    push = step_source(WORKFLOW_TEXT, PUSH_STEP, "Reserve oracle coverage staging directory")
    # Every run goes through exactly one of the two gates.
    mode = "steps.validation_targets.outputs.mode"
    assert step_condition(GATE_STEP) == (
        f"github.event_name == 'pull_request' && {mode} != 'full-toolchain-bump' "
        f"&& {mode} != 'full-caller-inputs'"
    )
    assert step_condition(push) == (
        f"github.event_name != 'pull_request' || {mode} == 'full-toolchain-bump' "
        f"|| {mode} == 'full-caller-inputs'"
    )
    assert '--root "$GITHUB_WORKSPACE"' in push
    # The changed-file gate enforces exactly the push gate's statuses. Adding
    # a --fail-on flag to the push gate must come with the matching check here.
    # --fail-on-empty is the caller's choice for a whole repository; here a
    # changed module that matches no report item already fails.
    assert set(re.findall(r"--fail-on-[a-z-]+", push)) == {
        "--fail-on-empty",
        "--fail-on-unmapped",
        "--fail-on-untested-comparable",
    }


# --- Property-based invariants -------------------------------------------

MODULE_POOL = (
    "et/statutes/income-tax/rate.yaml",
    "et/regulations/dir-1021-2024/vat.yaml",
    "et/policies/benefits/child.yaml",
    "et-aa/statutes/levy/base.yaml",
    "et-aa/policies/levy/relief.yaml",
    "et/legislation/proclamation-979/exemptions.yaml",
)

output_strategy = st.tuples(st.sampled_from(STATUSES), st.booleans())
module_strategy = st.fixed_dictionaries(
    {
        "outputs": st.lists(output_strategy, max_size=3),
        "non_executable": st.integers(min_value=0, max_value=2),
        "changed": st.booleans(),
        "reported": st.booleans(),
    }
)
scenario_strategy = st.fixed_dictionaries(
    {
        "modules": st.lists(module_strategy, min_size=1, max_size=len(MODULE_POOL)),
        "siblings": st.lists(output_strategy, max_size=3),
    }
)


def build(base: Path, scenario: dict, root_kind: str) -> tuple[Path, Path, list[dict], list[str]]:
    workspace, root = layout(base, "rulespec-et", root_kind)
    items: list[dict] = []
    changed: list[str] = []
    for path, module in zip(MODULE_POOL, scenario["modules"]):
        rules = [{"name": f"out_{index}", "kind": "derived"} for index in range(len(module["outputs"]))]
        rules += [{"name": f"enum_{index}", "kind": "enum"} for index in range(module["non_executable"])]
        write_module(workspace, path, rules)
        if module["changed"]:
            changed.append(path)
        if module["reported"]:
            for index, (status, tested) in enumerate(module["outputs"]):
                legal = f"{path.split('/', 1)[0]}:{path.split('/', 1)[1].removesuffix('.yaml')}"
                items.append(item(display(workspace, root, path), f"{legal}#out_{index}", status, tested))
    for index, (status, tested) in enumerate(scenario["siblings"]):
        # Same tail as a real module, under a sibling checkout of the workspace
        # parent: must never be attributed to the workspace.
        path = MODULE_POOL[index % len(MODULE_POOL)]
        items.append(item(f"rulespec-us/{path}", f"us:sibling#{index}", status, tested))
    return workspace, root.resolve(), items, changed


def expected_verdict(scenario: dict) -> tuple[int, int]:
    """Reference model: (exit status, matched outputs) from the specification."""
    matched = 0
    failed = False
    for module in scenario["modules"]:
        if not module["changed"]:
            continue
        if module["outputs"] and not module["reported"]:
            failed = True
            continue
        if module["reported"]:
            matched += len(module["outputs"])
            for status, tested in module["outputs"]:
                if status == "unmapped" or (status == "comparable" and not tested):
                    failed = True
    return (1 if failed else 0), matched


def reference_push_gate_fails(items: list[dict]) -> bool:
    """Reference model for the two push flags when axiom-encode is absent."""
    return any(
        entry["status"] == "unmapped" or (entry["status"] == "comparable" and not entry["tested"])
        for entry in items
    )


def encoder_push_status(root: Path, items: list[dict]) -> int:
    """Supply generated items, leaving report aggregation and the decision to the tools."""
    from axiom_encode import cli
    from axiom_oracles.bridges import coverage

    outputs = [
        coverage.PolicyEngineCoverageItem(
            **entry, rule_name=entry["legal_id"].split("#")[-1], kind="derived", program="fixture"
        )
        for entry in items
    ]
    args = SimpleNamespace(
        root=root, oracle="policyengine", program=None, json=True,
        fail_on_unmapped=True, fail_on_untested_comparable=True,
    )
    with patch.object(coverage, "_iter_policyengine_coverage_items", return_value=outputs):
        with contextlib.redirect_stdout(io.StringIO()):
            try:
                cli.cmd_oracle_coverage(args)
            except SystemExit as exc:
                assert exc.code in (0, 1), exc.code
                return exc.code
    raise AssertionError("oracle-coverage --json did not return an exit status")


def passed_outputs(result: Result) -> int | None:
    match = re.search(r"passed for (\d+) output\(s\)", result.stdout)
    return int(match.group(1)) if match else None


@settings(max_examples=150, deadline=None, database=None)
@given(scenario_strategy)
def test_property_specification_and_no_vacuous_pass(scenario: dict) -> None:
    status, matched = expected_verdict(scenario)
    with tempfile.TemporaryDirectory() as temp:
        workspace, root, items, changed = build(Path(temp), scenario, "exact")
        result = run_gate(workspace, root=root, items=items, changed=changed)
    assert result.status == status, (scenario, result)
    if result.status == 0:
        assert passed_outputs(result) == matched, (scenario, result)
        for module in scenario["modules"]:
            if module["changed"] and module["outputs"]:
                assert module["reported"], scenario


@settings(max_examples=100, deadline=None, database=None)
@given(scenario_strategy)
def test_property_layout_invariance(scenario: dict) -> None:
    results = []
    for root_kind in ("exact", "parent"):
        with tempfile.TemporaryDirectory() as temp:
            workspace, root, items, changed = build(Path(temp), scenario, root_kind)
            results.append(run_gate(workspace, root=root, items=items, changed=changed))
    exact, parent = results
    assert exact.status == parent.status, (scenario, exact, parent)
    assert passed_outputs(exact) == passed_outputs(parent), (scenario, exact, parent)


@settings(max_examples=100, deadline=None, database=None)
@given(scenario_strategy)
def test_property_agrees_with_push_gate_when_everything_changed(scenario: dict) -> None:
    scenario = {
        "modules": [dict(module, changed=True, reported=True) for module in scenario["modules"]],
        "siblings": [],
    }
    with tempfile.TemporaryDirectory() as temp:
        workspace, root, items, changed = build(Path(temp), scenario, "exact")
        result = run_gate(workspace, root=root, items=items, changed=changed)
        if find_spec("axiom_encode") is None:
            expected = int(reference_push_gate_fails(items))
        else:
            expected = encoder_push_status(root, items)
    assert result.status == expected, (scenario, result, expected)


# Statuses both filters treat alike: the legacy filter also refuses
# pending_classification and incomplete_comparable, and it requires an item
# for every changed file, so the generator keeps to the shared policy.
SHARED_STATUSES = ("comparable", "unmapped", "known_not_comparable")
shared_module_strategy = st.fixed_dictionaries(
    {
        "outputs": st.lists(
            st.tuples(st.sampled_from(SHARED_STATUSES), st.booleans()), min_size=1, max_size=3
        ),
        "non_executable": st.integers(min_value=0, max_value=2),
        "changed": st.booleans(),
        "reported": st.just(True),
    }
)
shared_scenario_strategy = st.fixed_dictionaries(
    {
        "modules": st.lists(shared_module_strategy, min_size=1, max_size=len(MODULE_POOL)),
        "siblings": st.lists(output_strategy, max_size=3),
    }
)


def test_legacy_filter_wiring_is_the_parent_root_layout() -> None:
    assert '--root "$GITHUB_WORKSPACE/.."' in LEGACY_STEP
    assert 'f"{repo}/{line.strip()}"' in LEGACY_STEP


@settings(max_examples=100, deadline=None, database=None)
@given(shared_scenario_strategy)
def test_property_differential_against_the_legacy_parent_root_filter(scenario: dict) -> None:
    """On the parent-root layout both filters pick the same items and verdict."""
    with tempfile.TemporaryDirectory() as temp:
        workspace, root, items, changed = build(Path(temp), scenario, "parent")
        current = run_gate(workspace, root=root, items=items, changed=changed)
        legacy = run_gate(workspace, root=root, items=items, changed=changed, code=LEGACY_CODE)
    assert current.status == legacy.status, (scenario, current, legacy)
    assert passed_outputs(current) == passed_outputs(legacy), (scenario, current, legacy)
    assert sorted(current.stderr.splitlines()) == sorted(legacy.stderr.splitlines()), (
        scenario,
        current,
        legacy,
    )


def main() -> None:
    tests = [
        value
        for name, value in sorted(globals().items())
        if name.startswith("test_") and callable(value)
    ]
    for test in tests:
        test()
        print(f"ok {test.__name__}")
    print(f"changed-file oracle coverage gate: {len(tests)} tests ok")


if __name__ == "__main__":
    main()

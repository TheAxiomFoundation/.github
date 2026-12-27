"""Regression checks for the encoder-main verifier (axiom-encode#2093, #2095).

Each check runs a real step script of validate-rulespec.yml against a
synthetic Git history, like scripts/test_validate_rulespec_workflow.py.
"""

from __future__ import annotations

import json
import os
import subprocess
import sys
import tempfile
from contextlib import contextmanager
from functools import lru_cache
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "scripts"))

import test_validate_rulespec_workflow as base  # noqa: E402

WORKFLOW = base.WORKFLOW
MAIN_SHA = "9" * 40
LEDGER = "known-validation-gaps.yaml"
# main mode requires a hold; fixtures in main mode get this one unless a test sets its own.
DEFAULT_HOLD = "6" * 40


@contextmanager
def environment(**values: str):
    previous = {key: os.environ.get(key) for key in values}
    os.environ.update(values)
    try:
        yield
    finally:
        for key, value in previous.items():
            if value is None:
                os.environ.pop(key, None)
            else:
                os.environ[key] = value


def shards_step(step_id: str) -> dict:
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["shards"]["steps"]
    return next(step for step in steps if step.get("id") == step_id)


def ledger(records: dict[str, str]) -> str:
    if not records:
        return "validate_failures: {}\n"
    text = "validate_failures:\n"
    for path, marker in sorted(records.items()):
        text += (
            f"  {path}:\n    active:\n"
            f'      fingerprint: "sha256:{marker * 64}"\n'
            '      owner: "@owner"\n'
            '      issue: "https://github.com/example/rules/issues/1"\n'
            '      expires: "2026-12-21"\n'
        )
    return text


def toolchain(waiver_digest: str, corpus: str = "before") -> str:
    return (
        "[toolchain]\n"
        f'axiom_corpus_release = "{corpus}"\n'
        f'axiom_corpus_release_content_sha256 = "{"a" * 64}"\n'
        f'validation_waiver_set_sha256 = "{waiver_digest * 64}"\n'
    )


def history(changes: dict[str, str]) -> tuple[tempfile.TemporaryDirectory, Path, str, str]:
    temporary = tempfile.TemporaryDirectory(prefix="encoder-main-verifier-")
    root = Path(temporary.name)
    base.git(root, "init", "-q", "-b", "main")
    base.git(root, "config", "user.email", "workflow-test@example.com")
    base.git(root, "config", "user.name", "Workflow Test")

    def write(path: str, content: str) -> None:
        target = root / path
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(content)

    files = {
        ".axiom/toolchain.toml": toolchain("b"),
        ".axiom/workflow-toolchain.toml": base.SELECTOR_WORKFLOW_TOOLCHAIN,
        LEDGER: ledger({"us/statutes/one.yaml": "1", "us-ma/statutes/three.yaml": "3"}),
        "README.md": "before\n",
        **{path: "fixture\n" for path in base.SELECTOR_MODULES + base.SELECTOR_COMPANIONS},
        "us-ma/statutes/three.yaml": "fixture\n",
        "us-ma/statutes/three.test.yaml": "fixture\n",
    }
    for path, content in files.items():
        write(path, content)
    first = base.commit(root, "base")
    for path, content in changes.items():
        write(path, content)
    second = base.commit(root, "head")
    return temporary, root, first, second


def run_verifier_scope(
    changes: dict[str, str], *, verifier: str = "main", floor_only: str = "false",
    event: str = "pull_request", hold: str = "",
) -> dict[str, str]:
    temporary, root, first, second = history(changes)
    with temporary:
        fake_bin = root / "fake-bin"
        fake_bin.mkdir()
        real_git = subprocess.run(["which", "git"], capture_output=True, text=True).stdout.strip()
        # Only `git ls-remote` is faked; every other call reaches real Git.
        (fake_bin / "git").write_text(
            "#!/bin/sh\n"
            'if [ "$1" = ls-remote ]; then\n'
            f'  printf "%s\\trefs/heads/main\\n" "{MAIN_SHA}"\n'
            "  exit 0\n"
            "fi\n"
            f'exec "{real_git}" "$@"\n'
        )
        (fake_bin / "git").chmod(0o755)
        output = root / "output"
        step = shards_step("verifier_scope")
        result = subprocess.run(
            ["bash", "-c", base.selector_shell_source(step["run"])],
            cwd=root,
            env={
                **os.environ,
                "PATH": f"{fake_bin}{os.pathsep}{Path(sys.executable).parent}{os.pathsep}{os.environ['PATH']}",
                "ENCODER_VERIFIER": verifier,
                "EVENT_NAME": event,
                "PR_BASE_SHA": first,
                "HEAD_SHA": second,
                "FLOOR_REF": "a" * 40,
                "ENCODER_FLOOR_ONLY": floor_only,
                "ENCODER_VERIFIER_HOLD": hold,
                "GITHUB_OUTPUT": str(output),
            },
            capture_output=True,
            text=True,
            timeout=60,
        )
        assert result.returncode == 0, result.stdout + result.stderr
        return dict(line.split("=", 1) for line in output.read_text().splitlines())


def test_pinned_verifier_keeps_the_pin_and_no_scope() -> None:
    outputs = run_verifier_scope({"README.md": "after\n"}, verifier="pinned")
    assert outputs == {"verifier_encode_ref": "a" * 40, "scope_drop": "[]", "scope_add": "[]"}


def test_main_verifier_resolves_main_once() -> None:
    outputs = run_verifier_scope({"README.md": "after\n"})
    assert outputs["verifier_encode_ref"] == MAIN_SHA
    assert json.loads(outputs["scope_drop"]) == [] and json.loads(outputs["scope_add"]) == []


def test_a_protected_hold_replaces_the_main_tip() -> None:
    hold = "7" * 40
    outputs = run_verifier_scope({"README.md": "after\n"}, hold=hold)
    assert outputs["verifier_encode_ref"] == hold
    # In pinned mode a hold cannot exist (the dependency step fails); the
    # scope step ignores it.
    outputs = run_verifier_scope({"README.md": "after\n"}, verifier="pinned", hold=hold)
    assert outputs["verifier_encode_ref"] == "a" * 40


def test_floor_only_pin_change_is_dropped_from_selection() -> None:
    changed = base.SELECTOR_WORKFLOW_TOOLCHAIN.replace("a" * 40, "f" * 40)
    outputs = run_verifier_scope({".axiom/workflow-toolchain.toml": changed}, floor_only="true")
    assert json.loads(outputs["scope_drop"]) == [".axiom/workflow-toolchain.toml"]
    # Without the floor-only flag (engine or other pins), nothing is dropped.
    outputs = run_verifier_scope({".axiom/workflow-toolchain.toml": changed})
    assert json.loads(outputs["scope_drop"]) == []


def test_ledger_only_change_selects_the_files_whose_records_changed() -> None:
    outputs = run_verifier_scope({
        ".axiom/toolchain.toml": toolchain("c"),
        LEDGER: ledger({"us/statutes/one.yaml": "1", "us-ma/statutes/three.yaml": "4",
                        "us/regulations/two.yml": "2"}),
    })
    assert json.loads(outputs["scope_drop"]) == [".axiom/toolchain.toml", LEDGER]
    assert json.loads(outputs["scope_add"]) == [
        "us-ma/statutes/three.yaml", "us/regulations/two.yml",
    ]


def test_removed_waiver_selects_its_file() -> None:
    outputs = run_verifier_scope({
        ".axiom/toolchain.toml": toolchain("c"),
        LEDGER: ledger({"us/statutes/one.yaml": "1"}),
    })
    assert json.loads(outputs["scope_add"]) == ["us-ma/statutes/three.yaml"]


def test_ledger_with_another_toolchain_change_keeps_default_selection() -> None:
    outputs = run_verifier_scope({
        ".axiom/toolchain.toml": toolchain("c", corpus="after"),
        LEDGER: ledger({"us/statutes/one.yaml": "9"}),
    })
    assert json.loads(outputs["scope_drop"]) == [] and json.loads(outputs["scope_add"]) == []


def test_malformed_ledger_keeps_default_selection() -> None:
    outputs = run_verifier_scope({
        ".axiom/toolchain.toml": toolchain("c"),
        LEDGER: "validate_failures: [not, a, mapping]\n",
    })
    assert json.loads(outputs["scope_drop"]) == [] and json.loads(outputs["scope_add"]) == []


def test_unsafe_waiver_path_keeps_default_selection() -> None:
    outputs = run_verifier_scope({
        ".axiom/toolchain.toml": toolchain("c"),
        LEDGER: ledger({"../outside.yaml": "1"}),
    })
    assert json.loads(outputs["scope_drop"]) == [] and json.loads(outputs["scope_add"]) == []


def test_control_characters_in_waiver_paths_keep_default_selection() -> None:
    outputs = run_verifier_scope({
        ".axiom/toolchain.toml": toolchain("c"),
        LEDGER: ledger({"us/a.yaml\nus/b.yaml": "1"}).replace(
            "  us/a.yaml\nus/b.yaml:", '  "us/a.yaml\\nus/b.yaml":'
        ),
    })
    assert json.loads(outputs["scope_drop"]) == [] and json.loads(outputs["scope_add"]) == []


def test_ledger_change_outside_validate_failures_keeps_default_selection() -> None:
    outputs = run_verifier_scope({
        ".axiom/toolchain.toml": toolchain("c"),
        LEDGER: "schema: v2\n" + ledger({"us/statutes/one.yaml": "1"}),
    })
    assert json.loads(outputs["scope_drop"]) == [] and json.loads(outputs["scope_add"]) == []


def run_dependency_step(
    *, base_mode: str | None, head_mode: str | None, requested: str,
    pin_changes: dict[str, str], guard: str = "true", head_hold: bool = True,
    head_validator: str | None = None, base_hold: bool = True,
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    def table(mode, pins, *, hold=True):
        extra = {"encoder_verifier": mode} if mode else {}
        if mode == "main" and hold and "encoder_verifier_hold" not in pins:
            extra["encoder_verifier_hold"] = DEFAULT_HOLD
        return base.workflow_toolchain({**pins, **extra})

    with base.WorkflowInputFixture(
        table=table(base_mode, base.WORKFLOW_INPUT_PINS, hold=base_hold),
        caller=base.literal_pin_caller(base.WORKFLOW_INPUT_PINS),
    ) as fixture:
        # Table-only keys (the verifier hold) are not workflow inputs.
        table_only = {
            key: value for key, value in pin_changes.items()
            if key == "encoder_verifier_hold"
        }
        proposed = {
            **base.WORKFLOW_INPUT_PINS,
            **{key: value for key, value in pin_changes.items() if key not in table_only},
        }
        fixture.write(base.WORKFLOW_TOOLCHAIN, table(head_mode, {**proposed, **table_only}, hold=head_hold))
        if head_validator is not None:
            fixture.write(
                base.VALIDATION_CALLER,
                base.literal_pin_caller(proposed).replace("@" + "a" * 40, "@" + head_validator),
            )
        if not pin_changes and base_mode == head_mode and head_hold:
            fixture.write("fixture.txt", "head\n")  # a commit with no pin change
        head = base.commit(fixture.root, "configuration change")
        output = fixture.root / "output"
        with environment(ENCODER_VERIFIER=requested, RUN_GENERATED_GUARD=guard):
            result = base.run_workflow_inputs(
                fixture.root, fixture.base, pins=proposed, head=head, output=output,
            )
        bound = (
            dict(line.split("=", 1) for line in output.read_text().splitlines())
            if result.returncode == 0 else {}
        )
        return result, bound


def test_dependency_step_reports_a_floor_only_encoder_pin_change() -> None:
    encoder_pin = {"axiom_encode_ref": "9" * 40}
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main", pin_changes=encoder_pin,
    )
    assert result.returncode == 0, result.stderr
    assert bound["encoder_verifier"] == "main"
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("true", "false")
    result, bound = run_dependency_step(
        base_mode=None, head_mode=None, requested="pinned", pin_changes=encoder_pin,
    )
    assert result.returncode == 0, result.stderr
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")
    # Without the generated guard nothing enforces the floor: full bump.
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main", pin_changes=encoder_pin,
        guard="false",
    )
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")


def test_a_hold_change_is_a_full_dependency_bump() -> None:
    # The hold picks the verifier of every file and waiver, so moving it must
    # run everything before merge (a floor move changes no verifier).
    hold = {"encoder_verifier_hold": "7" * 40}
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main", pin_changes=hold,
    )
    assert result.returncode == 0, result.stderr
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")
    assert bound["encoder_verifier_hold"] == "7" * 40
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main",
        pin_changes={**hold, "axiom_encode_ref": "9" * 40},
    )
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")
    # The floor alone stays floor-only.
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main",
        pin_changes={"axiom_encode_ref": "9" * 40},
    )
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("true", "false")
    # With another pin it stays a full dependency bump.
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main",
        pin_changes={**hold, "axiom_rules_engine_ref": "4" * 40},
    )
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")
    # An unchanged hold is passed through (main mode always has one).
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main", pin_changes={},
    )
    assert result.returncode == 0, result.stderr
    assert bound["encoder_verifier_hold"] == DEFAULT_HOLD


def test_main_mode_without_a_hold_fails_closed() -> None:
    for base_mode in ("pinned", "main"):
        result, _ = run_dependency_step(
            base_mode=base_mode, head_mode="main", requested="main", pin_changes={}, head_hold=False,
        )
        assert result.returncode != 0, base_mode
        assert 'encoder_verifier = "main" requires encoder_verifier_hold' in result.stderr, result.stderr


def test_the_base_audit_runs_the_protected_base_hold() -> None:
    """The base audit's encoder comes from the base revision, whatever the candidate proposes."""

    floor = base.WORKFLOW_INPUT_PINS["axiom_encode_ref"]
    older, engine = {"encoder_verifier_hold": "5" * 40}, {"axiom_rules_engine_ref": "4" * 40}
    cases = (
        # (base mode, head mode, requested, pin changes, base mode out, base encoder out)
        ("main", "main", "main", engine, "main", DEFAULT_HOLD),
        # A candidate that proposes another hold, older or newer, cannot choose it.
        ("main", "main", "main", older, "main", DEFAULT_HOLD),
        ("main", "main", "main", {**older, "axiom_encode_ref": "9" * 40}, "main", DEFAULT_HOLD),
        # Leaving main mode does not change how the base is audited.
        ("main", None, "pinned", engine, "main", DEFAULT_HOLD),
        # A pinned base keeps its pin, also when the candidate switches to main.
        (None, None, "pinned", engine, "pinned", floor),
        (None, "main", "main", older, "pinned", floor),
    )
    for base_mode, head_mode, requested, changes, mode, encoder in cases:
        result, bound = run_dependency_step(
            base_mode=base_mode, head_mode=head_mode, requested=requested, pin_changes=changes,
        )
        assert result.returncode == 0, result.stderr
        assert bound["dependency_pins_changed"] == "true", changes
        assert (bound["base_encoder_verifier"], bound["base_verifier_encode_ref"]) == (mode, encoder), changes
        # The base floor stays the base's axiom_encode_ref.
        assert bound["base_axiom_encode_ref"] == floor


def test_a_main_base_without_a_hold_fails_the_base_audit() -> None:
    """No encoder for the base audit is an error, never a skip or a fall back to the floor."""

    result, _ = run_dependency_step(
        base_mode="main", head_mode="main", requested="main", base_hold=False,
        pin_changes={"encoder_verifier_hold": "5" * 40},
    )
    assert result.returncode != 0
    assert "protected-base manifest audit has no encoder" in result.stdout + result.stderr


def test_floor_beside_a_corpus_or_validator_pin_is_a_full_dependency_bump() -> None:
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main",
        pin_changes={"axiom_encode_ref": "9" * 40, "axiom_corpus_ref": "3" * 40},
    )
    assert result.returncode == 0, result.stderr
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")


def test_floor_beside_a_composer_pin_is_a_full_dependency_bump() -> None:
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main",
        pin_changes={"axiom_encode_ref": "9" * 40, "axiom_compose_ref": "5" * 40},
    )
    assert result.returncode == 0, result.stderr
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")


def test_floor_beside_a_shared_validator_move_is_a_full_dependency_bump() -> None:
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main",
        pin_changes={"axiom_encode_ref": "9" * 40}, head_validator="b" * 40,
    )
    assert result.returncode == 0, result.stderr
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")


def test_an_invalid_hold_fails_closed() -> None:
    for mode, hold in (("main", "main"), ("main", "7" * 39), (None, "7" * 40)):
        requested = "main" if mode else "pinned"
        result, _ = run_dependency_step(
            base_mode=mode, head_mode=mode, requested=requested,
            pin_changes={"encoder_verifier_hold": hold},
        )
        assert result.returncode != 0, (mode, hold)
        assert "encoder_verifier_hold" in result.stdout + result.stderr


def test_engine_pin_change_stays_a_full_dependency_bump_with_main_verifier() -> None:
    result, bound = run_dependency_step(
        base_mode="main", head_mode="main", requested="main",
        pin_changes={"axiom_encode_ref": "9" * 40, "axiom_rules_engine_ref": "4" * 40},
    )
    assert result.returncode == 0, result.stderr
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")


def test_the_caller_cannot_choose_its_verifier_mode() -> None:
    for protected, requested in (("main", "pinned"), (None, "main")):
        result, _ = run_dependency_step(
            base_mode=protected, head_mode=protected, requested=requested, pin_changes={},
        )
        assert result.returncode != 0, (protected, requested)
        assert "must match the protected" in result.stdout + result.stderr


def test_switching_the_mode_is_a_full_dependency_change() -> None:
    result, bound = run_dependency_step(
        base_mode=None, head_mode="main", requested="main",
        pin_changes={"axiom_encode_ref": "9" * 40},
    )
    assert result.returncode == 0, result.stderr
    assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == ("false", "true")


def test_invalid_verifier_value_fails_closed() -> None:
    result, _ = run_dependency_step(
        base_mode="latest", head_mode="latest", requested="pinned", pin_changes={},
    )
    assert result.returncode != 0
    assert "encoder_verifier must be pinned or main" in result.stdout + result.stderr
    result, _ = run_dependency_step(
        base_mode=None, head_mode=None, requested="latest", pin_changes={},
    )
    assert result.returncode != 0


def test_validation_targets_apply_the_verifier_scope() -> None:
    added = json.dumps(["us/regulations/two.yml"])
    dropped = json.dumps([".axiom/toolchain.toml", LEDGER])
    with environment(VERIFIER_SCOPE_DROP=dropped, VERIFIER_SCOPE_ADD=added):
        result = base.run_validation_targets({
            ".axiom/toolchain.toml": base.SELECTOR_TOOLCHAIN.replace("b" * 64, "c" * 64),
        })
    assert result == (
        "changed-waiver-ledger", ["us/regulations/two.yml"], ["us/regulations/two.test.yml"],
    )
    # Without the scope, the same waiver-digest change is still a full bump.
    assert base.run_validation_targets({
        ".axiom/toolchain.toml": base.SELECTOR_TOOLCHAIN.replace("b" * 64, "c" * 64),
    })[0] == "full-toolchain-bump"


def test_guard_passes_each_runtime_its_own_floor() -> None:
    workflow = WORKFLOW.read_text()
    start = workflow.index("# encoder-main-verifier-guard-start")
    end = workflow.index("# encoder-main-verifier-guard-end")
    block = workflow[start:end]
    assert 'head_floor_args=(--encoder-producer-floor "$PRODUCER_FLOOR")' in block
    # The base runtime gets the protected base's floor, never the proposed one.
    assert 'base_floor_args=(--encoder-producer-floor "$BASE_PRODUCER_FLOOR")' in block
    # A floor-only change checks every manifest at the base floor and at the
    # new floor with the head verifier; only new issues fail (ratchet).
    ratchet = workflow[
        workflow.index("# encoder-floor-ratchet-start"):
        workflow.index("# encoder-floor-ratchet-end")
    ]
    assert 'head_floor_args=(--encoder-producer-floor "$BASE_PRODUCER_FLOOR")' in ratchet
    assert 'run_generated_guard /opt/axiom-verification "$GITHUB_WORKSPACE"' in ratchet
    assert '"$GITHUB_SHA" --all --json' in ratchet
    assert 'BASE_RULESPEC_ROOT="$GITHUB_WORKSPACE"' in ratchet
    # The pull request's own changes still get the ordinary guard.
    assert ratchet.index(
        'run_generated_guard /opt/axiom-verification "$GITHUB_WORKSPACE" '
        '"$AXIOM_DEPENDENCY_ROOT" "$GITHUB_SHA"\n'
    ) < ratchet.index('head_floor_args=(--encoder-producer-floor "$BASE_PRODUCER_FLOOR")')

    # The floor may only move forward on first-parent main.
    assert 'merge-base --is-ancestor "$BASE_PRODUCER_FLOOR" "$PRODUCER_FLOOR"' in block
    assert "rev-list --first-parent refs/remotes/origin/main" in block
    steps = yaml.safe_load(workflow)["jobs"]["validate"]["steps"]
    names = [step.get("name") for step in steps]
    record = steps[names.index("Record the encoder-main verifier")]
    assert names.index("Record the encoder-main verifier") < names.index("Reject manual RuleSpec changes")
    assert "run-generated-guard" not in record["if"]
    assert "verifier-identity" in record["run"] and "GITHUB_STEP_SUMMARY" in record["run"]
    assert "inputs.encoder-verifier" not in workflow.split("jobs:", 1)[1].replace(
        "ENCODER_VERIFIER: ${{ inputs.encoder-verifier }}\n          RUN_GENERATED_GUARD", ""
    )
    assert 'if [ "$runtime" = /opt/axiom-verification ]; then' in workflow
    # Every head encoder checkout follows the verifier, never the bare pin.
    assert "needs.shards.outputs.axiom_encode_ref }}\n          path:" not in workflow
    # Six uses select or check the verifier; one of them names the commit that
    # the main-mode runtime is attested to. The seventh only labels the waiver
    # audit report's run identity (report only; it selects nothing).
    label = "AUDIT_VERIFIER_REF: ${{ needs.shards.outputs.verifier_encode_ref }}"
    assert workflow.count(label) == 1
    attested = "VERIFIER_ENCODE_REF: ${{ needs.shards.outputs.verifier_encode_ref }}"
    assert workflow.count(attested) == 1
    assert workflow.count("needs.shards.outputs.verifier_encode_ref") == 6 + 1

def run_verifier_authentication(commits: int, verifier: str, floor_index: int,
                                mode: str = "main", base_audit: bool = False) -> int:
    """Run the workflow-owned verifier check on a synthetic history.

    With base_audit it is the check of the protected base's encoder.

    verifier is "first-parent:<index>" or "side": a commit of a merged
    feature branch (an ancestor of main, not on its first-parent chain).
    """

    workflow = WORKFLOW.read_text()
    marker = "base-verifier-authentication" if base_audit else "encoder-main-verifier-authentication"
    block = workflow[
        workflow.index(f"          # {marker}-start"):workflow.index(f"          # {marker}-end")
    ]
    with tempfile.TemporaryDirectory(prefix="verifier-auth-") as directory:
        root = Path(directory)
        history = root / "deps" / "axiom-encode"
        history.mkdir(parents=True)
        base.git(history, "init", "-q", "-b", "main")
        for n in range(commits):
            base.git(history, "-c", "user.name=F", "-c", "user.email=f@e", "commit",
                     "-q", "--allow-empty", "-m", str(n))
        chain = base.git(history, "rev-list", "--reverse", "refs/heads/main").split()
        base.git(history, "checkout", "-q", "-b", "side", chain[-1])
        base.git(history, "-c", "user.name=F", "-c", "user.email=f@e", "commit",
                 "-q", "--allow-empty", "-m", "side")
        side = base.git(history, "rev-parse", "HEAD").strip()
        base.git(history, "checkout", "-q", "main")
        base.git(history, "-c", "user.name=F", "-c", "user.email=f@e", "merge",
                 "-q", "--no-ff", "-m", "merge side", "side")
        base.git(history, "update-ref", "refs/remotes/origin/main", "refs/heads/main")
        target = (
            side if verifier == "side"
            else chain[int(verifier.split(":")[1])] if verifier.startswith("first-parent:")
            else verifier
        )
        result = subprocess.run(
            ["bash", "-c", "set -euo pipefail\n" + block],
            cwd=root,
            env={
                **os.environ,
                "AXIOM_DEPENDENCY_ROOT": str(root / "deps"),
                "AXIOM_ENCODE_SHA": target,
                "PRODUCER_FLOOR": chain[floor_index],
                "ENCODER_VERIFIER": mode,
                **({
                    "BASE_ENCODER_REF": target,
                    "BASE_PRODUCER_FLOOR": chain[floor_index],
                    "BASE_ENCODER_VERIFIER": mode,
                } if base_audit else {}),
            },
            capture_output=True,
            text=True,
            timeout=120,
        )
        return result.returncode


def test_the_workflow_authenticates_the_base_audit_encoder_before_running_it() -> None:
    def check(verifier, mode="main"):
        return run_verifier_authentication(6, verifier, 2, mode=mode, base_audit=True)

    assert check("first-parent:4") == 0
    assert check("first-parent:2") == 0
    # Below the base's floor, a merged side-branch commit, an unknown commit,
    # a short or an empty value: the step fails, nothing is skipped.
    for refused in ("first-parent:1", "side", "d" * 40, "abc1234", ""):
        assert check(refused) != 0, refused
    assert check("first-parent:4", mode="") != 0
    assert check("first-parent:4", mode="latest") != 0
    # A pinned base has no hold rule, but still needs an exact commit.
    assert check("side", mode="pinned") == 0
    assert check("", mode="pinned") != 0
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    source = next(step["run"] for step in steps if step.get("name") == "Prepare protected-base manifest audit")
    assert source.index("# base-verifier-authentication-end") < source.index("clone --shared --no-checkout")


def test_the_workflow_authenticates_the_verifier_before_running_it() -> None:
    assert run_verifier_authentication(6, "first-parent:4", 2) == 0
    assert run_verifier_authentication(6, "first-parent:2", 2) == 0
    # Below the floor, or a merged side-branch commit: rejected.
    assert run_verifier_authentication(6, "first-parent:1", 2) == 1
    assert run_verifier_authentication(6, "side", 2) == 1
    # Pinned mode does not run the check.
    assert run_verifier_authentication(6, "side", 2, mode="pinned") == 0


def test_shard_selection_applies_the_verifier_scope() -> None:
    toolchain_change = {
        ".axiom/toolchain.toml": base.SELECTOR_TOOLCHAIN.replace("b" * 64, "c" * 64),
    }
    for enabled in (False, True):
        # A waiver-digest change normally runs every shard.
        assert base.run_import_aware_selection(toolchain_change, enabled=enabled)[
            "matrix"
        ] == base.SELECTION_JURISDICTIONS
        with environment(
            VERIFIER_SCOPE_DROP=json.dumps([".axiom/toolchain.toml"]),
            VERIFIER_SCOPE_ADD=json.dumps(["us-ma/statutes/local.yaml"]),
        ):
            result = base.run_import_aware_selection(toolchain_change, enabled=enabled)
        assert result["matrix"] == ["us-ma"], (enabled, result["matrix"])
        mode, modules, companions = result["targets"]["us-ma"]
        assert mode == "changed-waiver-ledger", (enabled, mode)
        assert "us-ma/statutes/local.yaml" in modules
        assert "us-ma/statutes/local.test.yaml" in companions
        # A floor-only change leaves only the first shard for the guard.
        with environment(
            VERIFIER_SCOPE_DROP=json.dumps([".axiom/toolchain.toml"]),
            VERIFIER_SCOPE_ADD="[]",
        ):
            result = base.run_import_aware_selection(toolchain_change, enabled=enabled)
        # The first discovered shard, which carries the guard.
        assert result["matrix"] == [base.SELECTION_JURISDICTIONS[0]], (
            enabled, result["matrix"],
        )
        assert result["targets"][result["matrix"][0]][1:] == ([], [])


def test_drift_targets_scope_a_dispatched_run() -> None:
    targets = ["us-ma/statutes/local.yaml", "us/regulations/independent.yml"]
    with environment(DRIFT_TARGETS=json.dumps(targets), EVENT_NAME="workflow_dispatch"):
        result = base.run_import_aware_selection({}, enabled=False, event="workflow_dispatch")
    assert result["drift-targets-valid"] == "true"
    assert result["matrix"] == ["us-ma", "us"], result["matrix"]
    assert result["targets"]["us-ma"][:2] == ("drift-targets", ["us-ma/statutes/local.yaml"])
    assert result["targets"]["us"][1] == ["us/regulations/independent.yml"]
    assert result["targets"]["us"][2] == ["us/regulations/independent.test.yml"]


def test_invalid_drift_targets_run_everything() -> None:
    for targets in ('["../etc/passwd.yaml"]', '"us/statutes/local.yaml"', "not json", "[]",
                    '["xx/statutes/a.yaml"]', '["us/statutes/a\\nus/b.yaml"]'):
        # The integrated fixture passes the selector's verdict to the target step.
        with environment(DRIFT_TARGETS=targets, EVENT_NAME="workflow_dispatch"):
            result = base.run_import_aware_selection({}, enabled=False, event="workflow_dispatch")
        assert result.get("drift-targets-valid", "false") == "false", targets
        assert result["matrix"] == base.SELECTION_JURISDICTIONS, (targets, result["matrix"])
        for mode, modules, _companions in result["targets"].values():
            assert mode in {"full-drift-fallback", "full-push"}, (targets, mode)
            assert modules, targets


def test_missing_drift_target_runs_everything() -> None:
    targets = ["us-ma/statutes/local.yaml", "us-ma/statutes/missing.yaml"]
    for event in ("schedule", "workflow_dispatch"):
        with environment(DRIFT_TARGETS=json.dumps(targets)):
            result = base.run_import_aware_selection({}, enabled=False, event=event)
        assert_full_drift_fallback(result)


def assert_full_drift_fallback(result: dict) -> None:
    assert result["drift-targets-valid"] == "false", result
    assert result["matrix"] == base.SELECTION_JURISDICTIONS, result["matrix"]
    for mode, modules, _companions in result["targets"].values():
        assert mode == "full-drift-fallback", mode
        assert modules


def test_existing_nonatomic_drift_target_runs_everything() -> None:
    for path in (
        "us-ma/programs/demo.yaml",
        "us-ma/manual/context.yaml",
        "us-ma/statutes/nested/programs/demo.yaml",
    ):
        files = base.selection_files() | {path: "format: programspec/v1\n"}
        with environment(DRIFT_TARGETS=json.dumps([path])):
            result = base.run_import_aware_selection(
                {}, files=files, enabled=False, event="workflow_dispatch",
            )
        assert_full_drift_fallback(result)


def test_symlinked_drift_targets_run_everything() -> None:
    for path, links in (
        ("us-ma/statutes/linked.yaml", {
            "us-ma/statutes/linked.yaml": "../../us/statutes/one.yaml",
        }),
        ("us-ma/statutes/alias/one.yaml", {
            "us-ma/statutes/alias": "../../us/statutes",
        }),
    ):
        with environment(DRIFT_TARGETS=json.dumps([path])):
            result = base.run_import_aware_selection(
                {}, base_symlinks=links, enabled=False, event="workflow_dispatch",
            )
        assert_full_drift_fallback(result)


def test_drift_companion_selects_its_existing_module() -> None:
    with environment(DRIFT_TARGETS=json.dumps(["us-ma/statutes/local.test.yaml"])):
        result = base.run_import_aware_selection({}, enabled=False, event="workflow_dispatch")
    assert result["drift-targets-valid"] == "true", result
    assert result["matrix"] == ["us-ma"], result["matrix"]
    assert result["targets"]["us-ma"] == (
        "drift-targets",
        ["us-ma/statutes/local.yaml"],
        ["us-ma/statutes/local.test.yaml"],
    )


def test_drift_companion_without_a_module_runs_everything() -> None:
    path = "us-ma/statutes/orphan.test.yaml"
    with environment(DRIFT_TARGETS=json.dumps([path])):
        result = base.run_import_aware_selection(
            {}, files=base.selection_files() | {path: "[]\n"},
            enabled=False, event="workflow_dispatch",
        )
    assert_full_drift_fallback(result)


def test_pull_requests_ignore_drift_targets() -> None:
    change = {"us-ma/statutes/local.yaml": base.selection_module() + "# edited\n"}
    with environment(DRIFT_TARGETS=json.dumps(["us/statutes/local.yaml"]),
                     EVENT_NAME="pull_request"):
        result = base.run_import_aware_selection(change, enabled=False)
    assert result["matrix"] == ["us-ma"], result["matrix"]
    assert result["targets"]["us-ma"][0] == "changed"


def run_floor_direction_check(
    commits: int, base_index: int, floor_index: int,
    floor_only: str = "true", floor_changed: str = "true",
) -> int:
    """Run the guard's forward-floor check on a synthetic first-parent history."""

    workflow = WORKFLOW.read_text()
    block = workflow[
        workflow.index("            if [ \"${ENCODER_FLOOR_ONLY:-false}\" = \"true\" ] || "):
        workflow.index("            fi\n          fi\n          # encoder-main-verifier-guard-end")
    ]
    with tempfile.TemporaryDirectory(prefix="floor-direction-") as directory:
        root = Path(directory)
        history = root / "deps" / "axiom-encode"
        history.mkdir(parents=True)
        base.git(history, "init", "-q", "-b", "main")
        # fast-import builds a long first-parent chain quickly.
        stream = "".join(
            f"commit refs/heads/main\nmark :{n + 1}\n"
            "committer Fixture <f@example.com> 1767225600 +0000\n"
            f"data {len(str(n))}\n{n}\n"
            + (f"from :{n}\n" if n else "")
            + "\n"
            for n in range(commits)
        )
        subprocess.run(["git", "fast-import", "--quiet"], cwd=history, input=stream,
                       text=True, check=True)
        base.git(history, "update-ref", "refs/remotes/origin/main", "refs/heads/main")
        chain = base.git(history, "rev-list", "--reverse", "refs/heads/main").split()
        script = (
            "set -euo pipefail\n" + block + "\n              echo forward\n            fi\n"
        )
        result = subprocess.run(
            ["bash", "-c", script],
            cwd=root,
            env={
                **os.environ,
                "ENCODER_FLOOR_ONLY": floor_only,
                "ENCODER_FLOOR_CHANGED": floor_changed,
                "AXIOM_DEPENDENCY_ROOT": str(root / "deps"),
                "BASE_PRODUCER_FLOOR": chain[base_index],
                "PRODUCER_FLOOR": chain[floor_index],
            },
            capture_output=True,
            text=True,
            timeout=120,
        )
        return result.returncode


def test_forward_floor_check_survives_a_long_history() -> None:
    # The old `rev-list | grep -q` failed under pipefail for short and long
    # histories alike; 2,000 commits also exceed a 64 KB pipe buffer.
    for commits in (50, 2000):
        assert run_floor_direction_check(commits, commits // 2, commits - 2) == 0
        assert run_floor_direction_check(commits, commits - 2, commits // 2) == 1


def test_forward_floor_check_refuses_a_floor_off_the_first_parent_chain() -> None:
    """A floor merged from a side branch is an ancestor of main but not first-parent."""

    workflow = WORKFLOW.read_text()
    block = workflow[
        workflow.index("            if [ \"${ENCODER_FLOOR_ONLY:-false}\" = \"true\" ] || "):
        workflow.index("            fi\n          fi\n          # encoder-main-verifier-guard-end")
    ]
    with tempfile.TemporaryDirectory(prefix="floor-side-") as directory:
        root = Path(directory)
        history = root / "deps" / "axiom-encode"
        history.mkdir(parents=True)
        base.git(history, "init", "-q", "-b", "main")
        base.git(history, "config", "user.email", "f@example.com")
        base.git(history, "config", "user.name", "Fixture")
        for n in range(3):
            base.git(history, "commit", "-q", "--allow-empty", "-m", f"main {n}")
        start = base.git(history, "rev-parse", "HEAD").strip()
        base.git(history, "checkout", "-q", "-b", "side")
        base.git(history, "commit", "-q", "--allow-empty", "-m", "side")
        side = base.git(history, "rev-parse", "HEAD").strip()
        base.git(history, "checkout", "-q", "main")
        base.git(history, "commit", "-q", "--allow-empty", "-m", "main 3")
        base.git(history, "merge", "-q", "--no-ff", "-m", "merge side", "side")
        base.git(history, "commit", "-q", "--allow-empty", "-m", "main 4")
        base.git(history, "update-ref", "refs/remotes/origin/main", "refs/heads/main")
        assert base.git(history, "merge-base", "--is-ancestor", side, "main") == ""
        script = "set -euo pipefail\n" + block + "\n              echo forward\n            fi\n"
        result = subprocess.run(
            ["bash", "-c", script], cwd=root,
            env={
                **os.environ,
                "ENCODER_FLOOR_ONLY": "true",
                "ENCODER_FLOOR_CHANGED": "true",
                "AXIOM_DEPENDENCY_ROOT": str(root / "deps"),
                "BASE_PRODUCER_FLOOR": start,
                "PRODUCER_FLOOR": side,
            },
            capture_output=True, text=True, timeout=120,
        )
        assert result.returncode != 0, result.stdout
        assert "forward" not in result.stdout


def test_forward_floor_check_covers_full_bumps_and_mode_switches() -> None:
    # A floor move beside another pin, or a switch from pinned to main, is a
    # full dependency bump; it must still not lower the floor.
    assert run_floor_direction_check(50, 40, 20, floor_only="false") == 1
    assert run_floor_direction_check(50, 20, 40, floor_only="false") == 0
    # Neither flag: no direction check (pinned mode or an unchanged floor).
    assert run_floor_direction_check(
        50, 40, 20, floor_only="false", floor_changed="false",
    ) == 0


def test_dependency_step_reports_every_floor_change_in_main_mode() -> None:
    floor = {"axiom_encode_ref": "9" * 40}
    cases = (
        # (base mode, head mode, requested, pin changes, expected flag)
        ("main", "main", "main", floor, "true"),
        ("main", "main", "main", {**floor, "axiom_rules_engine_ref": "4" * 40}, "true"),
        (None, "main", "main", floor, "true"),
        ("main", "main", "main", {"axiom_rules_engine_ref": "4" * 40}, "false"),
        (None, "main", "main", {}, "true"),
        (None, None, "pinned", floor, "false"),
    )
    for base_mode, head_mode, requested, changes, expected in cases:
        result, bound = run_dependency_step(
            base_mode=base_mode, head_mode=head_mode, requested=requested,
            pin_changes=changes,
        )
        assert result.returncode == 0, result.stderr
        assert bound["encoder_floor_changed"] == expected, (base_mode, changes)


def test_validate_step_prints_one_result_line_per_chunk() -> None:
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    run = next(step for step in steps if step.get("name") == "Validate RuleSpec YAML")["run"]
    assert "RULESPEC_VALIDATION_CHUNK files=%s status=%s single=%s" in run
    assert run.count('chunk_result "') == 2
    assert run.count("RULESPEC_VALIDATION_CHUNKS total=") == 2


# --- verifier restate (axiom-encode#2091, .github#152) ----------------------

def run_restate_admission(
    *, base_mode: str | None, head_mode: str | None, extra: dict[str, str] | None = None,
    pin_changes: dict[str, str] | None = None, change_table: bool = True,
    base_release: str | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    """Run the dependency step on a change that also edits the waiver ledger."""

    def table(mode, pins):
        extra = {"encoder_verifier": mode} if mode else {}
        if mode == "main" and "encoder_verifier_hold" not in pins:
            extra["encoder_verifier_hold"] = DEFAULT_HOLD
        return base.workflow_toolchain({**pins, **extra})

    with base.WorkflowInputFixture(
        table=table(base_mode, base.WORKFLOW_INPUT_PINS),
        caller=base.literal_pin_caller(base.WORKFLOW_INPUT_PINS),
    ) as fixture:
        if base_release is not None:
            fixture.write(".axiom/toolchain.toml", base_release)
            fixture.base = base.commit(fixture.root, "base release")
        proposed = {**base.WORKFLOW_INPUT_PINS, **(pin_changes or {})}
        if change_table:
            fixture.write(base.WORKFLOW_TOOLCHAIN, table(head_mode, proposed))
        fixture.write(LEDGER, ledger({"us/statutes/one.yaml": "2"}))
        fixture.write(".axiom/toolchain.toml", toolchain("c"))
        for path, content in (extra or {}).items():
            fixture.write(path, content)
        head = base.commit(fixture.root, "switch with ledger")
        output = fixture.root / "output"
        requested = head_mode or "pinned"
        with environment(ENCODER_VERIFIER=requested, RUN_GENERATED_GUARD="true"):
            result = base.run_workflow_inputs(
                fixture.root, fixture.base, head=head, output=output,
                # The caller passes no table-only pin (the hold, the workflow).
                pins={key: proposed[key] for key in base.WORKFLOW_INPUT_PINS},
            )
        bound = (
            dict(line.split("=", 1) for line in output.read_text().splitlines())
            if result.returncode == 0 else {}
        )
        return result, bound


def test_a_mode_switch_may_carry_the_waiver_ledger() -> None:
    result, bound = run_restate_admission(base_mode=None, head_mode="main")
    assert result.returncode == 0, result.stdout + result.stderr
    # Still a full dependency change, with the forward-floor check.
    assert bound["encoder_verifier"] == "main"
    assert (bound["dependency_pins_changed"], bound["encoder_floor_changed"]) == ("true", "true")
    # The floor may move in the same change; the guard step checks its direction.
    result, bound = run_restate_admission(
        base_mode=None, head_mode="main", pin_changes={"axiom_encode_ref": "9" * 40},
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert bound["encoder_floor_changed"] == "true"
    # A revert with the same encoder commit.
    result, bound = run_restate_admission(base_mode="main", head_mode=None)
    assert result.returncode == 0, result.stdout + result.stderr
    assert (bound["encoder_verifier"], bound["dependency_pins_changed"]) == ("pinned", "true")


def test_the_ledger_cannot_ride_any_other_configuration_change() -> None:
    refused = "dependency pin changes require a configuration-only change"
    # A revert that also proposes another encoder commit as the pinned verifier.
    result, _ = run_restate_admission(
        base_mode="main", head_mode=None, pin_changes={"axiom_encode_ref": "9" * 40},
    )
    assert result.returncode != 0 and refused in result.stdout + result.stderr
    # An ordinary pin bump, in either mode (.github#152 stays as it is).
    for mode in (None, "main"):
        result, _ = run_restate_admission(
            base_mode=mode, head_mode=mode, pin_changes={"axiom_rules_engine_ref": "4" * 40},
        )
        assert result.returncode != 0 and refused in result.stdout + result.stderr, mode
    # A switch with a module, a document or a manifest beside the ledger.
    for path in ("us/statutes/item.yaml", "README.md", ".axiom/encoding-manifests/us/statutes/item.json"):
        result, _ = run_restate_admission(
            base_mode=None, head_mode="main", extra={path: "changed\n"},
        )
        assert result.returncode != 0 and refused in result.stdout + result.stderr, path
    # A ledger change with no table change keeps the protected-base
    # configuration: the candidate table is never read.
    result, bound = run_restate_admission(base_mode=None, head_mode=None, change_table=False)
    assert result.returncode == 0, result.stdout + result.stderr
    assert bound["dependency_pins_changed"] == "false"


# --- corpus release re-pin carrying the ledger (.github#152) ---------------

REPIN_BASE_RELEASE = toolchain("b")
REPIN_HEAD_RELEASE = toolchain("c", corpus="after").replace("a" * 64, "d" * 64)
REPIN_REF = "9" * 40
REPIN_REFUSAL = "dependency pin changes require a configuration-only change"


def repin_table(mode: str = "main") -> str:
    pins = {
        **base.WORKFLOW_INPUT_PINS,
        "axiom_encode_version": "1.2.3",
        "axiom_artifact_rules_engine_ref": "2" * 40,
        "source_staleness_axiom_encode_ref": "3" * 40,
        "shared_workflow_ref": "4" * 40,
        "encoder_verifier": mode,
    }
    if mode == "main":
        pins["encoder_verifier_hold"] = DEFAULT_HOLD
    return base.workflow_toolchain(pins)


def repin_change_key(key: str, value: str) -> str:
    # Change one line other than the corpus ref in the proposed table.
    table = repin_table().replace(
        f'axiom_corpus_ref = "{base.WORKFLOW_INPUT_PINS["axiom_corpus_ref"]}"',
        f'axiom_corpus_ref = "{REPIN_REF}"',
    )
    return "\n".join(
        f'{key} = "{value}"' if line.startswith(f"{key} = ") else line
        for line in table.split("\n")
    )


def run_corpus_repin_admission(
    mode: str, refusal: dict[str, str] | None = None,
    *, event: str = "pull_request", table: str | None = None, sibling: bool = False,
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    """Run the actual protected-input step on an exact or perturbed Git tree."""
    if table is None:
        table = repin_table(mode)
    caller = base.literal_pin_caller(base.WORKFLOW_INPUT_PINS)
    with base.WorkflowInputFixture(table=table, caller=caller) as fixture:
        fixture.write(".axiom/toolchain.toml", REPIN_BASE_RELEASE)
        fixture.write(LEDGER, ledger({"us/statutes/one.yaml": "1"}))
        fixture.base = base.commit(fixture.root, "base release and ledger")
        if sibling:
            base.git(fixture.root, "checkout", "-q", "--detach", fixture.base + "^1")
        fixture.write(base.WORKFLOW_TOOLCHAIN, table.replace(
            f'axiom_corpus_ref = "{base.WORKFLOW_INPUT_PINS["axiom_corpus_ref"]}"',
            f'axiom_corpus_ref = "{REPIN_REF}"',
        ))
        fixture.write(".axiom/toolchain.toml", REPIN_HEAD_RELEASE)
        fixture.write(LEDGER, ledger({"us/statutes/one.yaml": "2"}))
        if refusal is not None:
            for path, text in refusal.items():
                fixture.write(path, text)
        head = base.commit(fixture.root, "corpus re-pin with ledger")
        if refusal is None:
            # Admission must read the named Git objects, not working files.
            fixture.write(".axiom/toolchain.toml", "[malformed\n")
            fixture.write(base.WORKFLOW_TOOLCHAIN, "[malformed\n")
        output = fixture.root / "output"
        result = base.run_workflow_inputs(
            fixture.root, fixture.base, event=event, head=head, output=output,
            encoder_verifier=mode, run_generated_guard=True,
        )
        bound = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
        return result, bound


@lru_cache(maxsize=3)
def corpus_repin_control(mode: str, event: str) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    return run_corpus_repin_admission(mode, event=event)


def assert_corpus_repin_admission(
    refusal: dict[str, str] | None = None, *, mode: str = "main",
    event: str = "pull_request", diagnostic: str = REPIN_REFUSAL,
) -> None:
    if refusal is not None:
        result, _ = run_corpus_repin_admission(mode, refusal, event=event)
        assert result.returncode != 0, result.stdout + result.stderr
        assert diagnostic in result.stderr, result.stderr

    # Every negative control also proves that a valid re-pin is admitted,
    # rather than passing against a validator that refuses all such re-pins.
    # Reuse the immutable positive result across cases in a single test run.
    result, bound = corpus_repin_control(mode, event)
    assert result.returncode == 0, result.stdout + result.stderr
    assert bound["axiom_corpus_ref"] == REPIN_REF
    assert bound["base_axiom_corpus_ref"] == base.WORKFLOW_INPUT_PINS["axiom_corpus_ref"]
    assert bound["axiom_encode_ref"] == base.WORKFLOW_INPUT_PINS["axiom_encode_ref"]
    assert bound["encoder_verifier"] == mode
    assert bound["encoder_verifier_hold"] == (DEFAULT_HOLD if mode == "main" else "")
    assert bound["dependency_pins_changed"] == "true"
    assert bound["encoder_floor_only"] == bound["encoder_floor_changed"] == "false"
    assert bound["caller_inputs_changed"] == bound["caller_workflows_changed"] == "false"


def test_corpus_repin_admits_only_the_exact_three_paths() -> None:
    for mode in ("pinned", "main"):
        assert_corpus_repin_admission(mode=mode)


def test_corpus_repin_admits_under_merge_group() -> None:
    assert_corpus_repin_admission(event="merge_group")


def test_corpus_repin_refuses_two_canonical_lines() -> None:
    # Only the first matching line is a TOML key, and only its ref changes.
    # The second matching line makes the byte-level check ambiguous.
    table = repin_table() + f'notes = """\naxiom_corpus_ref = "{"5" * 40}"\n"""\n'
    result, _ = run_corpus_repin_admission("main", table=table)
    assert result.returncode != 0, result.stdout + result.stderr
    assert REPIN_REFUSAL in result.stderr, result.stderr


def test_corpus_repin_refuses_a_canonical_line_inside_a_string() -> None:
    original_ref = base.WORKFLOW_INPUT_PINS["axiom_corpus_ref"]
    table = repin_table().replace("axiom_corpus_ref = ", "axiom_corpus_ref=")
    table += f'notes = """\naxiom_corpus_ref = "{original_ref}"\n"""\n'
    # The bytes match the exception's shape, but TOML still resolves the old
    # ref, so the change is not an admitted re-pin: only its release identity
    # moves, and a table edit cannot ride with that and the ledger.
    result, _ = run_corpus_repin_admission("main", table=table)
    assert result.returncode != 0, result.stdout + result.stderr
    assert f"{REPIN_REFUSAL}: axiom_corpus_release\n" in result.stderr, result.stderr
    # With the release unchanged the same bytes keep the base binding. A
    # sibling candidate makes this observable: admitting it would run the
    # ancestry check and fail.
    result, bound = run_corpus_repin_admission(
        "main", {".axiom/toolchain.toml": toolchain("c")}, table=table, sibling=True,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert bound["axiom_corpus_ref"] == original_ref
    assert bound["dependency_pins_changed"] == "false"


def test_corpus_repin_refuses_a_rulespec_change() -> None:
    assert_corpus_repin_admission({"us/statutes/item.yaml": "fixture: changed module\n"})


def test_corpus_repin_refuses_a_caller_workflow_change() -> None:
    assert_corpus_repin_admission({
        base.VALIDATION_CALLER: base.literal_pin_caller(base.WORKFLOW_INPUT_PINS) + "# edited\n",
    })


def test_corpus_repin_refuses_an_encoder_ref_change() -> None:
    assert_corpus_repin_admission({
        base.WORKFLOW_TOOLCHAIN: repin_change_key("axiom_encode_ref", "5" * 40),
    })


def test_corpus_repin_refuses_an_encoder_version_change() -> None:
    assert_corpus_repin_admission({
        base.WORKFLOW_TOOLCHAIN: repin_change_key("axiom_encode_version", "1.2.4"),
    })


def test_corpus_repin_refuses_a_verifier_hold_change() -> None:
    assert_corpus_repin_admission({
        base.WORKFLOW_TOOLCHAIN: repin_change_key("encoder_verifier_hold", "5" * 40),
    })


def test_corpus_repin_refuses_a_source_staleness_ref_change() -> None:
    assert_corpus_repin_admission({
        base.WORKFLOW_TOOLCHAIN: repin_change_key("source_staleness_axiom_encode_ref", "5" * 40),
    })


def test_corpus_repin_refuses_an_artifact_rules_engine_ref_change() -> None:
    assert_corpus_repin_admission({
        base.WORKFLOW_TOOLCHAIN: repin_change_key("axiom_artifact_rules_engine_ref", "5" * 40),
    })


def test_corpus_repin_refuses_a_shared_workflow_ref_change() -> None:
    assert_corpus_repin_admission({
        base.WORKFLOW_TOOLCHAIN: repin_change_key("shared_workflow_ref", "5" * 40),
    })


def test_corpus_repin_refuses_a_table_comment_or_whitespace_change() -> None:
    table = repin_change_key("axiom_corpus_ref", REPIN_REF)
    for text in (table + "# edited\n", table.replace("axiom_corpus_ref = ", "axiom_corpus_ref  = ")):
        assert_corpus_repin_admission({base.WORKFLOW_TOOLCHAIN: text})


def test_corpus_repin_refuses_an_unchanged_release() -> None:
    assert_corpus_repin_admission({".axiom/toolchain.toml": toolchain("c")})


def test_corpus_repin_refuses_an_unchanged_corpus_ref() -> None:
    # Changing only release/digest/ledger without a ref bump is not this
    # exception. Keep the corpus ref unchanged while proposing another pin
    # so the protected-input step has a dependency change to refuse.
    table = repin_table().replace(
        f'axiom_rules_engine_ref = "{base.WORKFLOW_INPUT_PINS["axiom_rules_engine_ref"]}"',
        f'axiom_rules_engine_ref = "{"5" * 40}"',
    )
    assert_corpus_repin_admission({base.WORKFLOW_TOOLCHAIN: table})


def test_corpus_repin_refuses_malformed_toml() -> None:
    assert_corpus_repin_admission({".axiom/toolchain.toml": "[toolchain\n"})
    # The existing protected table parser refuses malformed workflow TOML
    # before any proposed pins could be bound.
    assert_corpus_repin_admission(
        {base.WORKFLOW_TOOLCHAIN: "[workflow_toolchain\n"},
        diagnostic="protected workflow-toolchain.toml must be valid UTF-8 TOML",
    )


# --- a changed corpus release identity is a dependency change ---------------

TOOLCHAIN = ".axiom/toolchain.toml"
RELEASE_LEDGERS = (ledger({"us/statutes/one.yaml": "1"}), ledger({}))


def run_release_change(
    changes: dict[str, str | None], *, base_release: str | None = REPIN_BASE_RELEASE,
    mode: str = "main", event: str = "pull_request", pins: dict[str, str] | None = None,
) -> tuple[subprocess.CompletedProcess[str], dict[str, str]]:
    """Run the protected-input step on a change from a base with this release."""
    caller = base.literal_pin_caller(base.WORKFLOW_INPUT_PINS)
    with base.WorkflowInputFixture(table=repin_table(mode), caller=caller) as fixture:
        if base_release is not None:
            fixture.write(TOOLCHAIN, base_release)
        fixture.write(LEDGER, RELEASE_LEDGERS[0])
        fixture.base = base.commit(fixture.root, "base release and ledger")
        for path, text in changes.items():
            if text is None:
                (fixture.root / path).unlink()
            else:
                fixture.write(path, text)
        head = base.commit(fixture.root, "release change")
        output = fixture.root / "output"
        result = base.run_workflow_inputs(
            fixture.root, head if event == "push" else fixture.base, event=event, head=head,
            output=output, pins=pins, encoder_verifier=mode, run_generated_guard=True,
        )
        bound = dict(line.split("=", 1) for line in output.read_text().splitlines()) if output.exists() else {}
        return result, bound


def test_a_release_identity_change_is_a_full_dependency_change() -> None:
    corpus_ref = base.WORKFLOW_INPUT_PINS["axiom_corpus_ref"]
    for name, changes in {
        "the release alone": {TOOLCHAIN: REPIN_HEAD_RELEASE},
        "the name alone": {TOOLCHAIN: toolchain("b", corpus="after")},
        "the digest alone": {TOOLCHAIN: toolchain("b").replace("a" * 64, "d" * 64)},
        # A signed release correction may retire waivers (.github#111).
        "the release and the ledger": {TOOLCHAIN: REPIN_HEAD_RELEASE, LEDGER: RELEASE_LEDGERS[1]},
        "the release and a table comment": {
            TOOLCHAIN: REPIN_HEAD_RELEASE, base.WORKFLOW_TOOLCHAIN: repin_table() + "# edited\n",
        },
    }.items():
        for event in ("pull_request", "merge_group"):
            result, bound = run_release_change(changes, event=event)
            assert result.returncode == 0, (name, event, result.stderr)
            assert bound["dependency_pins_changed"] == "true", (name, event)
            assert bound["encoder_floor_only"] == bound["encoder_floor_changed"] == "false", name
            assert bound["axiom_corpus_ref"] == bound["base_axiom_corpus_ref"] == corpus_ref, name


def test_a_release_and_corpus_ref_repin_without_the_ledger_stays_admitted() -> None:
    result, bound = run_release_change({
        TOOLCHAIN: REPIN_HEAD_RELEASE,
        base.WORKFLOW_TOOLCHAIN: repin_change_key("axiom_corpus_ref", REPIN_REF),
    })
    assert result.returncode == 0, result.stderr
    assert (bound["axiom_corpus_ref"], bound["dependency_pins_changed"]) == (REPIN_REF, "true")


def test_a_release_identity_change_beside_a_floor_move_is_not_floor_only() -> None:
    floor = {base.WORKFLOW_TOOLCHAIN: repin_table().replace(
        base.WORKFLOW_INPUT_PINS["axiom_encode_ref"], "5" * 40,
    )}
    for changes, expected in (
        (floor, ("true", "false")),
        ({**floor, TOOLCHAIN: REPIN_HEAD_RELEASE}, ("false", "true")),
    ):
        result, bound = run_release_change(changes)
        assert result.returncode == 0, result.stderr
        assert (bound["encoder_floor_only"], bound["dependency_pins_changed"]) == expected
        assert bound["encoder_floor_changed"] == "true"


def test_a_release_identity_change_refuses_other_files() -> None:
    # The whole-repository guard only fails on issues that are new at the
    # head, so a module edit beside the release could hide a standing issue.
    module = {"us/statutes/item.yaml": "x\n", ".axiom/encoding-manifests/us/statutes/item.json": "{}\n"}
    ledger_change = {LEDGER: RELEASE_LEDGERS[1]}
    for name, extra in {
        "a module": module,
        "a module and the ledger": {**module, **ledger_change},
        "a document": {"README.md": "x\n"},
        "a table comment and the ledger": {base.WORKFLOW_TOOLCHAIN: repin_table() + "# edited\n", **ledger_change},
    }.items():
        for event in ("pull_request", "merge_group"):
            result, _ = run_release_change({TOOLCHAIN: REPIN_HEAD_RELEASE, **extra}, event=event)
            assert result.returncode != 0, (name, event)
            assert f"{REPIN_REFUSAL}: axiom_corpus_release\n" in result.stderr, (name, result.stderr)
    # An unreadable, incomplete or removed head release is a change too.
    for release in ("[toolchain\n", '[toolchain]\naxiom_corpus_release = "before"\n', None):
        result, _ = run_release_change({TOOLCHAIN: release, **ledger_change})
        assert result.returncode != 0 and REPIN_REFUSAL in result.stderr, (release, result.stderr)


def test_a_waiver_digest_change_is_not_a_dependency_change() -> None:
    digest = {TOOLCHAIN: toolchain("c")}
    for changes in (
        digest,
        {**digest, LEDGER: RELEASE_LEDGERS[1]},
        {**digest, LEDGER: RELEASE_LEDGERS[1], "us/statutes/item.yaml": "x\n"},
        # The same release in another layout, with a comment.
        {TOOLCHAIN: "# reviewed\n" + toolchain("b").replace(" = ", "=")},
    ):
        for event in ("pull_request", "merge_group"):
            result, bound = run_release_change(changes, event=event)
            assert result.returncode == 0, (changes, result.stderr)
            assert bound["dependency_pins_changed"] == "false", (changes, event)


def test_a_base_without_a_release_identity_keeps_its_behaviour() -> None:
    # Adoption of the toolchain table, and the reviewed migration whose
    # parent predates it: no signed release for a manifest to go stale on.
    legacy = f'[toolchain]\naxiom_encode = "{"1" * 40}"\n'
    for base_release in (None, legacy, "[toolchain\n"):
        for extra in ({}, {"us/statutes/item.yaml": "x\n"}):
            result, bound = run_release_change({TOOLCHAIN: REPIN_HEAD_RELEASE, **extra}, base_release=base_release)
            assert result.returncode == 0, (base_release, result.stderr)
            assert bound["dependency_pins_changed"] == "false", base_release
    # A repository with no toolchain table at all.
    result, bound = run_release_change({"us/statutes/item.yaml": "x\n"}, base_release=None)
    assert result.returncode == 0, result.stderr
    assert bound["dependency_pins_changed"] == "false"


def test_a_landed_release_identity_change_binds_on_push() -> None:
    # Push runs bind the configuration already on the protected branch.
    result, bound = run_release_change({TOOLCHAIN: REPIN_HEAD_RELEASE}, event="push")
    assert result.returncode == 0, result.stderr
    assert bound["dependency_pins_changed"] == "false"


def test_a_restate_refuses_a_release_identity_change() -> None:
    # A failure that a new release changes is not a verifier restate.
    hold_move = {
        "base_mode": "main", "head_mode": "main", "pin_changes": {"encoder_verifier_hold": "7" * 40},
        "extra": {".axiom/verifier-hold-restate.json": "{}\n"},
    }
    for options in ({"base_mode": None, "head_mode": "main", "extra": {}}, hold_move):
        result, bound = run_restate_admission(**options, base_release=toolchain("b"))
        assert result.returncode == 0, result.stderr
        assert bound["dependency_pins_changed"] == "true"
        options = {**options, "extra": {**options["extra"], TOOLCHAIN: REPIN_HEAD_RELEASE}}
        result, _ = run_restate_admission(**options, base_release=toolchain("b"))
        assert result.returncode != 0 and REPIN_REFUSAL in result.stderr, result.stderr
        assert "axiom_corpus_release" in result.stderr, result.stderr


RESTATE_TABLE = '[workflow_toolchain]\naxiom_encode_ref = "{ref}"\n{mode}'


def restate_ledger(records: dict[str, tuple[str, ...]], *, expires: str = "2026-12-21") -> bytes:
    """records: path -> (active marker,) or (active marker, pending marker)."""
    text = "# reviewed waivers\nvalidate_failures:\n"
    for path, markers in records.items():
        text += f"  {path}:\n"
        for state, marker in zip(("active", "pending"), markers):
            if marker:
                text += (
                    f"    {state}:\n"
                    f'      fingerprint: "sha256:{marker * 64}"\n'
                    '      owner: "@owner"\n'
                    '      issue: "https://github.com/example/rules/issues/1"\n'
                    f'      expires: "{expires}"\n'
                )
    return text.encode()


RESTATE_BASE = {
    "us/statutes/one.yaml": ("1",),
    "us/statutes/two.yaml": ("2",),
    "us/statutes/three.yaml": ("3", "4"),
    "us/statutes/four.yaml": ("", "5"),
}
HOLD_RECORD = ".axiom/verifier-hold-restate.json"
RESTATE_CHANGED = (LEDGER, ".axiom/toolchain.toml", ".axiom/workflow-toolchain.toml")


def staged_restate_check(root: Path) -> Path:
    """Run the staging step and return the check file that it writes."""
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    names = [step.get("name") for step in steps]
    at = names.index("Stage the verifier restate check")
    # Nothing runs between the staging step and the ratchet.
    assert names[at + 1] == "Enforce validation waiver ratchet"
    assert "${{" not in steps[at]["run"]
    subprocess.run(
        ["bash", "-c", steps[at]["run"]], env={**os.environ, "RUNNER_TEMP": str(root)},
        check=True,
    )
    return root / "waiver-verifier-restate-check.py"


def fake_restate_check(root: Path, output: dict) -> Path:
    """A byte check that prints ``output``: the ratchet must not trust it alone."""
    path = root / "fake-restate-check.py"
    path.write_text(f"import json, sys\njson.dump({output!r}, sys.stdout)\n")
    return path


def run_restate_ratchet(
    head_ledger: bytes, *, base_ledger: bytes | None = None,
    base_mode: str | None = None, head_mode: str | None = "main",
    base_ref: str = "8" * 40, head_ref: str = "8" * 40,
    changed: tuple[str, ...] = RESTATE_CHANGED, eligible: str = "true",
    head_toolchain: bytes | None = None, base_table: bool = True,
    base_extra: str = "", head_extra: str = "", check_output: dict | None = None,
    record: str | None = None, record_link: bool = False,
) -> tuple[subprocess.CompletedProcess[str], bool, str]:
    import hashlib

    base_ledger = restate_ledger(RESTATE_BASE) if base_ledger is None else base_ledger

    def waiver_toolchain(raw: bytes) -> bytes:
        return (
            "[toolchain]\n"
            'axiom_corpus_release = "unchanged"\n'
            f'axiom_corpus_release_content_sha256 = "{"c" * 64}"\n'
            f'validation_waiver_set_sha256 = "{hashlib.sha256(raw).hexdigest()}"\n'
        ).encode()

    def table(ref: str, mode: str | None, extra: str) -> str:
        return RESTATE_TABLE.format(
            ref=ref, mode=f'encoder_verifier = "{mode}"\n' if mode else "",
        ) + extra

    with tempfile.TemporaryDirectory(prefix="verifier-restate-") as directory:
        root = Path(directory)
        checkout = root / "checkout"
        (checkout / ".axiom").mkdir(parents=True)
        (checkout / LEDGER).write_bytes(head_ledger)
        (checkout / ".axiom/toolchain.toml").write_bytes(
            waiver_toolchain(head_ledger) if head_toolchain is None else head_toolchain
        )
        (checkout / ".axiom/workflow-toolchain.toml").write_text(
            table(head_ref, head_mode, head_extra)
        )
        if record is not None:
            written = root / "record.json" if record_link else checkout / HOLD_RECORD
            written.write_text(record)
            if record_link:
                (checkout / HOLD_RECORD).symlink_to(written)
        (root / "base.yaml").write_bytes(base_ledger)
        (root / "base.toml").write_bytes(waiver_toolchain(base_ledger))
        (root / "changed.txt").write_text("".join(f"{path}\n" for path in changed))
        if base_table:
            (root / "base-workflow.toml").write_text(table(base_ref, base_mode, base_extra))
        marker = root / "marker"
        result = subprocess.run(
            [
                sys.executable, "-I", "-c", base.waiver_ratchet_source(),
                str(root / "base.yaml"), str(checkout / LEDGER), str(root / "base.toml"),
                str(checkout / ".axiom/toolchain.toml"), str(root / "changed.txt"),
                str(root / "audit-changed.txt"),
            ],
            env={
                **os.environ,
                "VERIFIER_RESTATE_CHECK": str(
                    staged_restate_check(root) if check_output is None
                    else fake_restate_check(root, check_output)
                ),
                "BASE_WORKFLOW_TOOLCHAIN": str(root / "base-workflow.toml"),
                "VERIFIER_RESTATE_MARKER": str(marker),
                "VERIFIER_RESTATE_ELIGIBLE": eligible,
            },
            capture_output=True, text=True,
        )
        audit_changed = (
            (root / "audit-changed.txt").read_text() if (root / "audit-changed.txt").exists() else ""
        )
        kind = marker.read_text().strip() if marker.exists() else ""
        # Both restates mark the audit; the text says which flag it gets.
        assert kind in ("", "hold" if record is not None else "restate"), kind
        return result, bool(kind), audit_changed


def refused_restate(head_ledger: bytes, expected: str, **options) -> None:
    result, marked, _ = run_restate_ratchet(head_ledger, **options)
    assert result.returncode != 0, (expected, result.stdout)
    assert expected in result.stderr, (expected, result.stderr)
    assert not marked, expected


def test_ratchet_accepts_a_mechanical_verifier_restate() -> None:
    # One fingerprint restated, one active-only entry removed, one active
    # fingerprint restated beside an untouched pending record.
    head = restate_ledger({
        "us/statutes/one.yaml": ("a",),
        "us/statutes/three.yaml": ("b", "4"),
        "us/statutes/four.yaml": ("", "5"),
    })
    result, marked, audit_changed = run_restate_ratchet(head)
    assert result.returncode == 0, result.stderr
    assert marked
    assert "Verifier restate (pinned -> main): 2 fingerprint(s) restated, 1 active-only" in result.stdout
    # The audit sees the mode change, which --verifier-restate requires.
    assert ".axiom/workflow-toolchain.toml" in audit_changed.splitlines()
    # The same rule on a base that has no workflow-toolchain file (pinned).
    result, marked, _ = run_restate_ratchet(head, base_table=False)
    assert result.returncode == 0 and marked, result.stderr
    # A revert to pinned with the same encoder commit; a second switch after
    # the revert is the first case again.
    result, marked, _ = run_restate_ratchet(head, base_mode="main", head_mode=None)
    assert result.returncode == 0 and marked, result.stderr
    # Caller pins may change with the mode.
    result, marked, _ = run_restate_ratchet(
        head, changed=(*RESTATE_CHANGED, ".github/workflows/repository-checks.yml"),
    )
    assert result.returncode == 0 and marked, result.stderr


def test_ratchet_refuses_a_restate_that_adds_or_loosens_a_waiver() -> None:
    one_restated = {**RESTATE_BASE, "us/statutes/one.yaml": ("a",)}
    # A new entry.
    refused_restate(
        restate_ledger({**one_restated, "us/statutes/new.yaml": ("9",)}),
        "cannot add a waiver entry",
    )
    # A later expiry, another issue, another owner.
    base_text = restate_ledger(RESTATE_BASE).decode()
    first, rest = base_text.split("  us/statutes/two.yaml:", 1)
    first = first.replace("1" * 64, "a" * 64)
    for old, new in (
        ('expires: "2026-12-21"', 'expires: "2027-12-21"'),
        ("issues/1", "issues/2"),
        ('"@owner"', '"@other"'),
    ):
        refused_restate(
            (first.replace(old, new) + "  us/statutes/two.yaml:" + rest).encode(),
            "only the fingerprint of an active record may change",
        )
    # A pending record changed, added, removed, or consumed.
    for change in (
        {"us/statutes/three.yaml": ("b", "9")},
        {"us/statutes/one.yaml": ("a", "9")},
        {"us/statutes/three.yaml": ("b",)},
        {"us/statutes/three.yaml": ("4",)},
    ):
        refused_restate(
            restate_ledger({**one_restated, **change}),
            "only the fingerprint of an active record may change",
        )
    # A pending-only entry whose pending record changes.
    refused_restate(
        restate_ledger({**one_restated, "us/statutes/four.yaml": ("", "9")}),
        "may change only by becoming an active entry with the same record bytes",
    )
    # An entry with a pending record cannot be removed.
    for path in ("us/statutes/three.yaml", "us/statutes/four.yaml"):
        refused_restate(
            restate_ledger({key: value for key, value in one_restated.items() if key != path}),
            "only an entry with an active record and no pending record may be removed",
        )
    # Not a fingerprint; a reordered ledger; a changed comment; another key.
    refused_restate(
        restate_ledger(one_restated).replace(b"sha256:" + b"a" * 64, b"sha256:anything"),
        "the restated fingerprint must be sha256:<64 hex>",
    )
    refused_restate(
        restate_ledger(dict(reversed(list(one_restated.items())))),
        "must equal the protected-base ledger",
    )
    refused_restate(
        restate_ledger(one_restated).replace(b"# reviewed waivers", b"# changed"),
        "must equal the protected-base ledger",
    )
    refused_restate(
        restate_ledger(one_restated) + b"other_failures: {}\n",
        "ValidationWaiverRatchetSchema:",
    )
    # A duplicate key hides a second record from the YAML loader.
    duplicate = restate_ledger(one_restated).replace(
        b'      expires: "2026-12-21"\n  us/statutes/two.yaml:',
        b'      expires: "2026-12-21"\n      expires: "2099-01-01"\n  us/statutes/two.yaml:',
        1,
    )
    assert b"2099" in duplicate
    refused_restate(duplicate, "ValidationWaiverRatchetSchema:")


def test_ratchet_accepts_the_exact_activation_of_a_pending_only_entry() -> None:
    # The pending-only entry becomes active with the same record bytes,
    # beside a restated fingerprint.
    head = restate_ledger({
        **RESTATE_BASE,
        "us/statutes/one.yaml": ("a",),
        "us/statutes/four.yaml": ("5",),
    })
    result, marked, _ = run_restate_ratchet(head)
    assert result.returncode == 0, result.stderr
    assert marked
    assert (
        "1 fingerprint(s) restated, 0 active-only entr(ies) removed, "
        "1 pending-only entr(ies) activated." in result.stdout
    ), result.stdout
    # An activation alone is a restate too.
    result, marked, _ = run_restate_ratchet(
        restate_ledger({**RESTATE_BASE, "us/statutes/four.yaml": ("5",)})
    )
    assert result.returncode == 0 and marked, result.stderr


def test_ratchet_refuses_any_other_change_of_a_pending_only_entry() -> None:
    activated = {**RESTATE_BASE, "us/statutes/four.yaml": ("5",)}
    activated_text = restate_ledger(activated)
    four = activated_text.index(b"  us/statutes/four.yaml:")
    head, tail = activated_text[:four], activated_text[four:]
    message = "may change only by becoming an active entry with the same record bytes"
    # Different record bytes: fingerprint, owner, issue, expiry.
    for old, new in (
        (b"5" * 64, b"6" * 64),
        (b'"@owner"', b'"@other"'),
        (b"issues/1", b"issues/2"),
        (b'"2026-12-21"', b'"2027-12-21"'),
    ):
        refused_restate(head + tail.replace(old, new), message)
    # The pending record kept beside the active one.
    refused_restate(
        restate_ledger({**RESTATE_BASE, "us/statutes/four.yaml": ("5", "5")}), message
    )
    # A record that is not on the protected base: a new entry, and a base
    # without the pending-only entry.
    refused_restate(
        restate_ledger({**activated, "us/statutes/five.yaml": ("5",)}),
        "cannot add a waiver entry",
    )
    refused_restate(
        activated_text,
        "cannot add a waiver entry",
        base_ledger=restate_ledger(
            {key: value for key, value in RESTATE_BASE.items() if key != "us/statutes/four.yaml"}
        ),
    )
    # The approval of another path: the record moves to another entry.
    refused_restate(
        restate_ledger({
            **{key: value for key, value in RESTATE_BASE.items() if key != "us/statutes/four.yaml"},
            "us/statutes/five.yaml": ("5",),
        }),
        "cannot add a waiver entry",
    )
    # A second entry changed in the same restate: another owner on two.yaml.
    refused_restate(
        activated_text.replace(
            b'  us/statutes/two.yaml:\n    active:\n      fingerprint: "sha256:' + b"2" * 64
            + b'"\n      owner: "@owner"',
            b'  us/statutes/two.yaml:\n    active:\n      fingerprint: "sha256:' + b"2" * 64
            + b'"\n      owner: "@other"',
        ),
        "only the fingerprint of an active record may change",
    )
    # A comment line held inside the entry (shallower than the record).
    plain = restate_ledger(RESTATE_BASE)
    four_base = plain.index(b"  us/statutes/four.yaml:")
    refused_restate(
        head + tail.replace(b"    active:\n", b"    active:\n  # held\n"), message,
        base_ledger=plain[:four_base]
        + plain[four_base:].replace(b"    pending:\n", b"    pending:\n  # held\n"),
    )
    # A comment or a reordered key inside the activated entry.
    refused_restate(head + tail.replace(b"    active:\n", b"    active:  # ok\n"), message)
    refused_restate(
        head + tail.replace(
            b'      owner: "@owner"\n      issue: "https://github.com/example/rules/issues/1"\n',
            b'      issue: "https://github.com/example/rules/issues/1"\n      owner: "@owner"\n',
        ),
        message,
    )
    # An activation of an entry that also has an active record stays refused.
    refused_restate(
        restate_ledger({**RESTATE_BASE, "us/statutes/three.yaml": ("4",)}),
        "only the fingerprint of an active record may change",
    )


def test_the_ratchet_checks_the_activations_that_the_byte_check_reports() -> None:
    head = restate_ledger({**RESTATE_BASE, "us/statutes/four.yaml": ("5",)})
    summary = "Verifier restate (pinned -> main): faked."
    for output in (
        # The activated entry reported as a fingerprint restate as well.
        {"restated": ["us/statutes/four.yaml"], "activated": ["us/statutes/four.yaml"]},
        # An entry that had an active record reported as activated: refused by
        # the union of restated and activated entries.
        {"restated": [], "activated": ["us/statutes/four.yaml", "us/statutes/three.yaml"]},
    ):
        result, marked, _ = run_restate_ratchet(
            head, check_output={"switch": True, "removed": [], "summary": summary, **output},
        )
        assert result.returncode != 0 and not marked, result.stdout
        assert "the restate check and the parsed ledgers disagree" in result.stderr
    # A consumption beside an active record, reported as an activation:
    # refused by the pending-only rule.
    staged = restate_ledger({**RESTATE_BASE, "us/statutes/three.yaml": ("4",)})
    result, marked, _ = run_restate_ratchet(
        staged,
        check_output={
            "switch": True, "removed": [], "restated": [], "summary": summary,
            "activated": ["us/statutes/three.yaml"],
        },
    )
    assert result.returncode != 0 and not marked, result.stdout
    assert "the restate check and the parsed ledgers disagree" in result.stderr
    # The honest report of the same activation passes.
    result, marked, _ = run_restate_ratchet(
        head,
        check_output={
            "switch": True, "removed": [], "restated": [], "summary": summary,
            "activated": ["us/statutes/four.yaml"],
        },
    )
    assert result.returncode == 0 and marked, result.stderr


def test_an_activation_outside_a_mode_switch_is_no_restate() -> None:
    head = restate_ledger({**RESTATE_BASE, "us/statutes/four.yaml": ("5",)})
    # No switch: no restate marker, so the audit runs without
    # --verifier-restate and its ordinary consumption rule applies (the
    # audit then requires the module to fail with exactly that fingerprint
    # under the same verifier).
    for mode in (None, "main"):
        result, marked, audit_changed = run_restate_ratchet(
            head, base_mode=mode, head_mode=mode,
            changed=(LEDGER, ".axiom/toolchain.toml"),
        )
        assert result.returncode == 0, result.stderr
        assert not marked, result.stdout
        assert "Verifier restate" not in result.stdout
        assert ".axiom/workflow-toolchain.toml" not in audit_changed.splitlines()


def test_only_a_plain_pending_record_can_be_activated() -> None:
    plain = restate_ledger(RESTATE_BASE)
    activated = restate_ledger({**RESTATE_BASE, "us/statutes/four.yaml": ("5",)})
    message = "must hold exactly fingerprint, owner, issue and expires as strings"
    extra = b'      expires: "2026-12-21"\n      note: "x"\n'
    four_base = plain.index(b"  us/statutes/four.yaml:")
    four_head = activated.index(b"  us/statutes/four.yaml:")
    # An extra key, on the base and (byte-equal) on the head.
    refused_restate(
        activated[:four_head] + activated[four_head:].replace(b'      expires: "2026-12-21"\n', extra),
        message,
        base_ledger=plain[:four_base] + plain[four_base:].replace(b'      expires: "2026-12-21"\n', extra),
    )
    # A value that is not a string.
    refused_restate(
        activated[:four_head] + activated[four_head:].replace(b'"2026-12-21"', b"2026-12-21"),
        message,
        base_ledger=plain[:four_base] + plain[four_base:].replace(b'"2026-12-21"', b"2026-12-21"),
    )


def test_ratchet_refuses_a_restate_outside_a_clean_mode_switch() -> None:
    head = restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",)})
    # No mode switch: the strict ratchet applies, in both modes.
    for mode in (None, "main"):
        result, marked, _ = run_restate_ratchet(head, base_mode=mode, head_mode=mode)
        assert result.returncode != 0 and not marked
        assert "ValidationWaiverRatchetGrowth" in result.stderr, result.stderr
    # A module, a manifest or a document beside the switch.
    for path in ("us/statutes/one.yaml", ".axiom/encoding-manifests/us/statutes/one.json", "README.md"):
        refused_restate(head, "must be configuration-only", changed=(*RESTATE_CHANGED, path))
    # Another toolchain key (a corpus release pin) beside the digest.
    import hashlib
    release = (
        "[toolchain]\n"
        'axiom_corpus_release = "another"\n'
        f'axiom_corpus_release_content_sha256 = "{"d" * 64}"\n'
        f'validation_waiver_set_sha256 = "{hashlib.sha256(head).hexdigest()}"\n'
    ).encode()
    result, marked, _ = run_restate_ratchet(head, head_toolchain=release)
    assert result.returncode != 0 and not marked, result.stdout
    # A revert that also changes the encoder commit.
    refused_restate(
        head, "only with axiom_encode_ref unchanged",
        base_mode="main", head_mode=None, head_ref="9" * 40,
    )
    # A bootstrap or rewound comparison base.
    refused_restate(head, "rewound comparison base", eligible="false")
    # An invalid mode never selects the restate rule.
    refused_restate(head, "encoder_verifier must be pinned or main", head_mode="tip")
    # A switch with an unchanged ledger does not use the rule at all.
    result, marked, _ = run_restate_ratchet(
        restate_ledger(RESTATE_BASE), changed=(".axiom/workflow-toolchain.toml",),
    )
    assert result.returncode == 0 and not marked, result.stderr


def test_ratchet_restate_moves_no_other_pin() -> None:
    head = restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",)})
    engine = 'axiom_rules_engine_ref = "{}"\n'
    # An engine or corpus pin that moves with the switch could change the
    # failures by itself.
    for key in ("axiom_rules_engine_ref", "axiom_corpus_ref", "rulespec_us_ref", "axiom_compose_ref"):
        refused_restate(
            head, f"a verifier restate cannot change other pins: {key}",
            base_extra=f'{key} = "{"3" * 40}"\n', head_extra=f'{key} = "{"4" * 40}"\n',
        )
        refused_restate(
            head, f"a verifier restate cannot change other pins: {key}",
            head_extra=f'{key} = "{"4" * 40}"\n',
        )
    # Unchanged pins, the hold and the producer floor are not a refusal on
    # a switch to main.
    result, marked, _ = run_restate_ratchet(
        head, base_extra=engine.format("3" * 40),
        head_extra=engine.format("3" * 40) + f'encoder_verifier_hold = "{"7" * 40}"\n',
        head_ref="9" * 40,
    )
    assert result.returncode == 0 and marked, result.stderr
    # A revert keeps every pin, and needs an exact encoder commit.
    refused_restate(
        head, "a verifier restate cannot change other pins: axiom_rules_engine_ref",
        base_mode="main", head_mode=None,
        base_extra=engine.format("3" * 40), head_extra=engine.format("4" * 40),
    )
    refused_restate(
        head, "needs an exact axiom_encode_ref",
        base_mode="main", head_mode=None, base_ref="main", head_ref="main",
    )
    # The admission step applies the same rule.
    refused = "dependency pin changes require a configuration-only change"
    for key in ("axiom_rules_engine_ref", "axiom_corpus_ref"):
        result, _ = run_restate_admission(
            base_mode=None, head_mode="main", pin_changes={key: "4" * 40},
        )
        assert result.returncode != 0 and refused in result.stdout + result.stderr, key


def test_ratchet_restate_reads_the_ledger_layouts_in_use() -> None:
    # The rulespec-us form: a comment on the header line, comment lines in
    # and between entries, a blank line, and no newline at the end.
    def layout(one: str, two: bool = True, pending: str = "4") -> bytes:
        record = (
            '      fingerprint: "sha256:{}"  # reviewed\n'
            '      owner: "@owner"\n'
            '      issue: "https://github.com/example/rules/issues/1"\n'
            '      expires: "2026-12-21"\n'
        )
        return (
            "# reviewed waivers\n"
            "validate_failures:  # https://github.com/example/rules/issues/396\n"
            "  us/statutes/one.yaml:\n"
            "    # staged with the first batch\n"
            "    active:\n" + record.format(one * 64)
            + "\n"
            "  # second batch\n"
            + (
                "  us/statutes/two.yaml:\n    active:\n" + record.format("2" * 64)
                if two else ""
            )
            + "# a column-0 comment\n"
            "  us/statutes/three.yaml:\n"
            "    active:\n" + record.format("3" * 64)
            + "\n"
            "    # the renewal\n"
            "    pending:\n" + record.format(pending * 64)
            + "# trailing comment"
        ).encode()

    base_ledger = layout("1")
    result, marked, _ = run_restate_ratchet(layout("a"), base_ledger=base_ledger)
    assert result.returncode == 0 and marked, result.stderr
    result, marked, _ = run_restate_ratchet(layout("a", two=False), base_ledger=base_ledger)
    assert result.returncode == 0 and marked, result.stderr
    assert "1 fingerprint(s) restated, 1 active-only" in result.stdout
    # The pending record after the blank line belongs to its entry: it
    # cannot change, and its entry cannot be removed.
    refused_restate(
        layout("a", pending="9"), "only the fingerprint of an active record may change",
        base_ledger=base_ledger,
    )
    without_three = layout("a").split(b"  us/statutes/three.yaml:")[0] + b"# trailing comment"
    refused_restate(
        without_three, "only an entry with an active record and no pending record",
        base_ledger=base_ledger,
    )
    # A changed or dropped comment, and a changed trailing comment.
    for old, new in (
        (b"  # second batch\n", b""),
        (b"    # staged with the first batch\n", b"    # other\n"),
        (b"# reviewed\n      owner", b"# seen\n      owner"),
        (b"issues/396", b"issues/397"),
        (b"# trailing comment", b"# changed trailing comment"),
    ):
        changed = layout("a").replace(old, new, 1)
        assert changed != layout("a")
        refused_restate(changed, "ValidationWaiverVerifierRestate", base_ledger=base_ledger)
    # CRLF line ends and a flow-style mapping are refused, not misread.
    crlf = base_ledger.replace(b"\n", b"\r\n")
    refused_restate(
        crlf.replace(b"1" * 64, b"a" * 64), "ValidationWaiverVerifierRestate",
        base_ledger=crlf,
    )
    flow = (
        b"validate_failures: {us/statutes/one.yaml: {active: {fingerprint: 'sha256:"
        + b"%s', owner: '@o', issue: 'https://github.com/example/rules/issues/1', "
        b"expires: '2026-12-21'}}}\n"
    )
    refused_restate(
        flow % (b"a" * 64), "layout does not allow a mechanical restate",
        base_ledger=flow % (b"1" * 64),
    )


def test_repeated_switches_never_grow_the_ledger() -> None:
    # pinned -> main -> pinned -> main: each step starts from the last
    # accepted ledger, and no step can add a record or change its terms.
    ledgers = [restate_ledger(RESTATE_BASE)]
    for marker, (base_mode, head_mode) in zip("abc", ((None, "main"), ("main", None), (None, "main"))):
        head = restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": (marker,)})
        result, marked, _ = run_restate_ratchet(
            head, base_ledger=ledgers[-1], base_mode=base_mode, head_mode=head_mode,
        )
        assert result.returncode == 0 and marked, result.stderr
        refused_restate(
            restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": (marker,), "us/statutes/new.yaml": ("9",)}),
            "cannot add a waiver entry",
            base_ledger=ledgers[-1], base_mode=base_mode, head_mode=head_mode,
        )
        ledgers.append(head)
    # An entry removed by one switch does not come back with a revert.
    removed = restate_ledger({key: value for key, value in RESTATE_BASE.items() if key != "us/statutes/two.yaml"})
    refused_restate(
        restate_ledger(RESTATE_BASE), "cannot add a waiver entry",
        base_ledger=removed, base_mode="main", head_mode=None,
    )


def test_ratchet_without_the_protected_base_table_name_stays_strict() -> None:
    # Older callers of the ratchet source pass no environment: no restate.
    head = restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",)})
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        import hashlib
        files = {
            "base.yaml": restate_ledger(RESTATE_BASE), "head.yaml": head,
        }
        for name, raw in files.items():
            (root / name).write_bytes(raw)
            (root / name.replace("yaml", "toml")).write_text(
                "[toolchain]\n"
                f'validation_waiver_set_sha256 = "{hashlib.sha256(raw).hexdigest()}"\n'
            )
        (root / "changed.txt").write_text("".join(f"{path}\n" for path in RESTATE_CHANGED))
        environment_ = {
            key: value for key, value in os.environ.items()
            if key not in ("BASE_WORKFLOW_TOOLCHAIN", "VERIFIER_RESTATE_MARKER")
        }
        result = subprocess.run(
            [sys.executable, "-I", "-c", base.waiver_ratchet_source(),
             *(str(root / name) for name in (
                 "base.yaml", "head.yaml", "base.toml", "head.toml", "changed.txt", "audit.txt"))],
            env=environment_, capture_output=True, text=True,
        )
        assert result.returncode != 0
        assert "ValidationWaiverRatchetGrowth" in result.stderr, result.stderr


def test_ratchet_restate_needs_a_plain_active_fingerprint() -> None:
    # A protected-base ledger whose text and parsed form differ gets no restate.
    record = (
        '      owner: "@owner"\n'
        '      issue: "https://github.com/example/rules/issues/1"\n'
        '      expires: "2026-12-21"\n'
    )

    def ledger(active: str, pending: str = "", owner: str = "") -> bytes:
        return (
            "validate_failures:\n  us/statutes/one.yaml:\n    active:\n"
            + active + (owner or record)
            + (f"    pending:\n{pending}{record}" if pending else "")
        ).encode()

    def line(marker: str, anchor: str = "") -> str:
        return f'      fingerprint: {anchor}"sha256:{marker * 64}"\n'

    cases = {
        # An alias would restate the pending record with the active one.
        "alias": (
            ledger(line("1", "&f "), "      fingerprint: *f\n"),
            ledger(line("a", "&f "), "      fingerprint: *f\n"),
        ),
        # A fingerprint-like line inside a multi-line owner is not a fingerprint.
        "scalar": tuple(
            ledger(
                line("1"),
                owner='      owner: "@owner\n' + line(marker).rstrip("\n").replace('"', "")
                + '"\n' + record.split("\n", 1)[1],
            )
            for marker in ("2", "a")
        ),
        # Duplicate keys: the parser keeps the last one.
        "duplicate": (ledger(line("1") + line("2")), ledger(line("1") + line("a"))),
        "duplicate-first": (ledger(line("1") + line("2")), ledger(line("a") + line("2"))),
    }
    for name, (base_ledger, head_ledger) in cases.items():
        result, marked, _ = run_restate_ratchet(head_ledger, base_ledger=base_ledger)
        assert result.returncode != 0 and not marked, (name, result.stdout, result.stderr)
    # The plain form of the same ledger is a restate.
    result, marked, _ = run_restate_ratchet(ledger(line("a")), base_ledger=ledger(line("1")))
    assert result.returncode == 0 and marked, result.stderr


def test_ratchet_restate_refuses_a_second_table() -> None:
    refused_restate(
        restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",)}),
        "may hold only the workflow_toolchain table",
        head_extra='\n[other]\naxiom_corpus_ref = "' + "9" * 40 + '"\n',
    )


def test_the_audit_probe_fails_closed_without_the_restate_flag() -> None:
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    run = next(step for step in steps if step.get("name") == "Enforce validation waiver ratchet")["run"]
    probe = run[run.index("restate_args=()\n"):]
    probe = probe[:probe.index("partition_args=()")]
    assert "${{" not in probe
    commit = "6" * 40
    for marker, name in (
        (None, "--verifier-restate"), ("restate\n", "--verifier-restate"),
        ("hold\n", "--verifier-hold-restate"),
        # A marker that names no kind selects no audit.
        ("", "--verifier-restate"), ("other\n", "--verifier-restate"),
        ("hold restate\n", "--verifier-hold-restate"),
    ):
        other = {"--verifier-restate": "--verifier-hold-restate"}.get(name, "--verifier-restate")
        for help_text, flag in (
            (f"  {name}  restate\n", True),
            (f"  --scope SCOPE\n  {name}d\n  {other}\n", False),
        ):
            with tempfile.TemporaryDirectory(prefix="restate-probe-") as directory:
                root = Path(directory)
                (root / "help.txt").write_text(help_text)
                if marker is not None:
                    (root / "waiver-verifier-restate").write_text(marker)
                result = subprocess.run(
                    ["bash", "-c", 'audit_help="$RUNNER_TEMP/help.txt"\n' + probe
                     + '\necho "args=${restate_args[*]-}"'],
                    env={
                        "PATH": os.environ["PATH"], "RUNNER_TEMP": str(root),
                        "AUDIT_VERIFIER_REF": commit,
                    },
                    capture_output=True, text=True,
                )
            known = marker in ("restate\n", "hold\n")
            if marker is not None and not (flag and known):
                assert result.returncode == 1, result.stdout
                assert "ValidationWaiverVerifierRestate" in result.stderr
                assert "args=" not in result.stdout
            else:
                assert result.returncode == 0, result.stderr
                expected = name if marker else ""
                if marker == "hold\n":
                    expected += f" --verifier-commit {commit}"
                assert result.stdout.strip() == f"args={expected}", result.stdout


def test_the_audit_gets_the_restate_flag_only_from_the_ratchet_marker() -> None:
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    run = next(step for step in steps if step.get("name") == "Enforce validation waiver ratchet")["run"]
    before, after = run.split("# waiver-ratchet-python-end\n", 1)
    # The marker is cleared before the ratchet and only the ratchet writes it.
    assert 'rm -f "$base_workflow_toolchain" "$verifier_restate_marker"' in before
    assert before.index('rm -f "$base_workflow_toolchain"') < before.index("# waiver-ratchet-python-start")
    assert run.count("VERIFIER_RESTATE_MARKER") == 2  # export, and the one write
    assert 'if [ -e "$RUNNER_TEMP/waiver-verifier-restate" ]; then' in after
    assert 'verifier_restate_marker="$RUNNER_TEMP/waiver-verifier-restate"' in before
    # A verifier without the flag fails; there is no fallback audit.
    probe = after[after.index('if [ -e "$RUNNER_TEMP/waiver-verifier-restate" ]'):]
    probe = probe[:probe.index("partition_args=()")]
    assert "--verifier-restate" in probe and "exit 1" in probe
    assert 'restate_args=("$restate_flag")' in probe
    assert '"${restate_args[@]}"' in after
    # The mode comes from the comparison base, as the ledger does.
    assert 'git show "$comparison_base:.axiom/workflow-toolchain.toml" > "$base_workflow_toolchain"' in before


# --- a move of the held main verifier (axiom-encode verifier-hold-restate) ---

HOLDS = ("6" * 40, "7" * 40)


def hold_line(commit: str) -> str:
    return f'encoder_verifier_hold = "{commit}"\n'


def hold_record(
    restates: dict[str, tuple[str, str]], *, holds: tuple[str, str] = HOLDS, **change
) -> str:
    """restates: path -> (base marker, head marker) of its fingerprints."""
    return json.dumps({
        "schema": "axiom-encode/verifier-hold-restate/v1",
        "modules": [
            {"path": path, **{
                side: {"verifier": hold, "fingerprint": f"sha256:{marker * 64}"}
                for side, hold, marker in zip(("base", "head"), holds, markers)
            }}
            for path, markers in restates.items()
        ],
        **change,
    })


ONE = {"us/statutes/one.yaml": ("1", "a")}


def hold_options(record: str | None, **options) -> dict:
    return {
        "base_mode": "main", "head_mode": "main", "record": record,
        "base_extra": hold_line(HOLDS[0]), "head_extra": hold_line(HOLDS[1]),
        "changed": (*RESTATE_CHANGED, HOLD_RECORD), **options,
    }


def test_ratchet_accepts_exactly_the_recorded_restates_of_a_hold_move() -> None:
    head = restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",)})
    result, marked, audit_changed = run_restate_ratchet(head, **hold_options(hold_record(ONE)))
    assert result.returncode == 0 and marked, result.stderr
    assert f"Verifier restate (hold {HOLDS[0]} -> {HOLDS[1]}): 1 fingerprint(s)" in result.stdout
    # The audit sees the record, which --verifier-hold-restate requires.
    assert {HOLD_RECORD, ".axiom/workflow-toolchain.toml"} <= set(audit_changed.splitlines())
    # Two records, one of them beside an untouched pending record, and the
    # caller pin in the same change.
    head = restate_ledger({
        **RESTATE_BASE, "us/statutes/one.yaml": ("a",), "us/statutes/three.yaml": ("b", "4"),
    })
    result, marked, _ = run_restate_ratchet(head, **hold_options(
        hold_record({**ONE, "us/statutes/three.yaml": ("3", "b")}),
        changed=(*RESTATE_CHANGED, HOLD_RECORD, ".github/workflows/repository-checks.yml"),
    ))
    assert result.returncode == 0 and marked, result.stderr


def test_ratchet_refuses_a_ledger_that_the_hold_record_does_not_state() -> None:
    head = restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",)})
    unequal = f"the ledger change is not exactly the restates of {HOLD_RECORD}"
    two = {**ONE, "us/statutes/two.yaml": ("2", "b")}
    for name, ledger_bytes, record in (
        ("extra record", head, hold_record(two)),
        ("missing record", restate_ledger({
            **RESTATE_BASE, "us/statutes/one.yaml": ("a",), "us/statutes/two.yaml": ("b",),
        }), hold_record(ONE)),
        ("another new fingerprint", head, hold_record({"us/statutes/one.yaml": ("1", "b")})),
        ("another old fingerprint", head, hold_record({"us/statutes/one.yaml": ("2", "a")})),
        ("a removed entry", restate_ledger({
            "us/statutes/one.yaml": ("a",), "us/statutes/three.yaml": ("3", "4"),
            "us/statutes/four.yaml": ("", "5"),
        }), hold_record(ONE)),
        ("an activated entry", restate_ledger({
            **RESTATE_BASE, "us/statutes/one.yaml": ("a",), "us/statutes/four.yaml": ("5",),
        }), hold_record(ONE)),
    ):
        try:
            refused_restate(ledger_bytes, unequal, **hold_options(record))
        except AssertionError as error:
            raise AssertionError(name) from error
    # A mechanical edit of anything else stays refused.
    refused_restate(
        restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",), "us/statutes/new.yaml": ("9",)}),
        "cannot add a waiver entry", **hold_options(hold_record(ONE)),
    )


def test_ratchet_refuses_an_unusable_hold_record() -> None:
    head = restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",)})
    twice = json.loads(hold_record(ONE))
    twice["modules"] *= 2
    for record, expected in (
        ("{", "is invalid"),
        ("[]", "is invalid"),
        (json.dumps({"schema": "axiom-encode/verifier-hold-restate/v1"}), "is invalid"),
        (hold_record(ONE, schema="v0"), "has an unknown schema"),
        (hold_record(ONE, holds=("5" * 40, HOLDS[1])), "names other verifier commits"),
        (hold_record(ONE, holds=(HOLDS[0], "5" * 40)), "names other verifier commits"),
        (json.dumps(twice), "twice"),
    ):
        refused_restate(head, expected, **hold_options(record))
    refused_restate(
        head, "must be a regular file", **hold_options(hold_record(ONE), record_link=True),
    )
    # Named as changed (deleted), but absent.
    refused_restate(head, "is invalid", **hold_options(None))


def test_ratchet_hold_restate_moves_only_the_hold() -> None:
    head = restate_ledger({**RESTATE_BASE, "us/statutes/one.yaml": ("a",)})
    record = hold_record(ONE)
    # Without the record, a hold move keeps the strict ratchet.
    result, marked, _ = run_restate_ratchet(
        head, **hold_options(None, changed=RESTATE_CHANGED),
    )
    assert result.returncode != 0 and not marked
    assert "ValidationWaiverRatchetGrowth" in result.stderr, result.stderr
    # The hold must move, from one exact commit to another.
    for base_hold, head_hold in (
        (hold_line(HOLDS[0]), hold_line(HOLDS[0])), ("", hold_line(HOLDS[1])),
        (hold_line(HOLDS[0]), ""), (hold_line("main"), hold_line(HOLDS[1])),
    ):
        refused_restate(
            head, "needs a move of encoder_verifier_hold",
            **hold_options(record, base_extra=base_hold, head_extra=head_hold),
        )
    # No other pin moves, the producer floor included.
    refused_restate(
        head, "cannot change other pins: axiom_encode_ref", **hold_options(record, head_ref="9" * 40),
    )
    refused_restate(head, "cannot change other pins: axiom_rules_engine_ref", **hold_options(
        record, head_extra=hold_line(HOLDS[1]) + f'axiom_rules_engine_ref = "{"4" * 40}"\n',
    ))
    # No module, manifest or document beside it, and no rewound base.
    for path in ("us/statutes/one.yaml", ".axiom/encoding-manifests/us/statutes/one.json", "README.md"):
        refused_restate(head, "must be configuration-only", **hold_options(
            record, changed=(*RESTATE_CHANGED, HOLD_RECORD, path),
        ))
    refused_restate(head, "rewound comparison base", **hold_options(record, eligible="false"))
    # A mode switch never carries a hold record.
    refused_restate(head, "must be configuration-only", **hold_options(record, base_mode=None))


def test_a_restate_is_eligible_by_commit_not_by_spelling() -> None:
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    run = next(step for step in steps if step.get("name") == "Enforce validation waiver ratchet")["run"]
    block = run[run.index('restate_base_commit="$(git rev-parse'):]
    block = block[:block.index("# migration-receipt-inputs-start")]
    assert "${{" not in block
    with tempfile.TemporaryDirectory(prefix="restate-eligible-") as directory:
        root = Path(directory)
        base.git(root, "init", "-q")
        base.git(root, "config", "user.name", "t")
        base.git(root, "config", "user.email", "t@example.org")
        commits = []
        for name in "abc":
            (root / "file").write_text(name)
            commits.append(base.commit(root, name))
        for comparison, named, bootstrap, eligible in (
            (commits[1], commits[1], "", "true"),
            # A scheduled run names the base HEAD~1.
            (commits[1], "HEAD~1", "", "true"),
            # A rewound base, a bootstrap, and a base that is no commit.
            (commits[0], "HEAD~1", "", "false"),
            (commits[0], commits[1], "", "false"),
            (commits[1], commits[1], "f" * 64, "false"),
            ("missing", "missing", "", "false"),
        ):
            result = subprocess.run(
                ["bash", "-c", 'set -euo pipefail\ncomparison_base="$1" base_ref="$2"\n' + block
                 + '\necho "$VERIFIER_RESTATE_ELIGIBLE"', "-", comparison, named],
                cwd=root, env={"PATH": os.environ["PATH"], "BOOTSTRAP_SHA256": bootstrap},
                capture_output=True, text=True,
            )
            assert result.returncode == 0, result.stderr
            assert result.stdout.strip() == eligible, (comparison, named, bootstrap)


def test_admission_lets_a_hold_move_carry_the_ledger_with_its_record() -> None:
    move = {"encoder_verifier_hold": HOLDS[1]}
    record = {HOLD_RECORD: hold_record(ONE)}
    result, bound = run_restate_admission(
        base_mode="main", head_mode="main", pin_changes=move, extra=record,
    )
    assert result.returncode == 0, result.stdout + result.stderr
    assert (bound["encoder_verifier_hold"], bound["dependency_pins_changed"]) == (HOLDS[1], "true")
    refused = "dependency pin changes require a configuration-only change"
    for name, options in {
        "no record": {"pin_changes": move},
        "no hold move": {"pin_changes": {"shared_workflow_ref": "4" * 40}, "extra": record},
        "a module": {"pin_changes": move, "extra": {**record, "us/statutes/item.yaml": "x\n"}},
        "a mode switch": {"pin_changes": move, "extra": record, "base_mode": None},
        **{
            key: {"pin_changes": {**move, key: "4" * 40}, "extra": record}
            for key in ("axiom_encode_ref", "axiom_rules_engine_ref", "axiom_corpus_ref")
        },
    }.items():
        result, _ = run_restate_admission(**{"base_mode": "main", "head_mode": "main", **options})
        assert result.returncode != 0 and refused in result.stdout + result.stderr, name


def main() -> None:
    for name, function in sorted(globals().items()):
        if name.startswith("test_") and callable(function):
            function()
            print(f"{name}: ok")


if __name__ == "__main__":
    main()

"""Tests of the carry base-release placement staged by validate-rulespec.yml."""

from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / ".github/workflows/validate-rulespec.yml"
STEP = "Stage the carry base-release placement"


def steps() -> list[dict]:
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]


def staged_script(root: Path) -> Path:
    found = steps()
    names = [step.get("name") for step in found]
    at = names.index(STEP)
    assert names[at + 1] == "Reject manual RuleSpec changes"
    assert "${{" not in found[at]["run"]
    root.mkdir(parents=True, exist_ok=True)
    subprocess.run(
        ["bash", "-c", found[at]["run"]], env={**os.environ, "RUNNER_TEMP": str(root)}, check=True
    )
    return root / "carry-base-release-placement.py"


def digest(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def release_object(name: str, files: dict[str, bytes]) -> tuple[bytes, str]:
    content = {
        "artifacts": [
            {"artifact_class": "provisions", "path": path, "sha256": digest(data)}
            for path, data in files.items()
        ]
        + [{"artifact_class": "sources", "path": "data/corpus/sources/x", "sha256": "0" * 64}],
        "git": {"commit": "1" * 40},
    }
    sha = digest(json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())
    raw = json.dumps({"release": name, "content_sha256": sha, "content": content}).encode()
    return raw, sha


def rules(root: Path, name: str, sha: str, switch: str | None) -> Path:
    (root / ".axiom").mkdir(parents=True, exist_ok=True)
    (root / ".axiom/toolchain.toml").write_text(
        f'[toolchain]\naxiom_corpus_release = "{name}"\naxiom_corpus_release_content_sha256 = "{sha}"\n'
    )
    table = "[workflow_toolchain]\naxiom_corpus_ref = \"" + "2" * 40 + "\"\n"
    if switch is not None:
        table += f'corpus_attestation_carry = "{switch}"\n'
    (root / ".axiom/workflow-toolchain.toml").write_text(table)
    return root


A_FILES = {
    "data/corpus/provisions/us/regulation/a-only.jsonl": b'{"row": "a"}\n',
    "data/corpus/provisions/us/statute/shared.jsonl": b'{"row": "shared"}\n',
}


class Placement(unittest.TestCase):
    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.script = staged_script(self.root / "runner")
        self.a_raw, self.a_sha = release_object("release-a", A_FILES)
        self.base_corpus = self.root / "base-corpus"
        self.head_corpus = self.root / "head-corpus"
        obj = self.base_corpus / f"releases/release-a/{self.a_sha}.json"
        obj.parent.mkdir(parents=True)
        obj.write_bytes(self.a_raw)
        for path, data in A_FILES.items():
            target = self.base_corpus / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        shared = self.head_corpus / "data/corpus/provisions/us/statute/shared.jsonl"
        shared.parent.mkdir(parents=True)
        shared.write_bytes(A_FILES["data/corpus/provisions/us/statute/shared.jsonl"])
        (self.head_corpus / "releases/release-b").mkdir(parents=True)
        self.record = self.root / "record.json"

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def run_script(self, *args: str) -> subprocess.CompletedProcess[str]:
        return subprocess.run(
            [sys.executable, "-I", str(self.script), *args], capture_output=True, text=True
        )

    def place(self, switch: str | None = "verified-carry", head_release=("release-b", "b" * 64)):
        base = rules(self.root / "base-rules", "release-a", self.a_sha, switch)
        head = rules(self.root / "head-rules", *head_release, switch)
        return self.run_script(
            "place", str(base), str(head), str(self.base_corpus), str(self.head_corpus), str(self.record)
        )

    def head_files(self) -> set[str]:
        return {
            str(path.relative_to(self.head_corpus))
            for path in self.head_corpus.rglob("*")
            if path.is_file()
        }

    def test_places_object_and_a_only_files_then_removes_exactly_them(self) -> None:
        before = self.head_files()
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.head_files() - before,
            {f"releases/release-a/{self.a_sha}.json", "data/corpus/provisions/us/regulation/a-only.jsonl"},
        )
        self.assertEqual(
            (self.head_corpus / f"releases/release-a/{self.a_sha}.json").read_bytes(), self.a_raw
        )
        self.assertTrue(Path(str(self.record) + ".placed").is_file())
        result = self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.head_files(), before)
        self.assertFalse((self.head_corpus / "releases/release-a").exists())
        self.assertFalse((self.head_corpus / "data/corpus/provisions/us/regulation").exists())
        self.assertTrue((self.head_corpus / "data/corpus/provisions/us/statute/shared.jsonl").is_file())

    def test_switch_off_places_nothing(self) -> None:
        for switch in (None, "off", "Verified-Carry"):
            with self.subTest(switch=switch):
                before = self.head_files()
                result = self.place(switch=switch)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("does not turn the carry on", result.stdout)
                self.assertFalse(Path(str(self.record) + ".placed").exists())
                self.assertEqual(self.head_files(), before)

    def test_switch_is_read_from_the_protected_base_only(self) -> None:
        base = rules(self.root / "base-rules", "release-a", self.a_sha, None)
        head = rules(self.root / "head-rules", "release-b", "b" * 64, "verified-carry")
        before = self.head_files()
        result = self.run_script(
            "place", str(base), str(head), str(self.base_corpus), str(self.head_corpus), str(self.record)
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.head_files(), before)

    def test_unmoved_pin_places_nothing(self) -> None:
        before = self.head_files()
        result = self.place(head_release=("release-a", self.a_sha))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("does not move the corpus pin", result.stdout)
        self.assertEqual(self.head_files(), before)

    def test_never_overwrites_other_bytes(self) -> None:
        clash = self.head_corpus / "data/corpus/provisions/us/regulation/a-only.jsonl"
        clash.parent.mkdir(parents=True)
        clash.write_bytes(b"other bytes\n")
        result = self.place()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exists in the head corpus with other bytes", result.stderr)
        self.assertEqual(clash.read_bytes(), b"other bytes\n")

    def test_refuses_base_file_that_does_not_match_release_a(self) -> None:
        (self.base_corpus / "data/corpus/provisions/us/regulation/a-only.jsonl").write_bytes(b"tampered\n")
        result = self.place()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match release release-a", result.stderr)
        self.assertFalse((self.head_corpus / "data/corpus/provisions/us/regulation/a-only.jsonl").exists())

    def test_refuses_release_object_that_does_not_hash_to_the_pin(self) -> None:
        obj = self.base_corpus / f"releases/release-a/{self.a_sha}.json"
        data = json.loads(obj.read_bytes())
        data["content"]["git"]["commit"] = "3" * 40
        obj.write_text(json.dumps(data))
        result = self.place()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match the base pin", result.stderr)

    def test_refuses_symlinks_and_escaping_paths(self) -> None:
        target = self.head_corpus / "data/corpus/provisions/us/regulation"
        target.parent.mkdir(parents=True, exist_ok=True)
        (self.root / "elsewhere").mkdir()
        target.symlink_to(self.root / "elsewhere")
        result = self.place()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlink", result.stderr)
        self.assertEqual(list((self.root / "elsewhere").iterdir()), [])

    def test_refuses_artifact_path_outside_provisions(self) -> None:
        files = {"data/corpus/provisions/../../../evil.jsonl": b"x\n"}
        raw, sha = release_object("release-a", files)
        obj = self.base_corpus / f"releases/release-a/{sha}.json"
        obj.write_bytes(raw)
        self.a_sha = sha
        result = self.place()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("invalid artifact path", result.stderr)

    def test_missing_base_artifact_is_skipped_not_invented(self) -> None:
        (self.base_corpus / "data/corpus/provisions/us/regulation/a-only.jsonl").unlink()
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 base artifact(s) not available", result.stdout)
        self.assertFalse((self.head_corpus / "data/corpus/provisions/us/regulation/a-only.jsonl").exists())

    def test_refuses_provisions_artifact_outside_the_provisions_tree(self) -> None:
        files = {"data/corpus/sources/us/regulation/a-only.jsonl": b"x\n"}
        raw, sha = release_object("release-a", files)
        (self.base_corpus / f"releases/release-a/{sha}.json").write_bytes(raw)
        target = self.base_corpus / "data/corpus/sources/us/regulation/a-only.jsonl"
        target.parent.mkdir(parents=True)
        target.write_bytes(b"x\n")
        self.a_sha = sha
        result = self.place()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("provisions artifact outside", result.stderr)

    def test_refuses_existing_file_reached_through_a_symlink(self) -> None:
        elsewhere = self.root / "elsewhere"
        elsewhere.mkdir()
        (elsewhere / "a-only.jsonl").write_bytes(A_FILES["data/corpus/provisions/us/regulation/a-only.jsonl"])
        link = self.head_corpus / "data/corpus/provisions/us/regulation"
        link.symlink_to(elsewhere)
        result = self.place()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("symlink", result.stderr)

    def test_refuses_release_object_naming_another_release(self) -> None:
        obj = self.base_corpus / f"releases/release-a/{self.a_sha}.json"
        data = json.loads(obj.read_bytes())
        data["release"] = "release-other"
        obj.write_text(json.dumps(data))
        result = self.place()
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("does not match the base pin", result.stderr)

    def test_remove_refuses_a_file_changed_after_placement(self) -> None:
        self.assertEqual(self.place().returncode, 0)
        placed = self.head_corpus / "data/corpus/provisions/us/regulation/a-only.jsonl"
        placed.write_bytes(b"changed\n")
        result = self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("changed after placement", result.stderr)


class Wiring(unittest.TestCase):
    def test_reject_step_places_before_and_removes_after_the_head_guard(self) -> None:
        found = {step.get("name"): step for step in steps()}
        run = found["Reject manual RuleSpec changes"]["run"]
        place = run.index("carry-base-release-placement.py\" place")
        head = run.index('run_generated_guard /opt/axiom-verification "$GITHUB_WORKSPACE" "$AXIOM_DEPENDENCY_ROOT" "$GITHUB_SHA" --all --json', place)
        removal = run.index("carry-base-release-placement.py\" remove")
        self.assertLess(place, head)
        self.assertLess(head, removal)
        # The head guard's failure must not skip the removal.
        self.assertIn("> \"$RUNNER_TEMP/generated-guard-head.json\" || head_status=$?", run[head:removal])
        # Each change of the head corpus is followed by an integrity refresh.
        for start in (place, removal):
            tail = run[start:start + 600]
            self.assertIn("check.py refresh-corpus", tail)
        self.assertEqual(
            found[STEP]["if"], found["Reject manual RuleSpec changes"]["if"]
        )


    def test_floor_only_change_never_places(self) -> None:
        found = {step.get("name"): step for step in steps()}
        run = found["Reject manual RuleSpec changes"]["run"]
        place = run.index("carry-base-release-placement.py\" place")
        guard = run.rindex('if [ "${ENCODER_FLOOR_ONLY:-false}" != "true" ]; then', 0, place)
        self.assertNotIn("\n          fi\n", run[guard:place])
        script = run[run.index("# carry-base-release-placement-start"):run.index("# carry-base-release-placement-end")]
        for floor_only, placed in (("true", False), ("false", True), ("", True)):
            probe = "python() { echo PLACED; }\nsudo() { :; }\n" + script
            result = subprocess.run(
                ["bash", "-c", "set -euo pipefail\n" + probe],
                env={**os.environ, "ENCODER_FLOOR_ONLY": floor_only, "RUNNER_TEMP": "/nonexistent", "BASE_RULESPEC_ROOT": "b", "GITHUB_WORKSPACE": "h", "BASE_DEPENDENCY_ROOT": "bd", "AXIOM_DEPENDENCY_ROOT": "hd"},
                capture_output=True, text=True,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual("PLACED" in result.stdout, placed, floor_only)


    def test_removal_runs_when_a_record_exists_and_skips_without_one(self) -> None:
        found = {step.get("name"): step for step in steps()}
        run = found["Reject manual RuleSpec changes"]["run"]
        script = run[run.index("# carry-base-release-removal-start"):run.index("# carry-base-release-removal-end")]
        with tempfile.TemporaryDirectory() as tmp:
            record = Path(tmp) / "record.json"
            flag = Path(str(record) + ".placed")
            for exists in (True, False):
                if exists:
                    record.write_text("{}")
                    flag.write_text("")
                elif flag.exists():
                    flag.unlink()
                probe = "python() { echo REMOVED; }\nsudo() { :; }\n" + f'carry_record="{record}"\n' + script
                result = subprocess.run(
                    ["bash", "-c", "set -euo pipefail\n" + probe],
                    env={**os.environ, "RUNNER_TEMP": tmp, "AXIOM_DEPENDENCY_ROOT": "hd"},
                    capture_output=True, text=True,
                )
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual("REMOVED" in result.stdout, exists)


if __name__ == "__main__":
    unittest.main()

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


def earlier_object(name: str, marker: str = "x", files: dict[str, bytes] | None = None,
                   artifacts: list | None = None) -> tuple[bytes, str]:
    rows = [
        {"artifact_class": "provisions", "path": path, "sha256": digest(data)}
        for path, data in (files or {}).items()
    ] + [{"artifact_class": "sources", "path": "data/corpus/sources/y", "sha256": "0" * 64}]
    content = {"artifacts": rows if artifacts is None else artifacts, "git": {"commit": "3" * 40}, "marker": marker}
    sha = digest(json.dumps(content, sort_keys=True, separators=(",", ":"), ensure_ascii=True).encode())
    return json.dumps({"release": name, "content_sha256": sha, "content": content}).encode(), sha


class EarlierReleaseObjects(Placement):
    """Earlier release objects of the base audit's inventory are placed too."""

    def add(self, name: str, raw: bytes, sha: str, *, listed: bool = True, file_sha: str | None = None) -> str:
        path = self.base_corpus / f"releases/{name}/{sha}.json"
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(raw)
        if listed:
            self.listed = [*getattr(self, "listed", []), {
                "release": name, "content_sha256": sha, "file_sha256": file_sha or digest(raw)}]
            self.write_inventory(self.listed)
        return f"releases/{name}/{sha}.json"

    def write_inventory(self, objects, schema="validate-rulespec/carry-earlier-releases/v1") -> None:
        (self.base_corpus / "releases/carry-earlier-releases.json").write_text(
            json.dumps({"schema": schema, "objects": objects})
        )

    def release_paths(self) -> set[str]:
        placed = json.loads(self.record.read_text())["placed"]
        return {item["path"] for item in placed if item["path"].startswith("releases/")}

    def test_an_inventory_object_is_placed_recorded_and_removed(self) -> None:
        raw, sha = earlier_object("release-r")
        relative = self.add("release-r", raw, sha)
        before = self.head_files()
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 earlier release object(s) available", result.stdout)
        self.assertEqual((self.head_corpus / relative).read_bytes(), raw)
        record = json.loads(self.record.read_text())
        self.assertEqual(record["earlier_release_objects"], 1)
        self.assertIn({"path": relative, "sha256": digest(raw)}, record["placed"])
        self.assertNotIn("releases/carry-earlier-releases.json", self.head_files())
        result = self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.head_files(), before)
        self.assertFalse((self.head_corpus / "releases/release-r").exists())

    def test_an_object_outside_the_inventory_is_ignored(self) -> None:
        for index in range(9):
            self.add(f"archived-{index}", *earlier_object(f"archived-{index}", str(index)), listed=False)
        relative = self.add("release-r", *earlier_object("release-r"))
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(
            self.release_paths(), {f"releases/release-a/{self.a_sha}.json", relative}
        )

    def test_inventory_entries_that_do_not_check_are_not_placed(self) -> None:
        raw, sha = earlier_object("release-r")
        self.add("release-r", raw, sha, file_sha="c" * 64)  # the file is not the recorded bytes
        self.add("Release_Bad", *earlier_object("Release_Bad"))  # not a release name
        self.listed.append({"release": "../x", "content_sha256": "d" * 64, "file_sha256": "d" * 64})
        self.listed.append({"release": "release-m", "content_sha256": "e" * 64, "file_sha256": "e" * 64})
        self.listed.append({"release": "release-n"})  # malformed entry
        self.write_inventory(self.listed)
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)
        self.assertEqual(self.release_paths(), {f"releases/release-a/{self.a_sha}.json"})

    def test_an_inventory_object_is_checked_again_against_its_own_name_and_digest(self) -> None:
        """The inventory's file digest is right; the object is not what its path says."""
        raw, sha = earlier_object("release-r")
        # The object's content digest is not the file name.
        self.add("release-r", raw, "c" * 64)
        # The object names another release.
        self.add("release-x", raw, sha)
        # content_sha256 inside the object is not the file name (content digest is).
        edited = json.loads(raw) | {"content_sha256": "d" * 64}
        self.add("release-y", json.dumps(edited | {"release": "release-y"}).encode(), sha)
        # The content was edited; the name and content_sha256 fields still match the path.
        stale = json.loads(raw)
        stale["content"]["marker"] = "edited after signing"
        self.add("release-r", json.dumps(stale).encode(), sha)
        self.assertEqual(json.loads((self.base_corpus / f"releases/release-r/{sha}.json").read_text())["content_sha256"], sha)
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)
        self.assertEqual(self.release_paths(), {f"releases/release-a/{self.a_sha}.json"})

    def test_a_base_file_with_other_bytes_is_not_copied_at_all(self) -> None:
        """The source is checked before anything is made in the head corpus."""
        self.add_with_provisions()
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        record = json.loads(self.record.read_text())
        self.assertNotIn("data/corpus/provisions/us/guidance", record["created_dirs"])
        self.assertFalse((self.head_corpus / "data/corpus/provisions/us/guidance").exists())

    def test_an_earlier_provisions_file_reached_through_a_symlink_is_not_placed(self) -> None:
        path = "data/corpus/provisions/us/manual/linked.jsonl"
        data = b'{"row": "linked"}\n'
        self.add("release-r", *earlier_object("release-r", files={path: data}))
        outside = self.root / "outside-provisions"
        outside.mkdir()
        (outside / "linked.jsonl").write_bytes(data)
        (self.base_corpus / "data/corpus/provisions/us/manual").symlink_to(outside, target_is_directory=True)
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 earlier release object(s) available, with 0 of their provisions file(s) placed", result.stdout)
        self.assertFalse((self.head_corpus / path).exists())

    def test_an_object_reached_through_a_symlink_is_not_placed(self) -> None:
        raw, sha = earlier_object("release-s")
        outside = self.root / "outside"
        outside.mkdir()
        (outside / f"{sha}.json").write_bytes(raw)
        (self.base_corpus / "releases/release-s").symlink_to(outside, target_is_directory=True)
        self.write_inventory([{"release": "release-s", "content_sha256": sha, "file_sha256": digest(raw)}])
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)

    def test_a_missing_malformed_or_foreign_inventory_places_nothing(self) -> None:
        raw, sha = earlier_object("release-r")
        self.add("release-r", raw, sha, listed=False)
        inventory = self.base_corpus / "releases/carry-earlier-releases.json"
        for write in (
            lambda: None,
            lambda: inventory.write_text("{not json"),
            lambda: inventory.write_text("[]"),
            lambda: self.write_inventory(
                [{"release": "release-r", "content_sha256": sha, "file_sha256": digest(raw)}], schema="other"
            ),
        ):
            write()
            result = self.place()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("0 earlier release object(s) available", result.stdout)
            self.run_script("remove", str(self.head_corpus), str(self.record))

    def test_the_pins_are_not_earlier_releases_and_the_bound_places_none(self) -> None:
        raw, sha = earlier_object("release-b")
        self.add("release-b", raw, sha)
        result = self.place(head_release=("release-b", sha))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)
        self.run_script("remove", str(self.head_corpus), str(self.record))
        self.listed = []
        for index in range(9):
            self.add(f"release-r{index}", *earlier_object(f"release-r{index}", str(index)))
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)

    def test_a_taken_head_path_is_left_alone_and_the_run_continues(self) -> None:
        raw, sha = earlier_object("release-r")
        relative = self.add("release-r", raw, sha)
        target = self.head_corpus / relative
        target.parent.mkdir(parents=True)
        target.write_bytes(b"other")
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)
        self.assertEqual(target.read_bytes(), b"other")
        # The base pin's files were placed and are removed as before.
        self.assertTrue(Path(str(self.record) + ".placed").is_file())
        result = self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(target.read_bytes(), b"other")
        self.assertFalse((self.head_corpus / "releases/release-a").exists())

    def test_a_head_path_that_cannot_take_the_object_leaves_it_out(self) -> None:
        raw, sha = earlier_object("release-r")
        self.add("release-r", raw, sha)
        # A file where the release's directory must be: place_file refuses.
        (self.head_corpus / "releases/release-r").write_bytes(b"in the way")
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)
        self.assertIn("placed release release-a and 1 provisions file(s)", result.stdout)
        self.assertTrue(Path(str(self.record) + ".placed").is_file())
        result = self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual((self.head_corpus / "releases/release-r").read_bytes(), b"in the way")

    def test_the_message_counts_provisions_files_and_earlier_objects_apart(self) -> None:
        self.add("release-r", *earlier_object("release-r"))
        result = self.place()
        self.assertIn("placed release release-a and 1 provisions file(s)", result.stdout)
        self.assertIn("1 earlier release object(s) available", result.stdout)

    def test_a_directory_made_for_an_object_that_was_left_out_sets_the_marker(self) -> None:
        """Nothing is placed, but a directory was made: the integrity refresh must run."""
        for path, data in A_FILES.items():
            target = self.head_corpus / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)
        obj = self.head_corpus / f"releases/release-a/{self.a_sha}.json"
        obj.parent.mkdir(parents=True)
        obj.write_bytes(self.a_raw)
        self.add("release-r", *earlier_object("release-r"))
        # The copy of the earlier object fails after its directory was made.
        source = self.script.read_text()
        lines = source.splitlines(keepends=True)
        at = [i for i, line in enumerate(lines) if line.strip() == "shutil.copyfileobj(reader, writer)"]
        self.assertEqual(len(at), 1)
        indent = lines[at[0]][: len(lines[at[0]]) - len(lines[at[0]].lstrip())]
        lines[at[0]:at[0]] = [
            f"{indent}if 'release-r' in relative:\n",
            f"{indent}    raise OSError('disk')\n",
        ]
        broken = self.root / "runner" / "broken-placement.py"
        broken.write_text("".join(lines))
        base = rules(self.root / "base-rules", "release-a", self.a_sha, "verified-carry")
        head = rules(self.root / "head-rules", "release-b", "b" * 64, "verified-carry")
        result = subprocess.run(
            [sys.executable, "-I", str(broken), "place", str(base), str(head),
             str(self.base_corpus), str(self.head_corpus), str(self.record)],
            capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)
        record = json.loads(self.record.read_text())
        self.assertEqual(record["placed"], [])
        self.assertEqual(record["created_dirs"], ["releases/release-r"])
        self.assertTrue(Path(str(self.record) + ".placed").is_file())
        result = self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse((self.head_corpus / "releases/release-r").exists())

    R_FILES = {
        "data/corpus/provisions/us/regulation/r-only.jsonl": b'{"row": "r"}\n',
        "data/corpus/provisions/us/regulation/a-only.jsonl": A_FILES["data/corpus/provisions/us/regulation/a-only.jsonl"],
        "data/corpus/provisions/us/statute/shared.jsonl": A_FILES["data/corpus/provisions/us/statute/shared.jsonl"],
        "data/corpus/provisions/us/guidance/not-fetched.jsonl": b'{"row": "missing"}\n',
        "data/corpus/provisions/us/guidance/other-bytes.jsonl": b'{"row": "signed"}\n',
    }

    def add_with_provisions(self) -> None:
        self.add("release-r", *earlier_object("release-r", files=self.R_FILES))
        for path, data in (
            ("data/corpus/provisions/us/regulation/r-only.jsonl", self.R_FILES["data/corpus/provisions/us/regulation/r-only.jsonl"]),
            ("data/corpus/provisions/us/guidance/other-bytes.jsonl", b"not the signed bytes"),
        ):
            target = self.base_corpus / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(data)

    def test_provisions_of_an_inventory_release_are_placed_checked_and_removed(self) -> None:
        self.add_with_provisions()
        before = self.head_files()
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 earlier release object(s) available, with 1 of their provisions file(s) placed", result.stdout)
        added = self.head_files() - before
        # r-only is placed; a-only came with the base pin; shared was there;
        # not-fetched is absent from the base corpus; other-bytes is not the signed bytes.
        self.assertIn("data/corpus/provisions/us/regulation/r-only.jsonl", added)
        self.assertNotIn("data/corpus/provisions/us/guidance/not-fetched.jsonl", added)
        self.assertNotIn("data/corpus/provisions/us/guidance/other-bytes.jsonl", added)
        record = json.loads(self.record.read_text())
        self.assertEqual(record["earlier_release_provisions"], 1)
        result = self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(self.head_files(), before)

    def test_an_earlier_provisions_file_never_replaces_head_bytes(self) -> None:
        self.add_with_provisions()
        target = self.head_corpus / "data/corpus/provisions/us/regulation/r-only.jsonl"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_bytes(b"head bytes")
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("with 0 of their provisions file(s) placed", result.stdout)
        self.assertEqual(target.read_bytes(), b"head bytes")
        self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertEqual(target.read_bytes(), b"head bytes")

    def test_a_release_with_an_unsafe_artifact_row_is_left_out_whole(self) -> None:
        for index, row in enumerate((
            {"artifact_class": "provisions", "path": "data/corpus/provisions/../../x.jsonl", "sha256": "1" * 64},
            {"artifact_class": "provisions", "path": "/etc/passwd", "sha256": "1" * 64},
            {"artifact_class": "provisions", "path": "data/corpus/sources/x.jsonl", "sha256": "1" * 64},
            {"artifact_class": "provisions", "path": "data/corpus/provisions/us/a.jsonl", "sha256": "xyz"},
        )):
            name = f"release-u{index}"
            self.add(name, *earlier_object(name, str(index), artifacts=[row]))
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("0 earlier release object(s) available", result.stdout)
        self.assertEqual(self.release_paths(), {f"releases/release-a/{self.a_sha}.json"})

    def test_a_head_path_with_the_same_bytes_counts_and_is_not_removed(self) -> None:
        raw, sha = earlier_object("release-r")
        relative = self.add("release-r", raw, sha)
        target = self.head_corpus / relative
        target.parent.mkdir(parents=True)
        target.write_bytes(raw)
        result = self.place()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("1 earlier release object(s) available", result.stdout)
        self.run_script("remove", str(self.head_corpus), str(self.record))
        self.assertEqual(target.read_bytes(), raw)


def audit_block(start: str, end: str) -> str:
    import textwrap

    found = {step.get("name"): step for step in steps()}
    run = found["Prepare protected-base manifest audit"]["run"]
    assert run.count(start) == 1 and run.count(end) == 1
    return textwrap.dedent(run.split(start, 1)[1].split(end, 1)[0])


class EarlierReleaseFetch(unittest.TestCase):
    """The base audit derives earlier releases from base manifests and fetches them."""

    def setUp(self) -> None:
        self._tmp = tempfile.TemporaryDirectory()
        self.root = Path(self._tmp.name)
        self.rules = self.root / "rules"
        self.corpus = self.root / "corpus"
        self.corpus.mkdir()

    def tearDown(self) -> None:
        self._tmp.cleanup()

    def manifest(self, relative: str, release, sha) -> None:
        self.wanted = {**getattr(self, "wanted", {}), release: sha}
        path = self.rules / ".axiom/encoding-manifests" / relative
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(json.dumps({"source_attestation": {
            "corpus_release": release, "corpus_release_content_sha256": sha}}))

    def derive(self, base_pin=("release-a", "a" * 64)):
        import re

        namespace = {"json": json, "os": os, "re": re, "sys": sys, "Path": Path, "base_pin": base_pin}
        exec(audit_block("# carry-earlier-release-fetch-start", "# carry-earlier-release-fetch-end"), namespace)
        return namespace["earlier_releases"](self.rules)

    def test_only_valid_releases_of_base_manifests_other_than_the_pin(self) -> None:
        self.manifest("us/a.json", "release-a", "a" * 64)  # the base pin
        self.manifest("us/r.json", "release-r", "b" * 64)
        self.manifest("us/r2.json", "release-r", "b" * 64)  # same release again
        self.manifest("us/bad-name.json", "../release-x", "c" * 64)
        self.manifest("us/bad-sha.json", "release-y", "xyz")
        self.manifest("us/none.json", None, None)
        (self.rules / ".axiom/encoding-manifests/us/broken.json").write_text("{not json")
        (self.rules / ".axiom/encoding-manifests/us/list.json").write_text("[]")
        outside = self.root / "outside.json"
        outside.write_text(json.dumps({"source_attestation": {
            "corpus_release": "release-z", "corpus_release_content_sha256": "d" * 64}}))
        (self.rules / ".axiom/encoding-manifests/us/link.json").symlink_to(outside)
        self.assertEqual(self.derive(), [("release-r", "b" * 64)])

    def test_no_manifest_directory_and_too_many_releases_give_none(self) -> None:
        self.assertEqual(self.derive(), [])
        for index in range(9):
            self.manifest(f"us/{index}.json", f"release-r{index}", "b" * 64)
        self.assertEqual(self.derive(), [])

    def fetch(self, served: dict[str, dict], ancestor: bool = True, registry: str = "", summary: Path | None = None):
        import hashlib
        import re
        import types

        calls = []

        def run(command, check=False, **_kwargs):
            calls.append(command)
            if command[0] == "git":
                if not ancestor:
                    raise subprocess.CalledProcessError(1, command)
                return None
            url, output = command[-1], Path(command[command.index("--output") + 1])
            if registry:
                assert url.startswith(registry + "/rest/v1/release_objects?select=release_object&release_name=eq."), url
                name = url.split("release_name=eq.", 1)[1].split("&", 1)[0]
                assert url.endswith(f"&content_sha256=eq.{self.wanted[name]}&limit=2"), url
                rows = [{"release_object": served[name]}] if name in served else []
                output.write_text(json.dumps(rows))
                return None
            name = url.rsplit("/", 2)[-2]
            if name not in served:
                raise subprocess.CalledProcessError(22, command)
            output.write_text(json.dumps(served[name]))
            return None

        fake = types.SimpleNamespace(
            run=run, SubprocessError=subprocess.SubprocessError,
            CalledProcessError=subprocess.CalledProcessError,
        )
        namespace = {
            "json": json, "os": os, "re": re, "sys": sys, "Path": Path, "hashlib": hashlib,
            "tempfile": tempfile, "subprocess": fake, "registry": registry,
            "command": ["curl", "--retry", "5", "--retry-all-errors", "--header", "apikey: SECRET-KEY-VALUE"],
            "repo": self.rules, "corpus": self.corpus, "base_pin": ("release-a", "a" * 64),
        }
        exec(audit_block("# carry-earlier-release-fetch-start", "# carry-earlier-release-fetch-end"), namespace)
        self.namespace = namespace
        environment = {"RELEASE_BASE_URL": "https://example.invalid", "BASE_CORPUS_REF": "2" * 40,
                       "GITHUB_STEP_SUMMARY": str(summary) if summary else ""}
        previous = {key: os.environ.get(key) for key in environment}
        os.environ.update(environment)
        try:
            exec(audit_block("# carry-earlier-release-objects-start", "# carry-earlier-release-objects-end"), namespace)
        finally:
            for key, value in previous.items():
                if value is None:
                    os.environ.pop(key, None)
                else:
                    os.environ[key] = value
        return calls

    def test_a_checked_object_is_written_and_others_are_left_out(self) -> None:
        good_raw, good_sha = earlier_object("release-r")
        other_raw, other_sha = earlier_object("release-o", "o")
        self.manifest("us/r.json", "release-r", good_sha)
        self.manifest("us/wrong-digest.json", "release-w", "e" * 64)
        self.manifest("us/missing.json", "release-m", "f" * 64)
        self.manifest("us/renamed.json", "release-n", other_sha)
        calls = self.fetch({
            "release-r": json.loads(good_raw),
            "release-w": json.loads(good_raw) | {"release": "release-w"},
            "release-n": json.loads(other_raw),
        })
        written = sorted(str(p.relative_to(self.corpus)) for p in self.corpus.rglob("*.json"))
        self.assertEqual(written, ["releases/carry-earlier-releases.json", f"releases/release-r/{good_sha}.json"])
        object_file = self.corpus / written[1]
        self.assertEqual(json.loads(object_file.read_text()), json.loads(good_raw))
        inventory = json.loads((self.corpus / written[0]).read_text())
        self.assertEqual(inventory["objects"], [{
            "release": "release-r", "content_sha256": good_sha,
            "file_sha256": digest(object_file.read_bytes())}])
        ancestry = [call for call in calls if call[0] == "git"]
        self.assertEqual(ancestry, [["git", "-C", str(self.corpus), "merge-base", "--is-ancestor", "3" * 40, "2" * 40]])

    def test_the_registry_route_fetches_by_name_and_digest_and_reports_a_miss(self) -> None:
        good_raw, good_sha = earlier_object("release-r")
        self.manifest("us/r.json", "release-r", good_sha)
        self.manifest("us/missing.json", "release-m", "f" * 64)
        summary = self.root / "summary.md"
        calls = self.fetch({"release-r": json.loads(good_raw)}, registry="https://registry.invalid", summary=summary)
        inventory = json.loads((self.corpus / "releases/carry-earlier-releases.json").read_text())
        self.assertEqual([item["release"] for item in inventory["objects"]], ["release-r"])
        self.assertEqual(
            json.loads((self.corpus / f"releases/release-r/{good_sha}.json").read_text()), json.loads(good_raw)
        )
        # A miss is visible in the step summary, and no call retries every error.
        self.assertIn("release-m not available", summary.read_text())
        self.assertNotIn("release-r", summary.read_text())
        curls = [call for call in calls if call[0] == "curl"]
        self.assertEqual(len(curls), 2)
        self.assertTrue(all("--retry-all-errors" not in call and "--retry" in call for call in curls))

    def test_a_failed_fetch_never_prints_the_command_with_the_registry_key(self) -> None:
        import contextlib
        import io

        self.manifest("us/missing.json", "release-m", "f" * 64)
        self.manifest("us/r.json", "release-r", "e" * 64)
        summary = self.root / "summary.md"
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            self.fetch({"release-r": json.loads(earlier_object("release-r")[0])}, summary=summary)
        printed = captured.getvalue() + summary.read_text()
        self.assertIn("release-m not available (CalledProcessError, exit status 22)", printed)
        self.assertIn("release-r not available (ValueError, content digest mismatch)", printed)
        self.assertNotIn("SECRET-KEY-VALUE", printed)
        self.assertNotIn("apikey", printed)
        self.assertNotIn("curl", printed)

    def test_base_manifests_that_cannot_be_read_never_fail_the_audit(self) -> None:
        import contextlib
        import io

        self.manifest("us/r.json", "release-r", "e" * 64)
        real_walk = os.walk

        def broken(*_args, **_kwargs):
            raise OSError("unreadable")

        os.walk = broken
        try:
            captured = io.StringIO()
            with contextlib.redirect_stderr(captured):
                self.fetch({})
        finally:
            os.walk = real_walk
        self.assertIn("base manifests not read (OSError); none fetched", captured.getvalue())
        self.assertEqual(
            json.loads((self.corpus / "releases/carry-earlier-releases.json").read_text())["objects"], []
        )

    def test_an_object_whose_commit_is_not_in_the_protected_corpus_history_is_left_out(self) -> None:
        raw, sha = earlier_object("release-r")
        self.manifest("us/r.json", "release-r", sha)
        self.fetch({"release-r": json.loads(raw)}, ancestor=False)
        self.assertEqual(
            [str(p.relative_to(self.corpus)) for p in self.corpus.rglob("*.json")],
            ["releases/carry-earlier-releases.json"],
        )
        self.assertEqual(
            json.loads((self.corpus / "releases/carry-earlier-releases.json").read_text())["objects"], []
        )

    def test_a_response_that_cannot_be_parsed_never_fails_the_audit(self) -> None:
        self.manifest("us/r.json", "release-r", "b" * 64)
        deep = json.loads("[" * 5 + "]" * 5)

        class Deep(dict):
            pass

        # A response that makes the checks raise an unexpected error type.
        self.fetch({"release-r": {"release": "release-r", "content": Deep(x=deep), "content_sha256": 5}})
        self.assertEqual(
            json.loads((self.corpus / "releases/carry-earlier-releases.json").read_text())["objects"], []
        )


class EarlierReleaseProvisionsFetch(unittest.TestCase):
    """The base audit places each inventory release's provisions; a failure is a warning."""

    def run_block(self, inventory, *, fail: str = "", locks: bool = True):
        found = {step.get("name"): step for step in steps()}
        run = found["Prepare protected-base manifest audit"]["run"]
        start, end = "# carry-earlier-release-provisions-start", "# carry-earlier-release-provisions-end"
        self.assertEqual((run.count(start), run.count(end)), (1, 1))
        script = run.split(start, 1)[1].split(end, 1)[0]
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp)
            corpus = root / "deps/axiom-corpus"
            (corpus / "releases").mkdir(parents=True)
            if locks:
                (corpus / ".axiom/corpus-locks").mkdir(parents=True)
            if inventory is not None:
                (corpus / "releases/carry-earlier-releases.json").write_text(
                    inventory if isinstance(inventory, str) else json.dumps(inventory)
                )
            tools = root / "bin"
            tools.mkdir()
            (tools / "python").symlink_to(sys.executable)
            calls = root / "calls.txt"
            prelude = (
                "set -euo pipefail\n"
                f'base_dependencies="{root}/deps"\n'
                # The stand-in reads its standard input to the end, as a real
                # command may: the loop must not hand it the list.
                f'place_with_retries() {{ cat > /dev/null; echo "$*" >> "{calls}"; case "$*" in *"{fail or "NEVER"}"*) return 1;; esac; return 0; }}\n'
                # Recorded apart from the fetches: one checkpoint follows each
                # release that was placed (scripts/test_dependency_integrity_workflow.py
                # runs the real checkpoint).
                f'checkpoint_base_corpus() {{ echo checkpoint >> "{root}/checkpoints.txt"; }}\n'
            )
            result = subprocess.run(
                ["bash", "-c", prelude + script + "\necho reached-the-end\n"],
                env={"PATH": f"{tools}:/usr/bin:/bin"}, capture_output=True, text=True,
            )
            checkpoints = root / "checkpoints.txt"
            self.checkpoints = len(checkpoints.read_text().splitlines()) if checkpoints.exists() else 0
            return result, calls.read_text().splitlines() if calls.exists() else []

    def entry(self, name: str, sha: str = "a" * 64) -> dict:
        return {"release": name, "content_sha256": sha, "file_sha256": "f" * 64}

    def test_each_inventory_release_is_fetched_with_the_base_pin_s_command(self) -> None:
        result, calls = self.run_block({"schema": "s", "objects": [self.entry("release-r"), self.entry("release-q", "b" * 64)]})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertTrue(calls[0].startswith("checkpoint_base_corpus base_corpus_fetch_with_credentials corpus-fetch --corpus-path "))
        self.assertTrue(calls[0].endswith("/deps/axiom-corpus --release release-r --content-sha256 " + "a" * 64 + " --verify"))
        self.assertTrue(calls[1].endswith("--release release-q --content-sha256 " + "b" * 64 + " --verify"))
        self.assertEqual(self.checkpoints, 2)
        self.assertIn("reached-the-end", result.stdout)

    def test_a_failed_fetch_is_a_warning_and_the_next_release_is_still_fetched(self) -> None:
        result, calls = self.run_block(
            {"objects": [self.entry("release-r"), self.entry("release-q", "b" * 64)]}, fail="release-r"
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 2)
        self.assertIn("::warning::Carry earlier releases: provisions of release-r not placed", result.stdout)
        self.assertIn("provisions of release-q are in the protected-base corpus", result.stdout)
        # Only the release that was placed is recorded.
        self.assertEqual(self.checkpoints, 1)
        self.assertIn("reached-the-end", result.stdout)

    def test_no_inventory_no_locks_or_bad_entries_fetch_nothing(self) -> None:
        bad = {"objects": [self.entry("../x"), self.entry("release-r", "xyz"), {"release": "release-r"},
                           self.entry("--upload-pack=x"), self.entry("a b")]}
        for inventory, locks in ((None, True), ({"objects": [self.entry("release-r")]}, False),
                                 ("{not json", True), ("[]", True), (bad, True), ({"objects": []}, True)):
            result, calls = self.run_block(inventory, locks=locks)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(calls, [], (inventory, locks))
            self.assertIn("reached-the-end", result.stdout)

    def test_at_most_eight_releases_are_fetched(self) -> None:
        result, calls = self.run_block({"objects": [self.entry(f"release-r{i}") for i in range(12)]})
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(calls), 8)


if __name__ == "__main__":
    unittest.main()

"""Exercise pin-bump guard arguments with a strict trusted CLI stand-in."""
from __future__ import annotations

import base64
import hashlib
import contextlib
import io
import itertools
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest
from unittest import mock

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))

import test_validate_rulespec_workflow as binding  # noqa: E402


TEMP_PARENT = "/private/tmp" if Path("/private/tmp").is_dir() else None

WORKFLOW = Path(os.environ.get(
    "AXIOM_PIN_BUMP_TEST_WORKFLOW",
    str(Path(__file__).resolve().parents[1] / ".github/workflows/validate-rulespec.yml"),
))
BASE = "a" * 40
HEAD = "b" * 40
PROPOSED = "e" * 40
MODULE = "uk/statutes/unchanged.yaml"
MANIFEST = ".axiom/encoding-manifests/uk/statutes/unchanged.json"
BASE_PREPARATION_STEP = "Prepare protected-base manifest audit"
PRE1883_FIX = "b5e85ab4135be6ed4acaf2b2cd2b783648af2f6e"
PRE1883_BUG = "630aa73931e5aa87c51d25fe448e38dbcfaed50f"
PRE1883_IDENTITY_ISSUE = (
    "Cannot verify the running pinned encoder identity: "
    "encoder Git metadata is unavailable: git rev-parse failed"
)


def workflow_steps():
    return yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]


def step_source(name):
    return next(step["run"] for step in workflow_steps() if step.get("name") == name)


def marked_source(source, name):
    start, end = f"# {name}-start\n", f"# {name}-end\n"
    assert (source.count(start), source.count(end)) == (1, 1), name
    return source.split(start, 1)[1].split(end, 1)[0]


def heredoc(source, label):
    return source.split(f"<<'{label}'", 1)[1].split("\n", 1)[1].split("\n" + label, 1)[0]


def run_guard(*, mode="full-toolchain-bump", valid=True, encoder="fixture",
              inherited=False, scenario="manifest", base_pin="a" * 40,
              integrity_fail_after=0, event="pull_request", base_ancestry=0, head_ancestry=0,
              base_bug_ancestry=0,
              audit_results=None, bridge_predicate_status=0, base_verifier="pinned"):
    steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
    shell = next(step["run"] for step in steps if step.get("name") == "Reject manual RuleSpec changes")
    with tempfile.TemporaryDirectory(prefix="encoder-guard-pin-manifest-", dir=TEMP_PARENT) as directory:
        root = Path(directory)
        workspace = root / "rulespec-uk"
        workspace.mkdir()
        module = workspace / MODULE
        module.parent.mkdir(parents=True)
        module.write_text("fixture: unchanged\n")
        manifest = workspace / MANIFEST
        manifest.parent.mkdir(parents=True)
        manifest.write_text(json.dumps({"valid": valid, "sha256": hashlib.sha256(module.read_bytes()).hexdigest()}))
        base_workspace = root / "base" / "rulespec-uk"
        base_workspace.mkdir(parents=True)
        base_module = base_workspace / MODULE
        base_module.parent.mkdir(parents=True)
        base_module.write_bytes(module.read_bytes())
        base_manifest = base_workspace / MANIFEST
        base_manifest.parent.mkdir(parents=True)
        base_manifest.write_text(json.dumps({"valid": valid if inherited else True,
                                            "sha256": hashlib.sha256(module.read_bytes()).hexdigest()}))
        if scenario in ("legacy", "new-module"):
            manifest.unlink()
            base_manifest.unlink()
        if scenario == "new-module":
            (workspace / "uk/statutes/new.yaml").write_text("fixture: new\n")
        if scenario == "jurisdiction":
            for repo in (workspace, base_workspace):
                source = repo / MANIFEST
                destination = repo / "uk/.axiom/encoding-manifests/statutes/unchanged.json"
                destination.parent.mkdir(parents=True)
                source.rename(destination)
        dependencies = root / "dependencies with spaces"
        checkout = dependencies / "axiom-encode"
        checkout.mkdir(parents=True)
        (checkout / "pin").write_text(PROPOSED)
        base_dependencies = root / "base-dependencies"
        (base_dependencies / "axiom-encode").mkdir(parents=True)
        (base_dependencies / "axiom-encode/pin").write_text(base_pin)
        protected = root / "protected"
        protected.mkdir()
        tools = root / "tools"
        tools.mkdir()
        if bridge_predicate_status:
            python = tools / "python"
            python.write_text(f"#!{sys.executable} -I\n" + textwrap.dedent("""\
                import os
                import sys
                args = sys.argv[1:]
                if args[:2] == ['-I', '-']:
                    source = sys.stdin.read()
                    if 'expected = "Cannot verify the running pinned encoder identity:' in source:
                        sys.exit(int(os.environ['BRIDGE_PREDICATE_STATUS']))
                    sys.argv = ['-', *args[2:]]
                    exec(compile(source, '<stdin>', 'exec'), {'__name__': '__main__'})
                else:
                    os.execv(sys.executable, [sys.executable, *args])
                """))
            python.chmod(0o755)
        else:
            (tools / "python").symlink_to(sys.executable)
        git_command = tools / "git"
        git_command.write_text(f"#!{sys.executable} -I\n" + textwrap.dedent("""\
            import os
            import sys
            args = sys.argv[1:]
            if args == ['rev-parse', '--verify', 'HEAD~1^{commit}']:
                # The protected queue base must win over this unrelated parent.
                print('c' * 40)
            else:
                assert args[0] == '-C', args
                is_base = args[1] == os.environ['BASE_DEPENDENCY_ROOT'] + '/axiom-encode'
                expected = os.environ['BASE_ENCODER_REF' if is_base else 'HEAD_ENCODER_REF']
                # Only the base checks for the #1859 commit; both sides check #1883.
                commits = [os.environ['PRE1883_FIX']] + ([os.environ['PRE1883_BUG']] if is_base else [])
                assert args[2:4] == ['merge-base', '--is-ancestor'] and args[4] in commits, args
                assert args[5:] == [expected], args
                if args[4] == os.environ['PRE1883_BUG']:
                    sys.exit(int(os.environ['BASE_BUG_ANCESTRY']))
                sys.exit(int(os.environ['BASE_ANCESTRY' if is_base else 'HEAD_ANCESTRY']))
            """))
        git_command.chmod(0o755)
        integrity = root / "integrity"
        integrity.mkdir()
        (integrity / "check.py").write_text(textwrap.dedent("""\
            import os
            from pathlib import Path
            import sys
            assert sys.argv[1:] == ['verify']
            path = Path(__file__).with_name('count')
            count = int(path.read_text()) + 1 if path.exists() else 1
            path.write_text(str(count))
            boundary = int(os.environ['INTEGRITY_FAIL_AFTER'])
            if boundary and count >= boundary:
                sys.exit('DependencyIntegrityError: fixture drift before consumer')
            """))
        calls = root / "calls.jsonl"
        calls.touch()
        supervisor = protected / "axiom-encode-signing-supervisor"
        supervisor.write_text(f"#!{sys.executable} -I\n" + textwrap.dedent("""\
            import json
            import os
            import sys

            args = sys.argv[1:]
            with open(os.environ['GUARD_CALLS'], 'a') as log:
                log.write(json.dumps({'supervisor': args}) + '\\n')
            boundary = args.index('--')
            protected = args[args.index('--trusted-python-runtime-root') + 1].removesuffix('/python')
            assert args[:boundary] == [
                '--trusted-signing-roots', protected + '/signing-trust-roots.json',
                '--trusted-python-runtime-root', protected + '/python',
                '--trusted-python-import-root', protected + '/python/lib/python3.13/site-packages',
                '--trusted-python-package-root', protected + '/python/lib/python3.13/site-packages/axiom_encode',
            ]
            command = args[boundary + 1:]
            assert command[0] == protected + '/axiom-encode'
            os.execv(command[0], command)
            """))
        cli = protected / "axiom-encode"
        cli.write_text(f"#!{sys.executable} -I\n" + textwrap.dedent("""\
            import argparse
            import hashlib
            import json
            import os
            from pathlib import Path
            import sys

            argv = sys.argv[1:]
            assert argv[0] == 'guard-generated'
            parser = argparse.ArgumentParser()
            for name in ('repo', 'base-ref', 'head-ref', 'corpus-path'):
                parser.add_argument('--' + name, required=True)
            parser.add_argument('--expected-encoder-checkout')
            parser.add_argument('--encoder-producer-floor')
            parser.add_argument('--all', action='store_true')
            parser.add_argument('--json', action='store_true')
            args = parser.parse_args(argv[1:])
            assert args.base_ref == os.environ['EXPECTED_BASE']
            is_base = args.repo == os.environ['BASE_RULESPEC_ROOT']
            assert args.head_ref == (os.environ['EXPECTED_BASE'] if is_base else os.environ['GITHUB_SHA'])
            main_base = is_base and os.environ['BASE_ENCODER_VERIFIER'] == 'main'
            assert args.encoder_producer_floor == (os.environ['BASE_PRODUCER_FLOOR'] if main_base else None)
            dependency_root = os.environ['BASE_DEPENDENCY_ROOT' if is_base else 'AXIOM_DEPENDENCY_ROOT']
            expected_checkout = dependency_root + '/axiom-encode'
            if args.expected_encoder_checkout is None:
                assert is_base, 'the head audit must always use its checkout identity'
                assert os.environ['AUDIT_RESULTS'] != 'null', 'unexpected attestation bridge'
            else:
                assert args.expected_encoder_checkout == expected_checkout
            pin = (Path(expected_checkout) / 'pin').read_text()
            assert pin == os.environ['BASE_ENCODER' if is_base else 'PROPOSED_ENCODER']
            assert args.corpus_path == os.environ['BASE_DEPENDENCY_ROOT' if is_base else 'AXIOM_DEPENDENCY_ROOT'] + '/axiom-corpus'
            with open(os.environ['GUARD_CALLS'], 'a') as log:
                log.write(json.dumps({'cli': argv, 'encoder_ref': pin,
                                      'encoder_fixture': os.environ['ENCODER_FIXTURE']}) + '\\n')
            fixture = json.loads(os.environ['AUDIT_RESULTS'])
            if fixture is not None:
                phase = ('bridge' if args.expected_encoder_checkout is None else 'base') if is_base else 'head'
                report = fixture[phase]
                print(report['raw'] if 'raw' in report else json.dumps(report['payload']))
                sys.exit(report['status'])
            # Model the observed --all/default selection distinction. This is
            # a strict fixture gate, not external signature authentication.
            issues = []
            if args.all:
                root = Path(args.repo)
                # Model exact legacy --all behavior: jurisdiction-only manifests
                # are omitted by the external encoder's root inventory.
                for module in sorted((root / 'uk/statutes').glob('*.yaml')):
                    manifest = root / '.axiom/encoding-manifests/uk/statutes' / (module.stem + '.json')
                    if not manifest.exists():
                        issues.append(f"uk/statutes/{module.name} is missing a matching .axiom/encoding-manifests manifest")
                        continue
                    payload = json.loads(manifest.read_text())
                    if not payload['valid']:
                        issues.append(f"{manifest.relative_to(root)} has stale validation_waiver_set_sha256")
                    if payload['sha256'] != hashlib.sha256(module.read_bytes()).hexdigest():
                        issues.append('unchanged manifest rejected at proposed encoder')
                if os.environ['ENCODER_FIXTURE'] == 'absolute-path-error':
                    issues.append(f".axiom/encoding-manifests/uk/statutes/oversized.json cannot be read safely: encoder apply manifest exceeds byte limit: {root}/.axiom/encoding-manifests/uk/statutes/oversized.json")
            if args.json:
                print(json.dumps({'repo': args.repo, 'passed': not issues, 'issues': issues}))
            else:
                print('\\n'.join(issues) if issues else 'guard fixture accepted')
            sys.exit(1 if issues else 0)
            """))
        supervisor.chmod(0o755)
        cli.chmod(0o755)
        base_protected = root / "base-protected"
        base_protected.mkdir()
        for path in (supervisor, cli):
            destination = base_protected / path.name
            destination.write_bytes(path.read_bytes())
            destination.chmod(0o755)
        shell = shell.replace("/opt/axiom-verification", str(protected)).replace(
            "/opt/axiom-dependency-integrity", str(integrity))
        shell = shell.replace("/opt/axiom-base-verification", str(base_protected))
        for expression, value in (
            ("${{ github.event_name }}", event),
            ("${{ github.event.pull_request.base.sha }}", BASE),
            ("${{ github.event.merge_group.base_sha }}", BASE),
            ("${{ github.event.before }}", ""),
            ("${{ inputs.python-version }}", "3.13"),
        ):
            shell = shell.replace(expression, value)
        assert "${{" not in shell
        # The staging step that runs before this one writes the carry
        # base-release placement script into RUNNER_TEMP.
        staging = next(step["run"] for step in steps
                       if step.get("name") == "Stage the carry base-release placement")
        subprocess.run(["bash", "-c", staging], env={**os.environ, "RUNNER_TEMP": str(root)},
                       check=True, timeout=60)
        result = subprocess.run(["bash", "-c", shell], cwd=workspace, env={
            **os.environ, "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
            "GITHUB_WORKSPACE": str(workspace), "RUNNER_TEMP": str(root),
            "AXIOM_DEPENDENCY_ROOT": str(dependencies), "GITHUB_SHA": HEAD,
            "RULESPEC_VALIDATION_MODE": mode, "EXPECTED_BASE": BASE,
            "PROPOSED_ENCODER": PROPOSED, "GUARD_CALLS": str(calls),
            "PROTECTED_RUNTIME": str(protected), "ENCODER_FIXTURE": encoder,
            "MODULE": MODULE, "MANIFEST": MANIFEST,
            "DEPENDENCY_PINS_CHANGED": "true" if mode == "full-toolchain-bump" else "false",
            "BASE_RULESPEC_ROOT": str(base_workspace), "BASE_DEPENDENCY_ROOT": str(base_dependencies),
            "BASE_ENCODER": base_pin, "BASE_ENCODER_REF": base_pin, "HEAD_ENCODER_REF": PROPOSED,
            "BASE_ENCODER_VERIFIER": base_verifier, "BASE_PRODUCER_FLOOR": "e" * 40,
            "PRE1883_FIX": PRE1883_FIX, "BASE_ANCESTRY": str(base_ancestry),
            "PRE1883_BUG": PRE1883_BUG, "BASE_BUG_ANCESTRY": str(base_bug_ancestry),
            "HEAD_ANCESTRY": str(head_ancestry), "AUDIT_RESULTS": json.dumps(audit_results),
            "BRIDGE_PREDICATE_STATUS": str(bridge_predicate_status),
            "INTEGRITY_FAIL_AFTER": str(integrity_fail_after),
        }, capture_output=True, text=True, timeout=120)
        return result, [json.loads(line) for line in calls.read_text().splitlines()]


OFFICIAL_ENCODER = "https://github.com/TheAxiomFoundation/axiom-encode"


def git(repo, *args):
    return subprocess.run(["git", "-C", str(repo), *args], check=True, capture_output=True, text=True,
                          env={**os.environ, "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
                               "GIT_AUTHOR_NAME": "a", "GIT_AUTHOR_EMAIL": "a@example.com",
                               "GIT_COMMITTER_NAME": "a", "GIT_COMMITTER_EMAIL": "a@example.com"}).stdout.strip()


class BaseEncoderMainRecordTests(unittest.TestCase):
    """The base audit's encoder clone gets the head checkout's official-main fetch record.

    The guard proves a non-pin producer's ancestry against the encoder checkout's FETCH_HEAD (falling back to a
    refs/heads/main the clone doesn't have either). Without the record the base audit can only report that ancestry
    is unprovable, so the head audit's real verdict on an inherited manifest reads as a new issue.
    """

    def setUp(self):
        steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
        run = next(step["run"] for step in steps if step.get("name") == BASE_PREPARATION_STEP)
        start, end = "# base-encoder-main-record-start\n", "# base-encoder-main-record-end\n"
        self.assertEqual((run.count(start), run.count(end)), (1, 1))
        self.fragment = run.split(start, 1)[1].split(end, 1)[0]
        self.assertLess(run.index(end), run.index('add base-encoder "$base_dependencies/axiom-encode" repository'),
                        "the record must be in place before the base encoder's integrity snapshot")
        directory = tempfile.TemporaryDirectory(prefix="encoder-guard-main-record-", dir=TEMP_PARENT)
        self.addCleanup(directory.cleanup)
        self.root = root = Path(directory.name)
        # Official main: an old producer, then the pin, then a newer producer.
        self.origin = root / "origin"
        git(root, "init", "-q", "-b", "main", str(self.origin))
        commits = []
        for message in ("old producer", "pin", "newer producer"):
            git(self.origin, "commit", "-q", "--allow-empty", "-m", message)
            commits.append(git(self.origin, "rev-parse", "HEAD"))
        self.old, self.pin, self.newer = commits
        # The head checkout as the workflow leaves it: detached at the pin after the authenticated fetch of main.
        self.dependencies = root / "dependencies"
        self.head = self.dependencies / "axiom-encode"
        self.head.mkdir(parents=True)
        git(self.head, "init", "-q")
        git(self.head, "fetch", "-q", "--no-tags", str(self.origin), "+refs/heads/main:refs/remotes/origin/main")
        git(self.head, "checkout", "-q", "--detach", self.pin)
        self.head_record = self.head / ".git/FETCH_HEAD"
        # A local fetch records the local path; the runner's fetch records the official URL.
        written = self.head_record.read_text()
        self.assertTrue(written.startswith(f"{self.newer}\t\tbranch 'main' of "), written)
        self.official = f"{self.newer}\t\tbranch 'main' of {OFFICIAL_ENCODER}\n"
        self.head_record.write_text(self.official)
        # The base clone exactly as the loop above the fragment makes it.
        self.base_dependencies = root / "base-dependencies"
        self.base_dependencies.mkdir()
        self.base = self.base_dependencies / "axiom-encode"
        git(root, "-c", "core.hooksPath=/dev/null", "clone", "-q", "--shared", "--no-checkout", str(self.head),
            str(self.base))
        git(self.base, "-c", "core.hooksPath=/dev/null", "checkout", "-q", "--detach", self.pin)
        self.base_record = self.base / ".git/FETCH_HEAD"
        self.tools = root / "tools"
        self.tools.mkdir()
        (self.tools / "python").symlink_to(sys.executable)

    def run_fragment(self):
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + self.fragment], cwd=self.root, env={
            **os.environ, "PATH": str(self.tools) + os.pathsep + os.environ.get("PATH", ""),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "AXIOM_DEPENDENCY_ROOT": str(self.dependencies), "base_dependencies": str(self.base_dependencies),
        }, capture_output=True, text=True, timeout=30)

    def first_parent_main(self, repo, record):
        commit = record.read_text().split("\t", 1)[0]
        return git(repo, "rev-list", "--first-parent", commit).splitlines()

    def test_a_local_clone_has_no_main_record_of_its_own(self):
        self.assertFalse(self.base_record.exists())
        self.assertNotEqual(subprocess.run(["git", "-C", str(self.base), "show-ref", "--verify", "--hash",
                                            "refs/heads/main"], capture_output=True).returncode, 0)

    def test_the_base_clone_judges_producers_against_the_same_main(self):
        result = self.run_fragment()
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(self.base_record.read_bytes(), self.head_record.read_bytes())
        self.assertEqual(self.first_parent_main(self.base, self.base_record),
                         self.first_parent_main(self.head, self.head_record))
        for producer, is_descendant in ((self.old, False), (self.pin, True), (self.newer, True)):
            for repo in (self.head, self.base):
                with self.subTest(producer=producer, repo=repo.parent.name):
                    ancestry = subprocess.run(["git", "-C", str(repo), "merge-base", "--is-ancestor", self.pin,
                                               producer], capture_output=True)
                    self.assertEqual(ancestry.returncode, 0 if is_descendant else 1)
        self.assertEqual(git(self.base, "rev-parse", "HEAD"), self.pin)
        self.assertEqual(git(self.base, "status", "--porcelain", "--untracked-files=all", "--ignored"), "")

    def test_the_record_may_carry_a_git_suffix_or_not_for_merge(self):
        for line in (f"{self.newer}\t\tbranch 'main' of {OFFICIAL_ENCODER}.git\n",
                     f"{self.newer}\tnot-for-merge\tbranch 'main' of {OFFICIAL_ENCODER}/\n"):
            with self.subTest(line=line):
                self.base_record.unlink(missing_ok=True)
                self.head_record.write_text(line)
                result = self.run_fragment()
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual(self.base_record.read_text(), line)

    def test_anything_but_the_authenticated_official_main_record_is_refused(self):
        other = self.root / "elsewhere"
        other.write_text(self.official)
        cases = {
            "missing": lambda: self.head_record.unlink(),
            "symlink": lambda: (self.head_record.unlink(), self.head_record.symlink_to(other)),
            "another repository": lambda: self.head_record.write_text(
                self.official.replace("axiom-encode", "axiom-encode-fork")),
            "another branch": lambda: self.head_record.write_text(self.official.replace("'main'", "'release'")),
            "not the fetched main commit": lambda: self.head_record.write_text(
                self.official.replace(self.newer, self.old)),
            "two records": lambda: self.head_record.write_text(self.official * 2),
            "oversized": lambda: self.head_record.write_text(self.official + " " * 5000),
        }
        for name, corrupt in cases.items():
            with self.subTest(case=name):
                self.base_record.unlink(missing_ok=True)
                if self.head_record.is_symlink() or not self.head_record.exists():
                    self.head_record.unlink(missing_ok=True)
                self.head_record.write_text(self.official)
                corrupt()
                result = self.run_fragment()
                self.assertNotEqual(result.returncode, 0, name)
                self.assertIn("ManifestAuditError", result.stderr)
                self.assertFalse(self.base_record.exists() or self.base_record.is_symlink())

    def test_a_record_the_clone_already_has_is_never_overwritten_or_followed(self):
        for name in ("file", "symlink"):
            with self.subTest(existing=name):
                self.base_record.unlink(missing_ok=True)
                target = self.root / "target"
                target.write_text("untouched\n")
                if name == "file":
                    self.base_record.write_text("untouched\n")
                else:
                    self.base_record.symlink_to(target)
                result = self.run_fragment()
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(target.read_text(), "untouched\n")
                if name == "file":
                    self.assertEqual(self.base_record.read_text(), "untouched\n")


class PinBumpManifestTests(unittest.TestCase):
    def test_pin_only_audits_unchanged_manifests_at_proposed_pin(self):
        # Exact a9987a4b and c326d1ac CLI source both admit guard-generated
        # --all and preserve base-ref processing.
        for encoder in ("rulespec-nz/a9987a4b", "rulespec-uk/c326d1ac"):
            for valid in (True, False):
                with self.subTest(encoder=encoder, valid=valid):
                    result, calls = run_guard(valid=valid, encoder=encoder)
                    self.assertEqual(result.returncode, 0 if valid else 1, result.stderr)
                    self.assertEqual(len(calls), 4)
                    self.assertIn("--all", calls[-1]["cli"])
                    self.assertEqual(calls[-1]["encoder_ref"], PROPOSED)
                    if not valid:
                        self.assertIn("stale validation_waiver_set_sha256", result.stderr)

    def test_inherited_unmanifested_legacy_module_is_information(self):
        result, calls = run_guard(scenario="legacy")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Inherited manifest audit issues: 1", result.stdout)
        self.assertEqual(len(calls), 4)

    def test_inherited_stale_waiver_manifest_is_information(self):
        result, _ = run_guard(valid=False, inherited=True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Inherited manifest audit issues: 1", result.stdout)

    def test_inherited_jurisdiction_only_manifest_is_information(self):
        result, _ = run_guard(scenario="jurisdiction")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Inherited manifest audit issues: 1", result.stdout)

    def test_new_unmanifested_module_with_pin_change_is_rejected(self):
        result, _ = run_guard(scenario="new-module")
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("New manifest audit issues: 1", result.stderr)
        self.assertIn("uk/statutes/new.yaml", result.stderr)

    def test_binding_validator_adoption_preserves_unchanged_encoder_content(self):
        for encoder in ("rulespec-nz/a9987a4b", "rulespec-uk/c326d1ac"):
            with self.subTest(encoder=encoder):
                result, calls = run_guard(scenario="legacy", encoder=encoder, base_pin=PROPOSED)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertEqual([call["encoder_ref"] for call in calls if "cli" in call], [PROPOSED, PROPOSED])

    def test_inherited_absolute_checkout_path_error_is_information(self):
        result, _ = run_guard(encoder="absolute-path-error")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Inherited manifest audit issues: 1", result.stdout)

    def test_issue_ratchet_preserves_distinct_relative_paths_and_messages(self):
        steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
        shell = next(step["run"] for step in steps if step.get("name") == "Reject manual RuleSpec changes")
        source = shell.split("<<'PYRATCHET'\n", 1)[1].split("\nPYRATCHET", 1)[0]
        code = compile(source, "manifest-ratchet", "exec")
        repository = "/home/runner/work/rulespec-uk/rulespec-uk"
        dependencies = "/home/runner/work/_temp/dependencies"
        read_error = " cannot be read safely: encoder apply manifest exceeds byte limit: "
        cases = []
        for root, marker, base_root in ((repository, "<repository>", "/audit/base/rulespec-uk"),
                                        (dependencies, "<dependencies>", "/audit/base/dependencies")):
            # One base issue plus two distinct head issues: the root embedded
            # in a relative filename must not become the literal placeholder.
            for prefix in ("uk/statutes/x", "uk/statutes/x ", "uk/statutes/x:"):
                cases.append((prefix + marker + "/foo.yaml: issue",
                              prefix + root + "/foo.yaml: issue"))
            cases.append((marker + "/foo.yaml: issue", root + "/foo.yaml: issue"))
            cases.append(("module.yaml" + read_error + marker + "/foo.yaml",
                          "module.yaml" + read_error + root + "/foo.yaml"))
            cases.append(("module.yaml" + read_error + "relative: " + marker + "/foo.yaml",
                          "module.yaml" + read_error + "relative: " + root + "/foo.yaml"))
            cases.append(("module.yaml" + read_error + "relative: " + base_root + "/foo.yaml",
                          "module.yaml" + read_error + "relative: " + root + "/foo.yaml"))
            cases.append(("module.yaml" + read_error + "relative" + read_error + marker + "/foo.yaml",
                          "module.yaml" + read_error + "relative" + read_error + root + "/foo.yaml"))
        cases.extend((
            ("module.yaml: MissingManifest: issue", "module.yaml: StaleManifest: issue"),
            ("module.yaml: issue detail one", "module.yaml: issue detail two"),
        ))
        with tempfile.TemporaryDirectory(prefix="encoder-guard-ratchet-", dir=TEMP_PARENT) as directory:
            before, after = Path(directory) / "base.json", Path(directory) / "head.json"
            args = ["ratchet", str(before), "1", str(after), "1",
                    "/audit/base/rulespec-uk", repository, "/audit/base/dependencies", dependencies]
            for inherited, added in cases:
                with self.subTest(inherited=inherited, added=added):
                    before.write_text(json.dumps({"passed": False, "issues": [inherited]}))
                    after.write_text(json.dumps({"passed": False, "issues": [inherited, added]}))
                    stdout, stderr = io.StringIO(), io.StringIO()
                    with mock.patch.object(sys, "argv", args), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                        with self.assertRaises(SystemExit) as rejection:
                            exec(code, {"__name__": "__main__"})
                    self.assertEqual(rejection.exception.code, 1)
                    self.assertIn("Inherited manifest audit issues: 1", stdout.getvalue())
                    self.assertIn("New manifest audit issues: 1", stderr.getvalue())
                    if added.startswith("uk/statutes/"):
                        self.assertIn(added, stderr.getvalue())
                    if "relative: " in added:
                        self.assertIn(added.split(read_error, 1)[1], stderr.getvalue())
                    self.assertNotIn("Manifest audit ratchet passed", stdout.getvalue())
            # Checkout relocation changes only actual absolute path fields.
            for base_root, head_root in ((args[5], repository), (args[7], dependencies)):
                for prefix in ("", "module.yaml" + read_error,
                               "module.yaml cannot be read safely: encoder apply manifest is not a regular file: ",
                               "module.yaml cannot be read safely: encoder apply manifest exceeds the 1048576-byte safety limit: ",
                               "module.yaml cannot be read safely: Could not safely open encoder apply manifest: "):
                    with self.subTest(prefix=prefix, root=head_root):
                        before.write_text(json.dumps({"passed": False, "issues": [prefix + base_root + "/foo: bar.yaml"]}))
                        after.write_text(json.dumps({"passed": False, "issues": [prefix + head_root + "/foo: bar.yaml"]}))
                        stdout, stderr = io.StringIO(), io.StringIO()
                        with mock.patch.object(sys, "argv", args), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                            exec(code, {"__name__": "__main__"})
                        self.assertIn("Inherited manifest audit issues: 1", stdout.getvalue())
                        self.assertIn("Manifest audit ratchet passed: no new issues.", stdout.getvalue())
                        self.assertEqual(stderr.getvalue(), "")

    def test_audit_integrity_failure_prevents_consumption_inside_status_capture(self):
        result, calls = run_guard(integrity_fail_after=2)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(calls, [], "integrity failure was masked by guard status capture")

    def test_base_corpus_fetch_integrity_failure_prevents_conditional_consumption(self):
        steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
        preparation = next(step for step in steps if step.get("name") == "Prepare protected-base manifest audit")
        source = preparation["run"].split("base_corpus_fetch() {\n", 1)[1].split("\n}", 1)[0]
        with tempfile.TemporaryDirectory(prefix="encoder-guard-base-fetch-", dir=TEMP_PARENT) as directory:
            root = Path(directory)
            integrity = root / "integrity"
            integrity.mkdir()
            (integrity / "check.py").write_text('raise SystemExit("DependencyIntegrityError: fixture drift")\n')
            runtime = root / "runtime/python/bin"
            runtime.mkdir(parents=True)
            marker = root / "consumed"
            executable = runtime / "python3.13"
            executable.write_text(f"#!{sys.executable} -I\nfrom pathlib import Path\nPath({str(marker)!r}).touch()\n")
            executable.chmod(0o755)
            tools = root / "tools"
            tools.mkdir()
            (tools / "python").symlink_to(sys.executable)
            source = source.replace("/opt/axiom-dependency-integrity", str(integrity))
            source = source.replace("/opt/axiom-base-verification", str(root / "runtime"))
            # The step passes the Python version through env, so its script
            # carries no expression.
            self.assertEqual(preparation["env"]["PYTHON_VERSION"], "${{ inputs.python-version }}")
            self.assertNotIn("${{", source)
            for invocation in ("if base_corpus_fetch corpus-fetch; then exit 0; else exit $?; fi",
                               "if ! base_corpus_fetch corpus-fetch --help; then exit 1; fi"):
                with self.subTest(invocation=invocation):
                    result = subprocess.run(["bash", "-c", "set -euo pipefail\nbase_corpus_fetch() {\n" + source + "\n}\n" + invocation],
                                            env={**os.environ, "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
                                                 "PYTHON_VERSION": "3.13"},
                                            capture_output=True, text=True, timeout=10)
                    self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                    self.assertIn("DependencyIntegrityError", result.stderr)
                    self.assertFalse(marker.exists(), "integrity failure was masked by conditional corpus-fetch")

    def test_base_corpus_fetch_runs_the_console_entry_point_and_keeps_its_status(self):
        """corpus-fetch lives in axiom_encode.entrypoint, not axiom_encode.cli.

        Encoders since axiom-encode#1742 dispatch corpus-fetch in the console
        script's target and delegate everything else to axiom_encode.cli,
        whose parser rejects corpus-fetch. Run the real function against a
        stand-in runtime whose modules mirror that split.
        """
        steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
        preparation = next(step for step in steps if step.get("name") == "Prepare protected-base manifest audit")
        source = preparation["run"].split("base_corpus_fetch() {\n", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("axiom_encode.cli", source)
        with tempfile.TemporaryDirectory(prefix="encoder-guard-base-fetch-", dir=TEMP_PARENT) as directory:
            root = Path(directory)
            integrity = root / "integrity"
            integrity.mkdir()
            (integrity / "check.py").write_text("")
            package = root / "stub/axiom_encode"
            package.mkdir(parents=True)
            (package / "__init__.py").write_text("")
            (package / "cli.py").write_text(
                "import sys\n"
                "def main():\n"
                "    if sys.argv[1:2] == ['corpus-fetch']:\n"
                "        raise SystemExit(\"invalid choice: 'corpus-fetch'\")\n"
                "    return 0\n"
            )
            (package / "entrypoint.py").write_text(
                "import sys\n"
                "def main():\n"
                "    argv = sys.argv[1:]\n"
                "    if argv[:1] == ['corpus-fetch']:\n"
                "        if '--help' in argv:\n"
                "            print('usage: axiom-encode corpus-fetch')\n"
                "            return 0\n"
                "        return int(argv[argv.index('--fixture-status') + 1])\n"
                "    from axiom_encode.cli import main as cli_main\n"
                "    return cli_main()\n"
            )
            runtime = root / "runtime/python/bin"
            runtime.mkdir(parents=True)
            # The sealed runtime's interpreter, run exactly as the step does.
            executable = runtime / "python3.13"
            executable.write_text(
                f"#!{sys.executable}\n"
                "import sys\n"
                "args = sys.argv[1:]\n"
                "assert args[:3] == ['-I', '-B', '-c'], args\n"
                "code = args[3]\n"
                "sys.argv = ['-c', *args[4:]]\n"
                f"sys.path.insert(0, {str(root / 'stub')!r})\n"
                "exec(compile(code, '<string>', 'exec'), {'__name__': '__main__'})\n"
            )
            executable.chmod(0o755)
            tools = root / "tools"
            tools.mkdir()
            (tools / "python").symlink_to(sys.executable)
            source = source.replace("/opt/axiom-dependency-integrity", str(integrity))
            source = source.replace("/opt/axiom-base-verification", str(root / "runtime"))
            # The step passes the Python version through env, so its script
            # carries no expression.
            self.assertEqual(preparation["env"]["PYTHON_VERSION"], "${{ inputs.python-version }}")
            self.assertNotIn("${{", source)
            for invocation, status in (
                ("base_corpus_fetch corpus-fetch --help", 0),
                ("base_corpus_fetch corpus-fetch --corpus-path corpus --fixture-status 0", 0),
                ("base_corpus_fetch corpus-fetch --corpus-path corpus --fixture-status 3", 3),
                ("if base_corpus_fetch corpus-fetch --fixture-status 5; then exit 0; else exit $?; fi", 5),
            ):
                with self.subTest(invocation=invocation):
                    result = subprocess.run(["bash", "-c", "set -euo pipefail\nbase_corpus_fetch() {\n" + source + "\n}\n" + invocation],
                                            env={**os.environ, "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
                                                 "PYTHON_VERSION": "3.13"},
                                            capture_output=True, text=True, timeout=10)
                    self.assertEqual(result.returncode, status, result.stdout + result.stderr)
            # The protected-base step's capability probe passes for such an encoder.
            probe = subprocess.run(["bash", "-c", "set -euo pipefail\nbase_corpus_fetch() {\n" + source + "\n}\n"
                                    "if ! base_corpus_fetch corpus-fetch --help >/dev/null 2>&1; then exit 1; fi"],
                                   env={**os.environ, "PATH": str(tools) + os.pathsep + os.environ.get("PATH", ""),
                                        "PYTHON_VERSION": "3.13"},
                                   capture_output=True, text=True, timeout=10)
            self.assertEqual(probe.returncode, 0, probe.stdout + probe.stderr)

    def test_merge_group_audit_uses_protected_base_instead_of_first_parent(self):
        result, calls = run_guard(event="merge_group", scenario="legacy")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        commands = [call["cli"] for call in calls if "cli" in call]
        self.assertEqual(len(commands), 2)
        for command in commands:
            self.assertEqual(command[command.index("--base-ref") + 1], BASE)
        self.assertEqual(commands[0][commands[0].index("--head-ref") + 1], BASE)
        self.assertEqual(commands[1][commands[1].index("--head-ref") + 1], HEAD)

    def test_other_validation_modes_preserve_changed_manifest_behavior(self):
        for mode in ("changed", "changed-corpus-toolchain-bump", "full-push"):
            with self.subTest(mode=mode):
                result, calls = run_guard(mode=mode, valid=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertNotIn("--all", calls[-1]["cli"])
                args = calls[-1]["cli"]
                self.assertEqual(args[args.index("--base-ref") + 1], BASE)
                self.assertEqual(args[args.index("--head-ref") + 1], HEAD)

    def test_selection_precedes_manifest_guard_and_module_validation(self):
        steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
        names = [step.get("name") for step in steps]
        selection = names.index("Select RuleSpec validation targets")
        guard = names.index("Reject manual RuleSpec changes")
        validation = names.index("Validate RuleSpec YAML")
        self.assertLess(selection, guard)
        self.assertLess(guard, validation)

    def test_protected_base_audit_preparation_uses_bound_base_refs(self):
        workflow = yaml.safe_load(WORKFLOW.read_text())
        outputs = workflow["jobs"]["shards"]["outputs"]
        for name in ("base_encoder_verifier", "base_verifier_encode_ref", "base_axiom_encode_ref"):
            self.assertEqual(outputs[name], "${{ steps.dependency_inputs.outputs.%s }}" % name)
        steps = workflow["jobs"]["validate"]["steps"]
        preparation = next(step for step in steps if step.get("name") == "Prepare protected-base manifest audit")
        self.assertIn("dependency_pins_changed == 'true'", preparation["if"])
        self.assertEqual(preparation["working-directory"], "${{ runner.temp }}")
        self.assertEqual(preparation["env"]["BASE_ENCODER_REF"], "${{ needs.shards.outputs.base_verifier_encode_ref }}")
        self.assertEqual(preparation["env"]["BASE_CORPUS_REF"], "${{ needs.shards.outputs.base_axiom_corpus_ref }}")
        source = preparation["run"]
        for fragment in ('checkout --detach "$BASE_SHA"', 'axiom-encode:$BASE_ENCODER_REF',
                         'axiom-corpus:$BASE_CORPUS_REF', '--require-hashes --no-deps -r "$locked"',
                         'base-encoder "$base_dependencies/axiom-encode" repository',
                         'base-corpus "$base_dependencies/axiom-corpus" repository',
                         'base-verification-runtime /opt/axiom-base-verification runtime'):
            self.assertIn(fragment, source)
        self.assertLess(steps.index(preparation), next(i for i, step in enumerate(steps)
                       if step.get("name") == "Reject manual RuleSpec changes"))

    def test_a_held_base_is_audited_with_its_hold_and_floor(self):
        """rulespec-us#3974: the base audit needs the encoder that can read the base tree."""
        def report(*issues):
            return {"status": int(bool(issues)), "payload": {"passed": not issues, "issues": list(issues)}}

        standing = [f"us/{n}.json is not an encoder apply manifest" for n in range(3)]
        stopped = "receipt.json retired source metadata change set is invalid"
        cases = (
            # Inherited issues pass, and so does a head that has fewer.
            (report(*standing), report(*standing), 0, "3 at the protected base, 3 at the proposed tree"),
            (report(*standing), report(*standing[:1]), 0, "3 at the protected base, 1 at the proposed tree"),
            # One new issue among the standing ones is still new.
            (report(*standing), report(*standing, "us/new.json is unsigned"), 1, "New manifest audit issues: 1"),
            # A proposed older hold that cannot read the tree stops early; its
            # single issue is not at the base, so it cannot hide the others.
            (report(*standing), report(stopped), 1, "New manifest audit issues: 1"),
            # The fault: a base audit that stops early inherits nothing. It
            # fails closed, and the log now names the reason.
            (report(stopped), report(*standing), 1, "only at the protected base: (('literal', 'receipt.json"),
        )
        for before, after, status, text in cases:
            result, calls = run_guard(base_verifier="main", audit_results={"base": before, "head": after})
            self.assertEqual(result.returncode, status, result.stdout + result.stderr)
            self.assertIn(text, result.stdout + result.stderr)
            self.assertEqual([call["encoder_ref"] for call in calls if "cli" in call], ["a" * 40, PROPOSED])
        # A base runtime that fails or prints no report is never an empty base.
        for broken in ({"status": 2, "raw": ""}, {"status": 1, "raw": "Traceback"},
                       {"status": 0, "payload": {"passed": True, "issues": standing}}):
            result, _ = run_guard(base_verifier="main", audit_results={"base": broken, "head": report(*standing)})
            self.assertEqual(result.returncode, 1, result.stdout)
            self.assertIn("ManifestAuditError", result.stderr)

    def test_issue_ratchet_accepts_exactly_head_subsets_and_rejects_invalid_results(self):
        steps = yaml.safe_load(WORKFLOW.read_text())["jobs"]["validate"]["steps"]
        shell = next(step["run"] for step in steps if step.get("name") == "Reject manual RuleSpec changes")
        self.assertIn("<<'PYRATCHET'", shell)
        source = shell.split("<<'PYRATCHET'\n", 1)[1].split("\nPYRATCHET", 1)[0]
        code = compile(source, "manifest-ratchet", "exec")
        with tempfile.TemporaryDirectory(prefix="encoder-guard-ratchet-", dir=TEMP_PARENT) as directory:
            before, after = Path(directory) / "base.json", Path(directory) / "head.json"
            def check(base, head, base_status=None, head_status=None):
                before.write_text(json.dumps(base))
                after.write_text(json.dumps(head))
                args = ["ratchet", str(before), str(int(not base["passed"])) if base_status is None else base_status,
                        str(after), str(int(not head["passed"])) if head_status is None else head_status,
                        "base/repository", "head/repository", "base/dependencies", "head/dependencies"]
                with mock.patch.object(sys, "argv", args), contextlib.redirect_stdout(io.StringIO()), contextlib.redirect_stderr(io.StringIO()):
                    try:
                        exec(code, {"__name__": "__main__"})
                    except SystemExit as exc:
                        return exc.code
                return 0
            for base_bits in range(8):
                for head_bits in range(8):
                    base = {f"relative/module-{i}.yaml: issue" for i in range(3) if base_bits & (1 << i)}
                    head = {f"relative/module-{i}.yaml: issue" for i in range(3) if head_bits & (1 << i)}
                    with self.subTest(base=base_bits, head=head_bits):
                        self.assertEqual(check({"passed": not base, "issues": sorted(base)},
                                               {"passed": not head, "issues": sorted(head)}), 0 if head <= base else 1)
            accepted = {"passed": True, "issues": []}
            for invalid, status in (({"passed": True, "issues": ["issue"]}, "0"),
                                    ({"passed": False, "issues": []}, "1"),
                                    ({"passed": False, "issues": [42]}, "1"),
                                    ({"passed": False, "issues": [""]}, "1"),
                                    (accepted, "2"), (accepted, "1")):
                self.assertNotEqual(check(invalid, accepted, base_status=status), 0)
                self.assertNotEqual(check(accepted, invalid, head_status=status), 0)


def audit_report(issues, *, status=None):
    return {"payload": {"passed": not issues, "issues": issues},
            "status": int(bool(issues)) if status is None else status}


class Pre1883ManifestBridgeTests(unittest.TestCase):
    """The old encoder supplies base verdicts; only the normal ratchet admits them."""

    @staticmethod
    def reports(base=None, bridge=None, head=None):
        return {"base": audit_report([PRE1883_IDENTITY_ISSUE] if base is None else base),
                "bridge": audit_report([] if bridge is None else bridge),
                "head": audit_report([] if head is None else head)}

    def test_live_shape_inherits_all_18_v1_manifest_issues(self):
        issues = [f".axiom/encoding-manifests/il/statutes/bootstrap-{i}.json is not an encoder apply manifest"
                  for i in range(18)]
        result, calls = run_guard(base_ancestry=1, head_ancestry=0,
                                  audit_results=self.reports(bridge=issues, head=issues))
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("Inherited manifest audit issues: 18", result.stdout)
        self.assertIn("Manifest audit ratchet passed: no new issues.", result.stdout)
        self.assertEqual(result.stderr, "")
        self.assertEqual(result.stdout.count("used the pre-#1883 attestation bridge"), 1)
        commands = [call["cli"] for call in calls if "cli" in call]
        self.assertEqual(len(commands), 3)
        original, retry, head = commands
        expected_index = original.index("--expected-encoder-checkout")
        self.assertEqual(retry, original[:expected_index] + original[expected_index + 2:])
        self.assertIn("--expected-encoder-checkout", head)
        supervisors = [call["supervisor"] for call in calls if "supervisor" in call]
        self.assertEqual(supervisors[0][:supervisors[0].index("--") + 2],
                         supervisors[1][:supervisors[1].index("--") + 2])

    def test_only_pre_base_to_post_head_may_bridge(self):
        # Both-pre is the validator-only repin that passes today on the inherited
        # identity key. Both-post and post-to-pre must preserve that same path.
        for base, head in ((1, 1), (0, 0), (0, 1)):
            with self.subTest(base_contains=base, head_contains=head):
                result, calls = run_guard(base_ancestry=base, head_ancestry=head,
                                          base_pin=PROPOSED if base == head == 1 else BASE,
                                          audit_results=self.reports(head=[PRE1883_IDENTITY_ISSUE]))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Inherited manifest audit issues: 1", result.stdout)
                self.assertNotIn("attestation bridge", result.stdout)
                commands = [call["cli"] for call in calls if "cli" in call]
                self.assertEqual(len(commands), 2)
                self.assertTrue(all("--expected-encoder-checkout" in command for command in commands))

    def test_base_before_1859_never_bridges(self):
        # An encoder pinned before #1859 has no encoder Git metadata check, so its
        # base audit and provisioner keep the existing path even when the head
        # encoder contains the fix.
        for base, head in ((1, 0), (1, 1), (0, 0), (0, 1)):
            with self.subTest(base_contains_fix=base, head_contains_fix=head):
                result, calls = run_guard(base_bug_ancestry=1, base_ancestry=base, head_ancestry=head,
                                          audit_results=self.reports(head=[PRE1883_IDENTITY_ISSUE]))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Inherited manifest audit issues: 1", result.stdout)
                self.assertNotIn("attestation bridge", result.stdout)
                commands = [call["cli"] for call in calls if "cli" in call]
                self.assertEqual(len(commands), 2)
                self.assertTrue(all("--expected-encoder-checkout" in command for command in commands))

    def test_ancestry_errors_fail_before_either_audit(self):
        for bug, base, head in ((0, 2, 0), (0, 128, 0), (0, 1, 2), (0, 0, 128), (2, 1, 0), (128, 1, 0)):
            with self.subTest(bug_status=bug, base_status=base, head_status=head):
                result, calls = run_guard(base_bug_ancestry=bug, base_ancestry=base, head_ancestry=head)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("ManifestAuditError", result.stderr)
                self.assertIn("ancestry check failed", result.stderr)
                self.assertEqual(calls, [])

    def test_bridge_predicate_execution_failure_fails_closed(self):
        result, calls = run_guard(base_ancestry=1, head_ancestry=0,
                                  audit_results=self.reports(), bridge_predicate_status=2)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("ManifestAuditError: base bridge predicate failed", result.stderr)
        self.assertEqual(len([call for call in calls if "cli" in call]), 1)
        self.assertNotIn("Manifest audit ratchet passed", result.stdout)

    def test_retry_rechecks_dependency_integrity_before_consuming_base(self):
        result, calls = run_guard(base_ancestry=1, head_ancestry=0,
                                  audit_results=self.reports(), integrity_fail_after=3)
        self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn("DependencyIntegrityError", result.stderr)
        self.assertIn("ManifestAuditError", result.stderr)
        self.assertEqual(len([call for call in calls if "cli" in call]), 1)
        self.assertNotIn("Manifest audit ratchet passed", result.stdout)

    def test_other_single_base_issue_does_not_bridge(self):
        result, calls = run_guard(base_ancestry=1, head_ancestry=0,
                                  audit_results=self.reports(base=["another base issue"], head=["head-only issue"]))
        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
        self.assertIn("New manifest audit issues: 1", result.stderr)
        self.assertNotIn("attestation bridge", result.stdout)
        self.assertEqual(len([call for call in calls if "cli" in call]), 2)

    def test_invalid_or_inconsistent_retry_fails_with_manifest_audit_error(self):
        invalid = [
            {"raw": "not JSON", "status": 1},
            {"payload": {"passed": True, "issues": []}, "status": 1},
            {"payload": {"passed": False, "issues": ["inherited"]}, "status": 0},
            {"payload": {"passed": True, "issues": []}, "status": 2},
            {"payload": {"passed": False, "issues": [42]}, "status": 1},
        ]
        for retry in invalid:
            with self.subTest(retry=retry):
                reports = self.reports()
                reports["bridge"] = retry
                result, _ = run_guard(base_ancestry=1, head_ancestry=0, audit_results=reports)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("ManifestAuditError", result.stderr)
                self.assertNotIn("Manifest audit ratchet passed", result.stdout)

    def test_identity_or_attestation_failure_in_retry_fails_closed(self):
        unavailable = "running axiom-encode checkout identity is unavailable: "
        attestation = ("Cannot apply generated RuleSpec: the trusted-runtime marker is set "
                       "but the runtime attestation is unreadable at /opt/x/runtime-attestation.json: denied")
        for issue in (PRE1883_IDENTITY_ISSUE,
                      "Cannot verify the running pinned encoder identity: " + unavailable + attestation,
                      ".axiom/encoding-manifests/us/a.json cannot verify pinned encoder identity: " + unavailable + attestation):
            with self.subTest(issue=issue):
                # Even an identical head issue must never bless a failed retry.
                result, _ = run_guard(base_ancestry=1, head_ancestry=0,
                                      audit_results=self.reports(bridge=[issue], head=[issue]))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("ManifestAuditError", result.stderr)
                self.assertIn("identity or attestation failure", result.stderr)
                self.assertNotIn("Inherited manifest audit issues", result.stdout)

    # These issues name identity or attestation in a filename or a field, and each describes a manifest rather than the
    # running encoder.
    ORDINARY_ISSUES_NAMING_IDENTITY = (
        ".axiom/encoding-manifests/identity-cards.json is not an encoder apply manifest",
        ".axiom/encoding-manifests/attestation.json is not an encoder apply manifest",
        ".axiom/encoding-manifests/us/a.json replacement receipt identity is stale",
        ".axiom/encoding-manifests/us/a.json has invalid source_attestation: bad root",
    )

    def test_inherited_manifest_issue_naming_identity_or_attestation_stays_inherited(self):
        for issue in self.ORDINARY_ISSUES_NAMING_IDENTITY:
            with self.subTest(issue=issue):
                result, _ = run_guard(base_ancestry=1, head_ancestry=0,
                                      audit_results=self.reports(bridge=[issue], head=[issue]))
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("Inherited manifest audit issues", result.stdout)
                self.assertNotIn("identity or attestation failure", result.stderr)

    def test_new_head_issue_naming_identity_or_attestation_still_fails(self):
        for issue in self.ORDINARY_ISSUES_NAMING_IDENTITY:
            with self.subTest(issue=issue):
                result, _ = run_guard(base_ancestry=1, head_ancestry=0,
                                      audit_results=self.reports(bridge=[], head=[issue]))
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("New manifest audit issues", result.stdout + result.stderr)

    def test_ordinary_mode_never_checks_ancestry_or_uses_bridge(self):
        result, calls = run_guard(mode="changed", base_ancestry=128, head_ancestry=128,
                                  audit_results=self.reports())
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        commands = [call["cli"] for call in calls if "cli" in call]
        self.assertEqual(len(commands), 1)
        self.assertIn("--expected-encoder-checkout", commands[0])
        self.assertNotIn("--all", commands[0])
        self.assertNotIn("--json", commands[0])
        self.assertNotIn("attestation bridge", result.stdout)

    def test_bridge_predicate_accepts_only_the_exact_singleton_json(self):
        source = compile(heredoc(step_source("Reject manual RuleSpec changes"), "PYBASEBRIDGE"),
                         "base-bridge-predicate", "exec")
        payloads = [
            ({"passed": False, "issues": [PRE1883_IDENTITY_ISSUE]}, 0),
            ({"passed": False, "issues": [PRE1883_IDENTITY_ISSUE + " "]}, 1),
            ({"passed": False, "issues": [PRE1883_IDENTITY_ISSUE, "other"]}, 1),
            ({"passed": False, "issues": [PRE1883_IDENTITY_ISSUE] * 2}, 1),
            ({"passed": True, "issues": [PRE1883_IDENTITY_ISSUE]}, 1),
            ({"passed": False, "issues": []}, 1), ([], 1),
        ]
        with tempfile.TemporaryDirectory(prefix="encoder-guard-bridge-predicate-", dir=TEMP_PARENT) as directory:
            path = Path(directory) / "base.json"
            for payload, expected in payloads:
                with self.subTest(payload=payload):
                    path.write_text(json.dumps(payload))
                    with mock.patch.object(sys, "argv", ["bridge", str(path)]):
                        with self.assertRaises(SystemExit) as result:
                            exec(source, {"__name__": "__main__"})
                    self.assertEqual(result.exception.code, expected)
            path.write_text("not JSON")
            with mock.patch.object(sys, "argv", ["bridge", str(path)]):
                with self.assertRaises(SystemExit) as result:
                    exec(source, {"__name__": "__main__"})
            self.assertEqual(result.exception.code, 1)

    def test_bridged_ratchet_accepts_exactly_head_subsets_of_retry_issues(self):
        shell = step_source("Reject manual RuleSpec changes")
        codes = {label: compile(heredoc(shell, label), label, "exec")
                 for label in ("PYBASEBRIDGE", "PYBRIDGEIDENTITY", "PYRATCHET")}
        with tempfile.TemporaryDirectory(prefix="encoder-guard-bridge-property-", dir=TEMP_PARENT) as directory:
            before, after = Path(directory) / "base.json", Path(directory) / "head.json"
            for base_bits in range(8):
                for head_bits in range(8):
                    base = {f"relative/module-{i}.yaml: issue" for i in range(3) if base_bits & (1 << i)}
                    head = {f"relative/module-{i}.yaml: issue" for i in range(3) if head_bits & (1 << i)}
                    with self.subTest(base=base_bits, head=head_bits):
                        before.write_text(json.dumps(audit_report([PRE1883_IDENTITY_ISSUE])["payload"]))
                        with mock.patch.object(sys, "argv", ["bridge", str(before)]):
                            with self.assertRaises(SystemExit) as selected:
                                exec(codes["PYBASEBRIDGE"], {"__name__": "__main__"})
                        self.assertEqual(selected.exception.code, 0)
                        # This is the supervised retry result, replacing the
                        # identity-only report before the unchanged comparison.
                        before.write_text(json.dumps(audit_report(sorted(base))["payload"]))
                        after.write_text(json.dumps(audit_report(sorted(head))["payload"]))
                        with mock.patch.object(sys, "argv", ["identity", str(before)]):
                            exec(codes["PYBRIDGEIDENTITY"], {"__name__": "__main__"})
                        args = ["ratchet", str(before), str(int(bool(base))), str(after), str(int(bool(head))),
                                "/base/repository", "/head/repository", "/base/dependencies", "/head/dependencies"]
                        status = 0
                        stdout, stderr = io.StringIO(), io.StringIO()
                        with mock.patch.object(sys, "argv", args), contextlib.redirect_stdout(stdout), contextlib.redirect_stderr(stderr):
                            try:
                                exec(codes["PYRATCHET"], {"__name__": "__main__"})
                            except SystemExit as exc:
                                status = exc.code
                        self.assertEqual(status, 0 if head <= base else 1)
                        self.assertIn(f"Inherited manifest audit issues: {len(head & base)}", stdout.getvalue())
                        if head - base:
                            self.assertIn(f"New manifest audit issues: {len(head - base)}", stderr.getvalue())


class RetiredApplyTests(unittest.TestCase):
    """Exercise the planned key change with synthetic roots and frozen bytes."""

    minimum = "c7fe642eee36ba4e1a766d3eae8a9f3bb31b9ed3"
    commit = "c" * 40
    cutoff = "d" * 40
    repository = "TheAxiomFoundation/rulespec-fixture"
    active, first, second = (base64.b64encode(bytes([n]) * 32).decode() for n in range(3))
    inventory = json.dumps({
        "schema": "axiom-encode/retired-apply-inventory/v1",
        "repositories": [{"repository": repository, "cutoff_commit": cutoff, "artifacts": [{
            "path": ".axiom/encoding-manifests/fixture.json", "sha256": "1" * 64,
            "covered_files": [{"path": "fixture.yaml", "sha256": "2" * 64}],
        }]}],
    }).encode() + b"\n"
    pins = {
        "retired_apply_commit": commit,
        "retired_apply_sha256": hashlib.sha256(inventory).hexdigest(),
        "retired_apply_roots": f"{first} {second}",
    }

    @classmethod
    def setUpClass(cls):
        steps = {step.get("name"): step for step in workflow_steps()}
        provision = steps["Provision protected verification supervisor"]
        assert provision["working-directory"] == "${{ env.AXIOM_DEPENDENCY_ROOT }}/axiom-encode"
        head = provision["run"]
        base = steps[BASE_PREPARATION_STEP]["run"]
        cls.audit = steps["Reject manual RuleSpec changes"]["run"]
        cls.head = (head[:head.index("CGO_ENABLED=0 go build")]
                    + head[head.index("retired_root_args=()"):head.index("\nsudo chown")])
        # Exercise both states even after the owner fills in the literal pins.
        for name in cls.pins:
            cls.head, count = re.subn(rf"^readonly {name}='[^'\n]*'$", f"readonly {name}=''",
                                      cls.head, flags=re.MULTILINE)
            assert count == 1, name
        assert base.index("# retired-apply-base-gate-end") < base.index("add base-rules")
        cls.base = (marked_source(base, "retired-apply-base-gate")
                    + base[base.index("# retired-root-base-gate-start"):base.index("sudo rm -rf /opt/axiom-base-verification")]
                    + marked_source(base, "base-runtime-provision"))

    def setUp(self):
        temp = tempfile.TemporaryDirectory(prefix="retired-apply-")
        self.addCleanup(temp.cleanup)
        self.directory = Path(temp.name)
        self.path = self.directory / "retired-apply.json"
        self.runner_temp = self.directory / "runner temp"
        self.runner_temp.mkdir()
        self.env = {
            "PATH": os.defpath, "PYTHON": sys.executable, "RUNNER_TEMP": str(self.runner_temp),
            "BASE_DEPENDENCY_ROOT": "/base deps", "base_dependencies": "/base deps",
            "base_rules": "/base rules", "audit_root": "/audit", "BASE_ENCODER_REF": BASE,
            "TRUST_APPLY_ROOT": self.active, "TRUST_EVAL_ROOT": "eval", "TRUST_CORPUS_RELEASE_ROOT": "corpus",
            "TRUST_RETIRED_CORPUS_RELEASE_ROOT": "earlier", "GITHUB_REPOSITORY": self.repository,
            "GITHUB_SHA": HEAD, "GITHUB_WORKSPACE": "/workspace", "AXIOM_DEPENDENCY_ROOT": "/deps",
            "DEPENDENCY_PINS_CHANGED": "false", "MINIMUM": self.minimum,
        }

    def probe(self, source, *, payload=None, **env):
        # Run the actual digest check and exclusive creation in a fresh temp
        # directory. Capture the external operations as arguments only.
        source = (source.replace('sudo "$(command -v python)" -I -c', '"$PYTHON" -I -c')
                  .replace('sudo "$(command -v python)"', 'record provision')
                  .replace('python -I /opt/axiom-dependency-integrity/check.py verify', ':')
                  .replace("/opt/axiom-dependency-integrity", str(self.directory))
                  .replace('python -I -c', '"$PYTHON" -I -c'))
        shell = r'''
            set -euo pipefail
            umask 077
            record() { local label="$1"; shift; printf "$label=%s\n" "$@"; }
            curl() {
              printf '%s\n' "$@" > curl.args
              printf 'fetch=%s\n' "${!#}" >&2
              while (( $# )) && [[ "$1" != --output ]]; do shift; done
              if (( $# )); then
                test -f "$2"
                cat > "$2"
              else
                cat
              fi
              return "${CURL_STATUS:-0}"
            }
            git() {
              case "$*" in
                "--no-replace-objects merge-base --is-ancestor $MINIMUM HEAD") return "$STATUS" ;;
                "-C /base deps/axiom-encode merge-base --is-ancestor $MINIMUM $BASE_ENCODER_REF") return "$STATUS" ;;
                "-C /base deps/axiom-encode merge-base --is-ancestor b9d376684cfb5e86202daa3451b8fc716703ed19 $BASE_ENCODER_REF") return 0 ;;
                "-C /base rules remote set-url origin "*) record origin "${!#}" ;;
                *) echo "unexpected git $*" >&2; return 99 ;;
              esac
            }
            run_generated_guard() { record guard "$@"; }
        '''
        response = self.directory / "response"
        response.write_bytes(self.inventory if payload is None else payload)
        with response.open("rb") as stream:
            result = subprocess.run(["bash", "-c", shell + source], cwd=self.directory,
                                    env={**self.env, "STATUS": "0", **env}, timeout=15,
                                    stdin=stream, capture_output=True, text=True)
        self.assertEqual(list(self.runner_temp.iterdir()), [])
        return result

    def configured(self, **overrides):
        source = self.head
        for name, value in {**self.pins, **overrides}.items():
            literal = f"readonly {name}=''"
            self.assertEqual(source.count(literal), 1)
            source = source.replace(literal, f"readonly {name}='{value}'")
        return source

    def check_command(self, result, *, base=False, enabled=False, corpus=True):
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        expected = (["-I", "-B", "/base deps/axiom-encode/scripts/provision_verification_supervisor.py",
                     "--destination", "/opt/axiom-base-verification", "--supervisor", "/audit/supervisor",
                     "--site-packages", "/audit/site-packages"] if base else
                    ["-I", "scripts/provision_verification_supervisor.py", "--destination", "/opt/axiom-verification",
                     "--supervisor", str(self.runner_temp / "axiom-encode-signing-supervisor"),
                     "--site-packages", str(self.runner_temp / "axiom-verification-site-packages")])
        expected += ["--apply-root", self.active, "--eval-root", "eval", "--corpus-release-root", "corpus"]
        if corpus:
            expected += ["--retired-corpus-release-root", "earlier"]
        if enabled:
            expected += ["--retired-apply-root", self.first, "--retired-apply-root", self.second,
                         "--retired-apply-inventory", str(self.path)]
        expected += ["--git", "git"]
        self.assertEqual([line.split("=", 1)[1] for line in result.stdout.splitlines()
                          if line.startswith("provision=")], expected)

    def test_each_required_root_must_be_nonempty(self):
        names = ("TRUST_APPLY_ROOT", "TRUST_EVAL_ROOT", "TRUST_CORPUS_RELEASE_ROOT")
        for missing in itertools.product((False, True), repeat=len(names)):
            with self.subTest(missing=missing):
                result = self.probe(self.head, **{name: "" for name, empty in zip(names, missing) if empty})
                self.assertEqual(result.returncode == 0, not any(missing))
                self.assertEqual("provision=" in result.stdout, not any(missing))

    def test_empty_preserves_both_commands(self):
        for earlier in ("", "earlier"):
            env = {"TRUST_RETIRED_CORPUS_RELEASE_ROOT": earlier, "STATUS": "99"}
            head = self.probe(self.head, **env)
            self.check_command(head, corpus=bool(earlier))
            self.assertEqual(head.stderr, "")
            self.assertFalse(self.path.exists())
            self.check_command(self.probe(self.base, **env), base=True, corpus=bool(earlier))

    def test_pinned_bytes_and_roots_reach_both_provisioners(self):
        head = self.probe(self.configured())
        self.check_command(head, enabled=True)
        self.assertEqual(head.stderr, f"fetch=https://raw.githubusercontent.com/TheAxiomFoundation/.github/"
                                      f"{self.commit}/.github/retired-apply-inventory.json\n")
        self.assertEqual(self.path.read_bytes(), self.inventory)
        self.assertEqual(self.path.stat().st_mode & 0o777, 0o444)
        self.assertEqual(self.path.with_suffix(".json.roots").stat().st_mode & 0o777, 0o444)
        self.assertIn('sudo "$(command -v python)" -I -c', self.head)
        base = self.probe(self.base)
        self.check_command(base, base=True, enabled=True)
        self.assertIn("origin=https://github.com/" + self.repository, base.stdout)

    def test_inventory_fetch_retries_to_a_runner_temp_file(self):
        result = self.probe(self.configured())
        self.assertEqual(result.returncode, 0, result.stderr)
        args = (self.directory / "curl.args").read_text().splitlines()
        self.assertEqual(args[:-2], [
            "--disable", "--fail", "--silent", "--show-error", "--location", "--proto", "=https",
            "--tlsv1.2", "--max-time", "60", "--retry", "5", "--retry-all-errors", "--retry-delay", "5", "--output",
        ])
        self.assertEqual(Path(args[-2]).parent, self.runner_temp)

    def check_failed_fetch(self, status):
        result = self.probe(self.configured(), CURL_STATUS=str(status))
        self.assertEqual(result.returncode, status)
        self.assertFalse(self.path.exists())
        self.assertFalse(self.path.with_suffix(".json.roots").exists())
        self.assertNotIn("provision=", result.stdout)

    def test_failed_fetch_never_installs_even_digest_matching_bytes(self):
        self.check_failed_fetch(28)

    def test_caller_cannot_set_or_override_pins(self):
        inputs = yaml.safe_load(WORKFLOW.read_text())[True]["workflow_call"]["inputs"]
        hostile = {name: "untrusted" for name in self.pins}
        for name in hostile:
            self.assertNotIn(name, inputs)
            self.assertNotIn(name.replace("_", "-"), inputs)
        self.check_command(self.probe(self.head, **hostile))
        self.check_command(self.probe(self.configured(), **hostile), enabled=True)
        self.check_command(self.probe(self.base, **hostile), base=True, enabled=True)

    def test_incomplete_or_malformed_pins_fail_before_fetch(self):
        for name, value in self.pins.items():
            for overrides in ({name: ""}, {key: "" for key in self.pins if key != name}, {name: value + "!"}):
                with self.subTest(overrides=overrides):
                    result = self.probe(self.configured(**overrides))
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn("public roots together", result.stderr)
                    self.assertNotIn("fetch=", result.stderr)
                    self.assertNotIn("provision=", result.stdout)

    def test_wrong_digest_precedes_parsing_and_installation(self):
        result = self.probe(self.configured(), payload=b"malformed JSON")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("SHA-256 mismatch", result.stderr)
        self.assertNotIn("provision=", result.stdout)
        self.assertFalse(self.path.exists())

    def test_inventory_over_16_mib_fails_even_with_matching_digest(self):
        payload = b" " * (16 * 1024 * 1024 + 1)
        result = self.probe(self.configured(retired_apply_sha256=hashlib.sha256(payload).hexdigest()), payload=payload)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("inventory size or SHA-256 mismatch", result.stderr)
        self.assertNotIn("provision=", result.stdout)
        self.assertFalse(self.path.exists())

    def test_existing_symlink_is_never_followed(self):
        target = self.directory / "untrusted"
        self.path.symlink_to(target)
        result = self.probe(self.configured())
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(target.exists())
        self.assertNotIn("provision=", result.stdout)

    def test_old_head_or_ancestry_error_stops_before_fetch(self):
        for status in ("1", "128"):
            result = self.probe(self.configured(), STATUS=status)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(f"axiom-encode #1903 ({self.minimum})", result.stderr)
            self.assertNotIn("fetch=", result.stderr)
            self.assertNotIn("provision=", result.stdout)

    def test_old_base_skips_only_retired_apply_and_ancestry_errors_fail(self):
        self.check_command(self.probe(self.configured()), enabled=True)
        older = self.probe(self.base, STATUS="1")
        self.check_command(older, base=True)
        self.assertIn(f"::notice::Base encoder {BASE} predates axiom-encode #1903", older.stdout)
        error = self.probe(self.base, STATUS="128")
        self.assertNotEqual(error.returncode, 0)
        self.assertIn("#1903 ancestry check failed", error.stderr)
        self.assertNotIn("provision=", error.stdout)

    @staticmethod
    def pem(raw):
        der = bytes.fromhex("302a300506032b6570032100") + raw
        return "-----BEGIN PUBLIC KEY-----\n" + base64.b64encode(der).decode() + "\n-----END PUBLIC KEY-----"

    def test_active_root_cannot_be_retired(self):
        pem = self.pem(base64.b64decode(self.second))
        for active in (self.second, pem, pem.replace("\n", "\\n")):
            result = self.probe(self.configured(), TRUST_APPLY_ROOT=active)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("matches the active key", result.stderr)
            self.assertNotIn("provision=", result.stdout)
            self.assertFalse(self.path.exists())

    def check_bad_length(self, raw, kind):
        encoded = self.pem(raw) if kind == "pem" else base64.b64encode(raw).decode()
        if kind == "retired":
            result = self.probe(self.configured(retired_apply_roots=encoded))
            self.assertIn("Invalid retired apply public root", result.stderr)
        else:
            result = self.probe(self.configured(), TRUST_APPLY_ROOT=encoded)
            self.assertIn("Active apply public key must be exactly 32 bytes", result.stderr)
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn("provision=", result.stdout)
        self.assertFalse(self.path.exists())

    def test_retired_root_must_be_32_bytes(self):
        for size in (31, 33):
            with self.subTest(size=size):
                self.check_bad_length(bytes(size), "retired")

    def test_active_key_must_be_32_bytes(self):
        for size, kind in itertools.product((31, 33), ("raw", "pem")):
            with self.subTest(size=size, kind=kind):
                self.check_bad_length(bytes(size), kind)

    def test_failed_downloads_and_invalid_lengths_never_install_inventory(self):
        try:
            from hypothesis import given, settings, strategies as st
        except ModuleNotFoundError as exc:
            if exc.name != "hypothesis":
                raise
            self.skipTest("Hypothesis is installed in CI")

        @settings(max_examples=12, deadline=None, database=None)
        @given(st.integers(1, 255), st.binary(min_size=1, max_size=128).filter(lambda raw: len(raw) != 32),
               st.sampled_from(("raw", "pem", "retired")))
        def check(status, raw, kind):
            self.check_failed_fetch(status)
            self.check_bad_length(raw, kind)

        check()

    def test_head_audits_never_pass_retrospective(self):
        self.assertNotIn("--retrospective", self.audit)
        branch = self.audit[self.audit.index('if [ "$DEPENDENCY_PINS_CHANGED" != "true" ]'):
                            self.audit.index("# encoder-floor-ratchet-start")]
        self.check_command(self.probe(self.configured()), enabled=True)
        for event in ("pull_request", "pull_request_target", "merge_group", "push", "schedule", "workflow_dispatch"):
            for head in (HEAD, self.cutoff):
                with self.subTest(event=event, head=head):
                    result = self.probe(branch.replace("${{ github.event_name }}", event), GITHUB_SHA=head)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    args = ["/opt/axiom-verification", "/workspace", "/deps", head]
                    self.assertEqual(result.stdout.splitlines(), ["guard=" + arg for arg in args])


class Pre1883AttestationProvisioningTests(unittest.TestCase):
    def setUp(self):
        self.preparation = step_source(BASE_PREPARATION_STEP)
        self.source_fragment = marked_source(self.preparation, "pre1883-attestation-source")
        self.provision_fragment = marked_source(self.preparation, "base-runtime-provision")
        directory = tempfile.TemporaryDirectory(prefix="encoder-guard-attestation-source-", dir=TEMP_PARENT)
        self.addCleanup(directory.cleanup)
        self.root = root = Path(directory.name)
        self.origin = root / "origin"
        git(root, "init", "-q", "-b", "main", str(self.origin))
        (self.origin / "pyproject.toml").write_text('version = "0.1.0"\n')
        git(self.origin, "add", "pyproject.toml")
        git(self.origin, "commit", "-q", "-m", "version bump")
        self.bump = git(self.origin, "rev-parse", "HEAD")
        git(self.origin, "commit", "-q", "--allow-empty", "-m", "base pin")
        self.pin = git(self.origin, "rev-parse", "HEAD")
        git(self.origin, "commit", "-q", "--allow-empty", "-m", "later main")
        self.main = git(self.origin, "rev-parse", "HEAD")
        self.dependencies = root / "dependencies with spaces"
        self.head = self.dependencies / "axiom-encode"
        self.head.mkdir(parents=True)
        git(self.head, "init", "-q")
        git(self.head, "fetch", "-q", "--no-tags", str(self.origin), "+refs/heads/main:refs/remotes/origin/main")
        # A detached HEAD can predate the base. The authenticated main objects
        # must survive the clone so the provisioner can walk base version history.
        git(self.head, "checkout", "-q", "--detach", self.bump)
        self.audit = root / "audit with spaces"
        self.audit.mkdir()
        self.tools = root / "tools"
        self.tools.mkdir()
        (self.tools / "python").symlink_to(sys.executable)
        sudo = self.tools / "sudo"
        sudo.write_text('#!/bin/sh\nexec "$@"\n')
        sudo.chmod(0o755)
        self.integrity = root / "integrity"
        self.integrity.mkdir()
        (self.integrity / "check.py").write_text(
            "import json, os, sys\n"
            "with open(os.environ['PROVISION_CALLS'], 'a') as log:\n"
            "    log.write(json.dumps({'integrity': sys.argv[1:]}) + '\\n')\n")
        base_scripts = root / "base-dependencies/axiom-encode/scripts"
        base_scripts.mkdir(parents=True)
        (base_scripts / "provision_verification_supervisor.py").write_text(
            "import json, os, sys\n"
            "with open(os.environ['PROVISION_CALLS'], 'a') as log:\n"
            "    log.write(json.dumps({'provision': sys.argv[1:]}) + '\\n')\n")
        self.calls = root / "calls.jsonl"
        self.calls.touch()

    def run_fragments(self, gated, *, provision=True, verifier="pinned"):
        source = self.source_fragment + (self.provision_fragment if provision else "")
        source = source.replace("/opt/axiom-dependency-integrity", str(self.integrity))
        return subprocess.run(["bash", "-c", "set -euo pipefail\n" + source], cwd=self.root, env={
            **os.environ, "PATH": str(self.tools) + os.pathsep + os.environ.get("PATH", ""),
            "GIT_CONFIG_NOSYSTEM": "1", "GIT_CONFIG_GLOBAL": "/dev/null",
            "AXIOM_DEPENDENCY_ROOT": str(self.dependencies), "audit_root": str(self.audit),
            "base_dependencies": str(self.root / "base-dependencies"), "BASE_ENCODER_REF": self.pin,
            "pre1883_base_bridge": "true" if gated else "false", "PROVISION_CALLS": str(self.calls),
            "BASE_ENCODER_VERIFIER": verifier,
            "TRUST_APPLY_ROOT": "apply", "TRUST_EVAL_ROOT": "eval", "TRUST_CORPUS_RELEASE_ROOT": "corpus",
        }, capture_output=True, text=True, timeout=120)

    def test_a_held_base_runtime_is_attested_with_its_hold(self):
        """A floor makes the guard prove its running commit; the base runtime needs the attestation for it."""
        result = self.run_fragments(False, verifier="main")
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        checkout = self.audit / "encoder-attestation-source"
        self.assertEqual(git(checkout, "rev-parse", "HEAD"), self.pin)
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        provision = next(call["provision"] for call in calls if "provision" in call)
        for flag, value in (("--encoder-origin-repository", "github.com/TheAxiomFoundation/axiom-encode"),
                            ("--encoder-commit", self.pin), ("--encoder-git-root", str(checkout))):
            self.assertEqual(provision[provision.index(flag) + 1], value)

    def test_a_held_base_runtime_without_its_attestation_fails(self):
        check = marked_source(self.preparation, "base-verifier-attestation-check")
        self.assertLess(self.preparation.index("# base-runtime-provision-end"),
                        self.preparation.index("# base-verifier-attestation-check-start"))
        runtime = self.root / "base-runtime"
        attestation = runtime / "python/runtime-attestation.json"
        attestation.parent.mkdir(parents=True)

        def run(content, verifier="main"):
            attestation.unlink(missing_ok=True)
            if content is not None:
                attestation.write_text(content)
            return subprocess.run(
                ["bash", "-c", "set -euo pipefail\n" + check.replace("/opt/axiom-base-verification", str(runtime))],
                env={**os.environ, "PATH": str(self.tools) + os.pathsep + os.environ.get("PATH", ""),
                     "BASE_ENCODER_VERIFIER": verifier, "BASE_ENCODER_REF": self.pin},
                capture_output=True, text=True, timeout=60)

        named = run(json.dumps({"axiom_encode": {"commit": self.pin}}))
        self.assertEqual(named.returncode, 0, named.stderr)
        for content in (None, "", "{}", "not json", json.dumps({"axiom_encode": {"commit": self.main}})):
            result = run(content)
            self.assertNotEqual(result.returncode, 0, content)
            self.assertIn("no readable attestation", result.stderr)
        # A pinned base has no attestation and needs none.
        self.assertEqual(run(None, verifier="pinned").returncode, 0)

    def test_source_has_independent_full_history_and_attests_only_base_provisioner(self):
        result = self.run_fragments(True)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        checkout = self.audit / "encoder-attestation-source"
        self.assertTrue((checkout / ".git").is_dir())
        self.assertFalse((checkout / ".git").is_symlink())
        self.assertFalse((checkout / ".git/objects/info/alternates").exists())
        self.assertEqual(git(checkout, "rev-parse", "--is-shallow-repository"), "false")
        self.assertEqual(git(checkout, "rev-parse", "HEAD"), self.pin)
        self.assertNotEqual(subprocess.run(["git", "-C", str(checkout), "symbolic-ref", "-q", "HEAD"],
                                           capture_output=True).returncode, 0)
        self.assertEqual(git(checkout, "config", "--get", "remote.origin.url"), OFFICIAL_ENCODER)
        self.assertEqual(git(checkout, "rev-list", "HEAD").splitlines(), [self.pin, self.bump])
        self.assertEqual(git(checkout, "show", f"{self.bump}:pyproject.toml"), 'version = "0.1.0"')
        self.assertEqual(git(checkout, "cat-file", "-t", self.main), "commit")
        for source in (self.head / ".git/objects").glob("**/*"):
            destination = checkout / ".git/objects" / source.relative_to(self.head / ".git/objects")
            if source.is_file() and destination.is_file():
                self.assertNotEqual((source.stat().st_dev, source.stat().st_ino),
                                    (destination.stat().st_dev, destination.stat().st_ino))
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertIn({"integrity": ["add", "base-encoder-attestation-source", str(checkout), "repository"]}, calls)
        provision = next(call["provision"] for call in calls if "provision" in call)
        self.assertEqual(provision[provision.index("--encoder-origin-repository") + 1],
                         "github.com/TheAxiomFoundation/axiom-encode")
        self.assertEqual(provision[provision.index("--encoder-commit") + 1], self.pin)
        self.assertEqual(provision[provision.index("--encoder-git-root") + 1], str(checkout))

    def test_non_gated_base_provisioner_has_no_attestation_flags_or_checkout(self):
        result = self.run_fragments(False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertFalse((self.audit / "encoder-attestation-source").exists())
        calls = [json.loads(line) for line in self.calls.read_text().splitlines()]
        self.assertEqual(len(calls), 1)
        for flag in ("--encoder-origin-repository", "--encoder-commit", "--encoder-git-root"):
            self.assertNotIn(flag, calls[0]["provision"])

    def test_shallow_or_alternates_source_fails_before_provisioning(self):
        for metadata, content in (("shallow", self.bump + "\n"),
                                  ("objects/info/alternates", "/missing/object-store\n"),
                                  ("objects/info/http-alternates", "https://example.invalid/objects\n")):
            with self.subTest(metadata=metadata):
                path = self.head / ".git" / metadata
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_text(content)
                try:
                    result = self.run_fragments(True)
                finally:
                    path.unlink()
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertFalse((self.audit / "encoder-attestation-source").exists())
                self.assertEqual(self.calls.read_text(), "")

    def test_both_steps_share_gate_and_head_provisioning_gets_flags_only_as_encoder_main_verifier(self):
        guard = step_source("Reject manual RuleSpec changes")
        self.assertEqual(marked_source(self.preparation, "pre1883-bridge-gate"),
                         marked_source(guard, "pre1883-bridge-gate"))
        for step in workflow_steps():
            if step.get("name") == BASE_PREPARATION_STEP:
                continue
            source = step.get("run", "")
            if "provision_verification_supervisor.py" in source:
                # The bridge gives the head runtime nothing. The only encoder
                # flags of the head provisioning are those of the encoder-main
                # verifier, which reads its own commit from the attestation
                # (scripts/test_dependency_integrity_workflow.py); the pinned
                # verifier's argument list stays empty.
                attested = marked_source(source, "main-verifier-attestation")
                self.assertIn('encoder_attestation_args=()\nif [ "${ENCODER_VERIFIER:-pinned}" = "main" ]; then',
                              attested)
                for flag in ("--encoder-origin-repository", "--encoder-commit", "--encoder-git-root"):
                    self.assertEqual(attested.count(flag), 1)
                    self.assertNotIn(flag, source.replace(attested, ""))
                self.assertNotIn("BASE_ENCODER_REF", source)
                self.assertNotIn("pre1883", source)
                call_start = 'sudo "$(command -v python)" -I scripts/provision_verification_supervisor.py'
                invocation = call_start + source.split(call_start, 1)[1].split('\nsudo chown', 1)[0]
                self.assertEqual(invocation, textwrap.dedent(r'''
                    sudo "$(command -v python)" -I scripts/provision_verification_supervisor.py \
                      --destination /opt/axiom-verification \
                      --supervisor "$RUNNER_TEMP/axiom-encode-signing-supervisor" \
                      --site-packages "$RUNNER_TEMP/axiom-verification-site-packages" \
                      --apply-root "$TRUST_APPLY_ROOT" --eval-root "$TRUST_EVAL_ROOT" \
                      --corpus-release-root "$TRUST_CORPUS_RELEASE_ROOT" \
                      ${retired_root_args[@]+"${retired_root_args[@]}"} \
                      ${encoder_attestation_args[@]+"${encoder_attestation_args[@]}"} \
                      --git "$(command -v git)"
                    ''').strip())
        self.assertLess(self.preparation.index("base-encoder-attestation-source"),
                        self.preparation.index("# base-runtime-provision-start"))
        for step in workflow_steps():
            if step.get("name") in (BASE_PREPARATION_STEP, "Reject manual RuleSpec changes"):
                # The base runtime is the base's verifier; its floor is beside it.
                self.assertEqual(step["env"]["BASE_ENCODER_REF"], "${{ needs.shards.outputs.base_verifier_encode_ref }}")
                self.assertEqual(step["env"]["BASE_ENCODER_VERIFIER"], "${{ needs.shards.outputs.base_encoder_verifier }}")
                self.assertEqual(step["env"]["BASE_PRODUCER_FLOOR"], "${{ needs.shards.outputs.base_axiom_encode_ref }}")
                # The head runtime is the verifier: axiom_encode_ref, or encoder main.
                self.assertEqual(step["env"]["HEAD_ENCODER_REF"], "${{ needs.shards.outputs.verifier_encode_ref }}")


class ReleaseIdentityChangeTests(unittest.TestCase):
    """A change of only the signed corpus release revalidates every manifest that attests the old one."""

    BASE_RELEASE = binding.SELECTOR_TOOLCHAIN
    HEAD_RELEASES = {
        "name": BASE_RELEASE.replace('"before"', '"after"'),
        "digest": BASE_RELEASE.replace("a" * 64, "d" * 64),
        "name and digest": BASE_RELEASE.replace('"before"', '"after"').replace("a" * 64, "d" * 64),
    }

    def dependency_step(self, head_release, *, event="pull_request"):
        with binding.WorkflowInputFixture(table=binding.workflow_toolchain(binding.WORKFLOW_INPUT_PINS)) as fixture:
            fixture.write(".axiom/toolchain.toml", self.BASE_RELEASE)
            fixture.write(MODULE, "fixture: unchanged\n")
            fixture.write(MANIFEST, "{}\n")
            fixture.base = binding.commit(fixture.root, "base release")
            fixture.write(".axiom/toolchain.toml", head_release)
            head = binding.commit(fixture.root, "release identity only")
            output = fixture.root / "binding-output"
            result = binding.run_workflow_inputs(fixture.root, fixture.base, event=event, head=head, output=output)
            self.assertEqual(result.returncode, 0, result.stderr)
            return dict(line.split("=", 1) for line in output.read_text().splitlines())

    def guard(self, bound, **options):
        mode = "full-toolchain-bump" if bound["dependency_pins_changed"] == "true" else "changed"
        return run_guard(mode=mode, **options)

    def test_an_untouched_stale_manifest_fails_a_release_identity_change(self):
        for name, release in self.HEAD_RELEASES.items():
            for event in ("pull_request", "merge_group"):
                with self.subTest(changed=name, event=event):
                    bound = self.dependency_step(release, event=event)
                    result, calls = self.guard(bound, valid=False, event=event)
                    self.assertNotEqual(result.returncode, 0, "the guard did not see the untouched stale manifest")
                    self.assertIn("New manifest audit issues", result.stdout + result.stderr)
                    self.assertIn("--all", calls[-1]["cli"])
                    self.assertEqual(bound["dependency_pins_changed"], "true")

    def test_a_release_identity_change_with_valid_or_inherited_manifests_passes(self):
        bound = self.dependency_step(self.HEAD_RELEASES["name and digest"])
        for options in ({"valid": True}, {"valid": False, "inherited": True}):
            with self.subTest(**options):
                result, calls = self.guard(bound, **options)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertIn("--all", calls[-1]["cli"])

    def test_a_waiver_digest_change_keeps_the_changed_file_guard(self):
        bound = self.dependency_step(self.BASE_RELEASE.replace("b" * 64, "c" * 64))
        self.assertEqual(bound["dependency_pins_changed"], "false")
        result, calls = self.guard(bound, valid=False)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertNotIn("--all", calls[-1]["cli"])


if __name__ == "__main__":
    unittest.main()

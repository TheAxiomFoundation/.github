"""change-closure-first validates the change closure of a leg before the audit.

The program under test is the one in the workflow's "Validate the change
closure first" step. It decides only what a leg validates EARLY; the leg
still validates its complete selection later. So the tests check that the
closure holds what a change can alter (the edited modules, their importers,
the modules that cite a section the change adds or removes, the neighbours
of an added or removed module) and that any doubt gives no closure (the
step then validates nothing and the full step does all the work).
"""
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/validate-rulespec.yml'
SOURCE = WORKFLOW.read_text()
DOCUMENT = yaml.safe_load(SOURCE)
INPUTS = DOCUMENT[True]['workflow_call']['inputs'] if True in DOCUMENT else DOCUMENT['on']['workflow_call']['inputs']
VALIDATE = DOCUMENT['jobs']['validate']
STEPS = VALIDATE['steps']
NAMES = [step.get('name') for step in STEPS]
STEP = STEPS[NAMES.index('Validate the change closure first')]
FULL = STEPS[NAMES.index('Validate RuleSpec YAML')]
PROGRAM = re.search(
    r'^# change-closure-program-start\n(.*?)^# change-closure-program-end$',
    STEP['run'], re.S | re.M,
)

# A statute that cites section 2024 of its title through a local placeholder
# (the shape of rulespec-us us/statutes/7/2015/b/1.yaml on 2026-12-19).
CITING = (
    'format: rulespec/v1\n'
    'source: |\n'
    '  ... a conviction of an offense under subsection (b) or (c) of section 2024 of this title ...\n'
    'rules: []\n'
)
PLAIN = 'format: rulespec/v1\nsource: |\n  nothing cited here\nrules: []\n'


def git(root, *args):
    return subprocess.run(['git', *args], cwd=root, check=True, capture_output=True).stdout.decode().strip()


def write(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


def commit(root):
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '--allow-empty', '-m', 'commit')
    return git(root, 'rev-parse', 'HEAD')


def closure(base_files, changes, roots='us', env=None, base=None, head=None):
    """Run the program on a real two-commit repository; returns (paths, stderr)."""
    with tempfile.TemporaryDirectory(prefix='change-closure-') as directory:
        root = Path(directory)
        git(root, 'init', '-q', '-b', 'main')
        git(root, 'config', 'user.email', 'workflow-test@example.com')
        git(root, 'config', 'user.name', 'Workflow Test')
        git(root, 'config', 'commit.gpgsign', 'false')
        for path, content in base_files.items():
            write(root, path, content)
        base_commit = commit(root)
        for path, content in changes.items():
            if content is None:
                (root / path).unlink()
            else:
                write(root, path, content)
        head_commit = commit(root)
        variables = {
            'CLOSURE_BASE_SHA': base_commit if base is None else base,
            'CLOSURE_HEAD_SHA': head_commit if head is None else head,
            'CLOSURE_ROOTS': roots,
            'CLOSURE_ROOTS_MODE': 'auto',
        }
        variables.update(env or {})
        process_env = {key: value for key, value in os.environ.items() if not key.startswith('CLOSURE_')}
        process_env.update(variables)
        result = subprocess.run(
            [sys.executable, '-I', '-c', PROGRAM.group(1)],
            cwd=root, env=process_env, capture_output=True, text=True,
        )
        assert result.returncode == 0, result.stderr
        return result.stdout.split(), result.stderr


class Closure(unittest.TestCase):
    def test_the_program_is_found_and_holds_no_expression(self):
        self.assertIsNotNone(PROGRAM)
        self.assertNotIn('${{', PROGRAM.group(1))

    def test_known_bad_a_new_section_module_selects_the_module_that_cites_it(self):
        # rulespec-us train #3899: adding us/statutes/7/2024/e.yaml made the
        # existing us/statutes/7/2015/b/1.yaml fail its cross-reference
        # placeholder check; the merge group found it after 3 h 50 min.
        base = {'us/statutes/7/2015/b/1.yaml': CITING, 'us/statutes/7/2016/a.yaml': PLAIN}
        paths, _ = closure(base, {'us/statutes/7/2024/e.yaml': PLAIN, 'us/statutes/7/2024/e.test.yaml': 'tests: []\n'})
        self.assertEqual(paths, ['us/statutes/7/2015/b/1.yaml', 'us/statutes/7/2024/e.yaml'])

    def test_a_removed_section_module_selects_the_module_that_cites_it(self):
        base = {'us/statutes/7/2015/b/1.yaml': CITING, 'us/statutes/7/2024/e.yaml': PLAIN,
                'us/statutes/7/2016/a.yaml': PLAIN}
        paths, _ = closure(base, {'us/statutes/7/2024/e.yaml': None})
        self.assertEqual(paths, ['us/statutes/7/2015/b/1.yaml'])

    def test_the_citation_must_name_the_section(self):
        for text, expected in (('section 2024(e)', True), ('Section 2024 of', True),
                               ('SECTION  2024,', True), ('section 20245', False),
                               ('section 2024a', False), ('sections 2024', False)):
            with self.subTest(text=text):
                base = {'us/statutes/7/2015/b/1.yaml': PLAIN.replace('nothing cited here', text)}
                paths, _ = closure(base, {'us/statutes/7/2024/e.yaml': PLAIN})
                self.assertEqual('us/statutes/7/2015/b/1.yaml' in paths, expected)

    def test_placeholder_identifiers_without_section_text_are_cited(self):
        # The validator's exception and semantic placeholder forms need an
        # identifier with "section_<N>", not the words "section N".
        exception = ('format: rulespec/v1\nsource: |\n  except as provided in sections 2014 and 2024\n'
                     'rules:\n- name: a\n  formula: section_2024_exception\n')
        semantic = ('format: rulespec/v1\nsource: |\n  the amount under 7 U.S.C. 2024(e)\n'
                    'rules:\n- name: b\n  formula: amount_under_section_2024_e\n')
        base = {'us/statutes/7/2015/b/1.yaml': exception, 'us/statutes/7/2015/b/2.yaml': semantic,
                'us/statutes/7/2015/b/3.yaml': PLAIN.replace('nothing cited here', 'section_20245_value')}
        paths, _ = closure(base, {'us/statutes/7/2024/e.yaml': PLAIN})
        self.assertEqual(paths, ['us/statutes/7/2015/b/1.yaml', 'us/statutes/7/2015/b/2.yaml',
                                 'us/statutes/7/2024/e.yaml'])

    def test_a_nested_added_module_selects_its_whole_section(self):
        # Adding 7/2024/e/1.yaml creates the directory 7/2024/e/, which a
        # subsection placeholder probe of 7/2024/a.yaml can see.
        base = {'us/statutes/7/2024/a.yaml': PLAIN, 'us/statutes/7/2024.yaml': PLAIN,
                'us/statutes/7/2025/a.yaml': PLAIN}
        paths, _ = closure(base, {'us/statutes/7/2024/e/1.yaml': PLAIN})
        self.assertEqual(paths, ['us/statutes/7/2024.yaml', 'us/statutes/7/2024/a.yaml',
                                 'us/statutes/7/2024/e/1.yaml'])

    def test_only_canonical_content_roots_are_selected(self):
        # The full selection under validate-roots "auto" validates only
        # <root>/statutes|regulations|policies|legislation; the early step
        # must not refuse a module that the full step never validates.
        base = {'us-mo/manual/dss/block-1.yaml': 'imports:\n  - us-mo:policies/a\n',
                'us-mo/programs/snap.yaml': 'imports:\n  - us-mo:policies/a\n',
                'us-mo/policies/a.yaml': PLAIN, 'us-mo/policies/b.yaml': 'imports:\n  - us-mo:policies/a\n'}
        paths, _ = closure(base, {'us-mo/policies/a.yaml': PLAIN + '# edited\n'}, roots='us-mo')
        self.assertEqual(paths, ['us-mo/policies/a.yaml', 'us-mo/policies/b.yaml'])

    def test_importers_of_a_deleted_module_are_selected(self):
        base = {'us/statutes/7/2014/e.yaml': PLAIN,
                'us/statutes/7/2015/d.yaml': 'imports:\n  - us:statutes/7/2014/e#x\n'}
        paths, _ = closure(base, {'us/statutes/7/2014/e.yaml': None})
        self.assertIn('us/statutes/7/2015/d.yaml', paths)
        self.assertNotIn('us/statutes/7/2014/e.yaml', paths)

    def test_a_reference_with_a_longer_root_name(self):
        base = {'us-ny-nyc/policies/a.yaml': PLAIN,
                'us-ny-nyc/policies/b.yaml': 'imports:\n  - us-ny-nyc:policies/a#x\n'}
        paths, _ = closure(base, {'us-ny-nyc/policies/a.yaml': PLAIN + '# edited\n'}, roots='us-ny-nyc')
        self.assertEqual(paths, ['us-ny-nyc/policies/a.yaml', 'us-ny-nyc/policies/b.yaml'])

    def test_explicit_roots_keep_top_level_content_roots(self):
        # validate-roots "statutes regulations policies" (not "auto"): a
        # single-jurisdiction layout; only program specs are left out.
        base = {'statutes/7/2015/b/1.yaml': CITING, 'statutes/7/2014/a.yaml': PLAIN,
                'programs/snap.yaml': 'imports:\n  - xx:statutes/7/2024/e#x\n'}
        paths, _ = closure(base, {'statutes/7/2024/e.yaml': PLAIN}, roots='statutes regulations policies',
                           env={'CLOSURE_ROOTS_MODE': 'statutes regulations policies'})
        self.assertEqual(paths, ['statutes/7/2015/b/1.yaml', 'statutes/7/2024/e.yaml'])

    def test_program_specs_are_never_selected(self):
        # Explicit roots "us": the full selection still leaves program specs out.
        base = {'us/statutes/7/2014/a.yaml': PLAIN,
                'us/programs/snap.yaml': 'imports:\n  - us:statutes/7/2014/a#x\n'}
        paths, _ = closure(base, {'us/statutes/7/2014/a.yaml': PLAIN + '# edited\n',
                                  'us/programs/snap.yaml': 'imports:\n  - us:statutes/7/2014/a#y\n'},
                           env={'CLOSURE_ROOTS_MODE': 'us'})
        self.assertEqual(paths, ['us/statutes/7/2014/a.yaml'])

    def test_an_added_section_file_selects_its_section_not_its_title(self):
        base = {'us/statutes/26/61/a.yaml': PLAIN, 'us/statutes/26/62.yaml': PLAIN,
                'us/statutes/26/63/a.yaml': PLAIN}
        paths, _ = closure(base, {'us/statutes/26/61.yaml': PLAIN})
        self.assertEqual(paths, ['us/statutes/26/61.yaml', 'us/statutes/26/61/a.yaml'])

    def test_a_non_canonical_importer_passes_the_change_on(self):
        base = {'us-mo/policies/a.yaml': PLAIN,
                'us-mo/manual/m.yaml': 'imports:\n  - us-mo:policies/a#x\n',
                'us-mo/policies/b.yaml': 'imports:\n  - us-mo:manual/m#y\n'}
        paths, _ = closure(base, {'us-mo/policies/a.yaml': PLAIN + '# edited\n'}, roots='us-mo')
        self.assertEqual(paths, ['us-mo/policies/a.yaml', 'us-mo/policies/b.yaml'])

    def test_importers_are_selected_transitively(self):
        base = {
            'us/statutes/7/2014/e.yaml': PLAIN,
            'us/statutes/7/2015/d.yaml': 'imports:\n  - us:statutes/7/2014/e#snap_net_income\nrules: []\n',
            'us/statutes/7/2017/a.yaml': 'imports:\n  - us:statutes/7/2015/d\nrules: []\n',
            'us/statutes/7/2018/a.yaml': PLAIN,
            'us-co/policies/snap/a.yaml': 'rules:\n- target: us:statutes/7/2017/a#x\n',
        }
        changed = {'us/statutes/7/2014/e.yaml': PLAIN + '# edited\n'}
        paths, _ = closure(base, changed)
        self.assertEqual(paths, ['us/statutes/7/2014/e.yaml', 'us/statutes/7/2015/d.yaml',
                                 'us/statutes/7/2017/a.yaml'])
        # The state module is an importer too: it is in the us-co leg's closure.
        paths, _ = closure(base, changed, roots='us-co')
        self.assertEqual(paths, ['us-co/policies/snap/a.yaml'])

    def test_an_edited_test_file_selects_its_module(self):
        base = {'us/statutes/7/2014/e.yaml': PLAIN, 'us/statutes/7/2014/e.test.yaml': 'tests: []\n'}
        paths, _ = closure(base, {'us/statutes/7/2014/e.test.yaml': 'tests: [1]\n'})
        self.assertEqual(paths, ['us/statutes/7/2014/e.yaml'])

    def test_the_neighbours_of_an_added_module_are_selected(self):
        base = {'us/statutes/7/2024/b.yaml': PLAIN, 'us/statutes/7/2024/c/1.yaml': PLAIN,
                'us/statutes/7/2025/a.yaml': PLAIN}
        paths, _ = closure(base, {'us/statutes/7/2024/e.yaml': PLAIN})
        self.assertEqual(paths, ['us/statutes/7/2024/b.yaml', 'us/statutes/7/2024/c/1.yaml',
                                 'us/statutes/7/2024/e.yaml'])

    def test_other_legs_and_unrelated_modules_are_not_selected(self):
        base = {'us/statutes/7/2015/b/1.yaml': CITING, 'us-co/statutes/7/2015/b/1.yaml': CITING}
        paths, _ = closure(base, {'us/statutes/7/2024/e.yaml': PLAIN}, roots='us-co')
        # us-co's own copy cites "section 2024" of its own tree, which did
        # not change.
        self.assertEqual(paths, [])

    def test_no_closure_on_doubt(self):
        base = {'us/statutes/7/2015/b/1.yaml': CITING}
        change = {'us/statutes/7/2024/e.yaml': PLAIN}
        for name, kwargs, reason in (
            ('no module changed', dict(changes={'README.md': 'x\n'}), 'no module changed'),
            ('a short base', dict(changes=change, base='abc123'), 'not exact commits'),
            ('an unknown base', dict(changes=change, base='0' * 40), 'git diff failed'),
            ('no root', dict(changes=change, roots=''), 'no plain leg root'),
            ('a path root', dict(changes=change, roots='us/statutes'), 'no plain leg root'),
            ('over the limit', dict(changes=change, env={'CLOSURE_LIMIT': '1'}), 'more than 1'),
            ('over the byte limit', dict(changes=change, env={'CLOSURE_BYTE_LIMIT': '10'}), 'bytes, more than 10'),
        ):
            with self.subTest(name=name):
                paths, stderr = closure(base, **kwargs)
                self.assertEqual(paths, [], stderr)
                self.assertIn('change-closure: none (', stderr)
                self.assertIn(reason, stderr)


class Wiring(unittest.TestCase):
    def test_inputs_are_opt_in(self):
        for name in ('change-closure-first', 'fail-fast-merge-group'):
            self.assertIs(INPUTS[name]['default'], False, name)
            self.assertEqual(INPUTS[name]['type'], 'boolean', name)

    def test_the_step_runs_before_the_audit_and_only_on_pull_requests_and_merge_groups(self):
        self.assertLess(NAMES.index('Validate the change closure first'),
                        NAMES.index('Enforce validation waiver ratchet'))
        self.assertGreater(NAMES.index('Validate the change closure first'),
                           NAMES.index('Build axiom-rules-engine'))
        self.assertEqual(
            STEP['if'],
            "${{ inputs.change-closure-first && (github.event_name == 'pull_request' || github.event_name == 'merge_group')"
            " && needs.shards.outputs.pending-waiver-light != 'true' }}",
        )
        self.assertIn('github.event.merge_group.base_sha', STEP['env']['CLOSURE_BASE_SHA'])
        self.assertIn('github.event.pull_request.base.sha', STEP['env']['CLOSURE_BASE_SHA'])

    def test_the_step_validates_exactly_as_the_full_step(self):
        def block(run, start, end):
            text = run[run.index(start):]
            return text[:text.index(end)]
        for start, end in (('run_validation() {', '\n}\n'),
                           ('if [ -f known-validation-gaps.yaml ]; then', 'sort -u "$skip_list"'),
                           ('dependency_args=()', 'run_validation() {')):
            with self.subTest(start=start):
                self.assertEqual(block(STEP['run'], start, end), block(FULL['run'], start, end))
        for key in ('AXIOM_COMPOSE_REF', 'VALIDATION_WORKERS', 'AXIOM_RULESPEC_REPO_ROOTS',
                    'AXIOM_CORPUS_ARTIFACT_ROOT', 'AXIOM_CORPUS_REPO'):
            self.assertEqual(STEP['env'][key], FULL['env'][key], key)
        self.assertEqual(STEP['env']['CLOSURE_ROOTS'], FULL['env']['VALIDATE_ROOTS'])
        # The roots mode that the full selection's filter reads.
        select = STEPS[NAMES.index('Select RuleSpec validation targets')]
        self.assertEqual(STEP['env']['CLOSURE_ROOTS_MODE'], select['env']['VALIDATE_ROOTS_INPUT'])
        self.assertIn('python -I /opt/axiom-dependency-integrity/check.py verify', STEP['run'])

    def test_the_full_step_is_unchanged_and_still_runs(self):
        # Only a pending-waiver light run (pending-waiver-light-run) skips it.
        self.assertEqual(FULL.get('if'), "${{ needs.shards.outputs.pending-waiver-light != 'true' }}")
        self.assertIn('mapfile -t rulespec_files < "$RULESPEC_FILE_LIST"', FULL['run'])

    def test_fail_fast_only_for_opted_in_merge_groups(self):
        self.assertEqual(VALIDATE['strategy']['fail-fast'],
                         "${{ inputs.fail-fast-merge-group && github.event_name == 'merge_group' }}")


class WholeStep(unittest.TestCase):
    """Run the step's script with a stand-in validator."""

    def run_step(self, failing=()):
        with tempfile.TemporaryDirectory(prefix='closure-step-') as directory:
            root = Path(directory)
            work = root / 'rulespec-us'
            work.mkdir()
            git(work, 'init', '-q', '-b', 'main')
            git(work, 'config', 'user.email', 'workflow-test@example.com')
            git(work, 'config', 'user.name', 'Workflow Test')
            git(work, 'config', 'commit.gpgsign', 'false')
            write(work, 'us/statutes/7/2015/b/1.yaml', CITING)
            write(work, 'us/statutes/7/2015/b/2.yaml', CITING)
            write(work, 'known-validation-gaps.yaml',
                  'validate_failures:\n  us/statutes/7/2015/b/2.yaml:\n    active: {}\n')
            base = commit(work)
            write(work, 'us/statutes/7/2024/e.yaml', PLAIN)
            head = commit(work)
            temp = root / 'tmp'
            temp.mkdir()
            (temp / 'retired-schema-skip.txt').write_text('')
            bindir = root / 'bin'
            bindir.mkdir()
            supervisor = bindir / 'supervisor'
            supervisor.write_text(
                '#!/bin/bash\nwhile [ "$1" != "--" ]; do shift; done; shift; shift; shift\n'
                'status=0\nfor f in "$@"; do case "$f" in --*) break;; esac; echo "File: $f";\n'
                + ''.join(f'case "$f" in *{name}) echo FAILED; status=1;; esac\n' for name in failing)
                + 'done\nexit $status\n')
            supervisor.chmod(0o755)
            run = STEP['run']
            run = run.replace('python -I /opt/axiom-dependency-integrity/check.py verify\n', ':\n')
            run = run.replace('/opt/axiom-verification/axiom-encode-signing-supervisor', str(supervisor))
            run = run.replace('${{ inputs.python-version }}', '3.13')
            run = run.replace('python -I -', sys.executable + ' -I -')
            run = run.replace('python3 -I >', sys.executable + ' -I >')
            env = {**os.environ, 'RUNNER_TEMP': str(temp), 'GITHUB_WORKSPACE': str(work),
                   'CLOSURE_ROOTS': 'us', 'CLOSURE_ROOTS_MODE': 'auto', 'CLOSURE_BASE_SHA': base, 'CLOSURE_HEAD_SHA': head,
                   'VALIDATION_WORKERS': '2', 'AXIOM_COMPOSE_REF': '', 'AXIOM_DEPENDENCY_ROOT': str(root)}
            result = subprocess.run(['bash', '-c', run], cwd=work, env=env, capture_output=True, text=True)
            return result

    def test_the_closure_is_validated_and_a_waived_module_is_skipped(self):
        result = self.run_step()
        self.assertEqual(result.returncode, 0, result.stderr + result.stdout)
        self.assertIn('/us/statutes/7/2015/b/1.yaml', result.stdout)
        self.assertIn('/us/statutes/7/2024/e.yaml', result.stdout)
        self.assertIn('SKIPPED (known-validation-gaps validate_failures): us/statutes/7/2015/b/2.yaml', result.stdout)
        self.assertNotIn('File: ' + 'x/us/statutes/7/2015/b/2.yaml', result.stdout)

    def test_a_failing_closure_module_fails_the_step(self):
        result = self.run_step(failing=('2015/b/1.yaml',))
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('CHANGE_CLOSURE_CHUNK files=1 status=1', result.stdout)


if __name__ == '__main__':
    unittest.main()

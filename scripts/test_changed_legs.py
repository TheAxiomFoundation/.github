"""changed-legs-on-pull-request selects the legs of the changed jurisdictions.

The program under test is the one in the workflow's "Compute validation
shards" step. It may only ever answer with a smaller set of legs for a pull
request whose diff holds jurisdiction files, their encoding manifests and the
derived index. Every other case, every doubt and every error must answer with
nothing, which leaves the usual selection (the full run) in place.
"""
import json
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
JOBS = DOCUMENT['jobs']
COMPUTE = next(step for step in JOBS['shards']['steps'] if step.get('id') == 'compute')
PROGRAM = re.search(
    r'^# changed-legs-program-start\n(.*?)^# changed-legs-program-end$',
    COMPUTE['run'], re.S | re.M,
)
SHARDS = ['us-ak', 'us-al', 'us-co', 'us-il', 'us-ms', 'us-tx', 'us']
MODULE = 'format: rulespec/v1\nrules: []\n'


def git(root, *args, data=None):
    return subprocess.run(
        ['git', *args], cwd=root, check=True, capture_output=True, input=data,
    ).stdout.strip().decode()


def repository(root, shards, extra=()):
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'config', 'user.email', 'workflow-test@example.com')
    git(root, 'config', 'user.name', 'Workflow Test')
    git(root, 'config', 'commit.gpgsign', 'false')
    for shard in shards:
        write(root, f'{shard}/statutes/a.yaml', MODULE)
        write(root, f'{shard}/statutes/a.test.yaml', 'tests: []\n')
    for path in ('README.md', '.axiom/toolchain.toml', '.axiom/workflow-toolchain.toml',
                 'known-validation-gaps.yaml', 'oracle-coverage-pending.yaml',
                 '.github/workflows/repository-checks.yml', 'tools/check.py',
                 'tests/test_check.py', 'programs/us-il/snap.yaml', 'sources/us-il/a.txt',
                 '.axiom/index/reverse.json', *extra):
        write(root, path, 'before\n')
    return commit(root)


def write(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


def commit(root, index=None):
    git(root, 'add', '-A')
    if index is not None:
        # Names that a host filesystem cannot hold go into the tree directly.
        index(root)
    git(root, 'commit', '-q', '--allow-empty', '-m', 'commit')
    return git(root, 'rev-parse', 'HEAD')


def select(changes=None, *, shards=SHARDS, env=None, mutate=None, index=None, base=None, head=None,
           path_prefix=None, all_shards=None, extra=()):
    """Run the workflow's program on a real two-commit repository.

    Returns (legs, stderr, returncode). `legs` is the list that the step
    reads; an empty list means "not applied": the usual selection decides.
    """
    with tempfile.TemporaryDirectory(prefix='changed-legs-') as directory:
        root = Path(directory)
        base_commit = repository(root, shards, extra)
        for path, content in (changes or {}).items():
            if content is None:
                (root / path).unlink()
            else:
                write(root, path, content)
        if mutate is not None:
            mutate(root)
        head_commit = commit(root, index)
        variables = {
            'ALL_SHARDS': ' '.join(shards if all_shards is None else all_shards),
            'EVENT_NAME': 'pull_request',
            'PR_BASE_SHA': base_commit if base is None else base,
            'HEAD_SHA': head_commit if head is None else head,
            'IMPORT_AWARE_SELECTION': 'false',
            'DEPENDENCY_PINS_CHANGED': 'false',
        }
        variables.update(env or {})
        process_env = {key: value for key, value in os.environ.items() if key not in variables}
        process_env.update({key: value for key, value in variables.items() if value is not None})
        if path_prefix is not None:
            process_env['PATH'] = path_prefix(root, process_env['PATH'])
        result = subprocess.run(
            [sys.executable, '-I', '-c', PROGRAM.group(1)],
            cwd=root, env=process_env, capture_output=True, text=True,
        )
        return result.stdout.split(), result.stderr, result.returncode


def unit(shard, name='b'):
    """One encoded unit: its module, its companion test and its manifest."""
    return {
        f'{shard}/statutes/{name}.yaml': MODULE,
        f'{shard}/statutes/{name}.test.yaml': 'tests: []\n',
        f'.axiom/encoding-manifests/{shard}/statutes/{name}.json': '{}\n',
    }


class SelectedLegs(unittest.TestCase):
    def assertLegs(self, expected, result):
        legs, stderr, code = result
        self.assertEqual(code, 0, stderr)
        self.assertEqual(legs, expected, stderr)
        self.assertIn('scope=changed-legs (' + ' '.join(expected) + ')', stderr)

    def test_the_program_is_found_and_holds_no_expression(self):
        self.assertIsNotNone(PROGRAM)
        self.assertNotIn('${{', COMPUTE['run'])

    def test_one_state_unit_runs_one_leg(self):
        self.assertLegs(['us-il'], select(unit('us-il')))

    def test_a_train_of_six_units_in_four_states_runs_four_legs_in_shard_order(self):
        changes = {}
        for shard, name in (('us-tx', 'b'), ('us-il', 'b'), ('us-il', 'c'),
                            ('us-co', 'b'), ('us-al', 'b'), ('us-al', 'c')):
            changes.update(unit(shard, name))
        self.assertLegs(['us-al', 'us-co', 'us-il', 'us-tx'], select(changes))

    def test_a_federal_unit_runs_the_federal_leg_and_no_state_leg(self):
        # `us` must not be read as a prefix of `us-il`, nor the reverse.
        self.assertLegs(['us'], select(unit('us')))
        self.assertLegs(['us-il', 'us'], select({**unit('us'), **unit('us-il')}))

    def test_a_manifest_alone_selects_its_jurisdiction(self):
        self.assertLegs(['us-ms'], select({'.axiom/encoding-manifests/us-ms/statutes/a.json': '{}\n'}))

    def test_deleted_and_changed_files_count(self):
        self.assertLegs(['us-co'], select({'us-co/statutes/a.test.yaml': None}))
        self.assertLegs(['us-co'], select({'us-co/statutes/a.yaml': MODULE + '# changed\n'}))
        self.assertLegs(['us-co'], select(mutate=lambda root: (root / 'us-co/statutes/a.yaml').chmod(0o755)))

    def test_the_derived_index_does_not_widen_a_jurisdiction_change(self):
        self.assertLegs(['us-il'], select({**unit('us-il'), '.axiom/index/reverse.json': 'after\n'}))

    def test_a_file_moved_between_two_jurisdictions_selects_both(self):
        def move(root):
            (root / 'us-tx/statutes/moved.yaml').write_text((root / 'us-ak/statutes/a.yaml').read_text())
            (root / 'us-ak/statutes/a.yaml').unlink()
        self.assertLegs(['us-ak', 'us-tx'], select(mutate=move))

    def test_ten_jurisdictions_is_the_most_that_is_narrowed(self):
        shards = [f'us-{a}{b}' for a in 'ab' for b in 'abcdefgh']
        changes = {}
        for shard in shards[:10]:
            changes.update(unit(shard))
        self.assertLegs(shards[:10], select(changes, shards=shards))


class NotApplied(unittest.TestCase):
    """Each of these must leave the usual selection (the full run) in place."""

    def assertNotApplied(self, result, reason):
        legs, stderr, code = result
        # Exit 0 with no legs: the step falls through to its usual selection.
        self.assertEqual(code, 0, stderr)
        self.assertEqual(legs, [], stderr)
        self.assertIn('changed-legs: not applied (', stderr)
        self.assertIn(reason, stderr)
        self.assertNotIn('scope=changed-legs', stderr)

    def test_a_shared_file_alone_or_beside_a_state_unit(self):
        shared = (
            '.github/workflows/repository-checks.yml',
            '.github/workflows/new.yml',
            '.axiom/toolchain.toml',
            '.axiom/workflow-toolchain.toml',
            '.axiom/repository-structure.yaml',
            'known-validation-gaps.yaml',
            'known-missing-money-atoms.yaml',
            'oracle-coverage-pending.yaml',
            'tools/check.py',
            'tests/test_check.py',
            'programs/us-il/snap.yaml',
            'sources/us-il/a.txt',
            'README.md',
            'new-root-file.txt',
        )
        for path in shared:
            with self.subTest(path=path):
                self.assertNotApplied(select({path: 'after\n'}), 'shared or unknown path')
                self.assertNotApplied(select({path: 'after\n', **unit('us-il')}), 'shared or unknown path')

    def test_a_deleted_shared_file(self):
        self.assertNotApplied(select({'tools/check.py': None, **unit('us-il')}), 'shared or unknown path')

    def test_a_renamed_jurisdiction_folder(self):
        # The shard list comes from the head checkout: it holds the new name
        # only, so the old folder's deleted files have an unknown prefix.
        def rename(root):
            (root / 'us-il').rename(root / 'us-zz')
        head_shards = [shard if shard != 'us-il' else 'us-zz' for shard in SHARDS]
        self.assertNotApplied(select(mutate=rename, all_shards=head_shards), "shared or unknown path 'us-il/")

    def test_a_path_with_an_unknown_prefix(self):
        for path in ('us-zz/statutes/a.yaml', 'uk/statutes/a.yaml', 'us-il-old/statutes/a.yaml',
                     '.axiom/encoding-manifests/us-zz/statutes/a.json',
                     '.axiom/encoding-manifests/readme.md',
                     '.axiom/encoding-manifests/us-il',
                     '.axiom/other/us-il/a.json'):
            with self.subTest(path=path):
                self.assertNotApplied(select({path: 'after\n', **({} if path.endswith('us-il') else unit('us-il'))}),
                                      'shared or unknown path')

    def test_a_diff_that_cannot_be_read(self):
        missing = 'f' * 40
        self.assertNotApplied(select(unit('us-il'), base=missing), 'not available')
        self.assertNotApplied(select(unit('us-il'), head=missing), 'not available')
        self.assertNotApplied(select(unit('us-il'), base=''), 'not exact commits')
        self.assertNotApplied(select(unit('us-il'), base='main'), 'not exact commits')
        self.assertNotApplied(select(unit('us-il'), head='HEAD'), 'not exact commits')
        self.assertNotApplied(select(unit('us-il'), base='ABCDEF' + '0' * 34), 'not exact commits')

    def test_a_base_that_is_not_a_commit(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository(root, ['us-il'])
            tree = git(root, 'rev-parse', 'HEAD^{tree}')
        # A tree id from another repository is absent here; a present tree is
        # refused by kind. Both read "not available".
        self.assertNotApplied(select(unit('us-il'), base=tree), 'not available')

    def test_git_diff_fails(self):
        def failing_git(root, path):
            real = subprocess.run(['which', 'git'], check=True, capture_output=True, text=True).stdout.strip()
            wrapper = root.parent / (root.name + '-bin')
            wrapper.mkdir()
            (wrapper / 'git').write_text(f'#!/bin/sh\nif [ "$1" = diff ]; then exit 1; fi\nexec "{real}" "$@"\n')
            (wrapper / 'git').chmod(0o755)
            self.addCleanup(lambda: [item.unlink() for item in wrapper.iterdir()] and wrapper.rmdir())
            return f'{wrapper}{os.pathsep}{path}'
        self.assertNotApplied(select(unit('us-il'), path_prefix=failing_git), 'the diff cannot be read')

    def test_git_is_missing(self):
        with tempfile.TemporaryDirectory() as empty:
            self.assertNotApplied(select(unit('us-il'), path_prefix=lambda root, path: empty), 'error:')

    def test_more_than_ten_jurisdictions(self):
        shards = [f'us-{a}{b}' for a in 'ab' for b in 'abcdefgh']
        changes = {}
        for shard in shards[:11]:
            changes.update(unit(shard))
        self.assertNotApplied(select(changes, shards=shards), '11 jurisdictions changed, more than 10')

    def test_every_leg_selected(self):
        changes = {}
        for shard in SHARDS:
            changes.update(unit(shard))
        self.assertNotApplied(select(changes), 'every leg is selected')

    def test_an_empty_or_index_only_diff(self):
        self.assertNotApplied(select({}), 'the diff is empty')
        self.assertNotApplied(select({'.axiom/index/reverse.json': 'after\n'}), 'no jurisdiction file changed')

    def test_every_event_but_pull_request(self):
        for event in ('merge_group', 'push', 'schedule', 'workflow_dispatch', 'pull_request_target', '', None):
            with self.subTest(event=event):
                self.assertNotApplied(select(unit('us-il'), env={'EVENT_NAME': event}), 'not pull_request')

    def test_import_aware_selection_keeps_its_own_decision(self):
        for value in ('true', '', None, 'TRUE'):
            with self.subTest(value=value):
                self.assertNotApplied(select(unit('us-il'), env={'IMPORT_AWARE_SELECTION': value}),
                                      'import-aware-selection')

    def test_a_changed_or_unknown_dependency_pin_state(self):
        for value in ('true', '', None):
            with self.subTest(value=value):
                self.assertNotApplied(select(unit('us-il'), env={'DEPENDENCY_PINS_CHANGED': value}),
                                      'dependency pin')

    def test_a_path_that_is_not_a_plain_repository_path(self):
        def add(name):
            def mutate(root):
                blob = git(root, 'hash-object', '-w', '--stdin', data=b'x\n')
                git(root, 'update-index', '-z', '--index-info',
                    data=b'100644 ' + blob.encode() + b'\t' + name + b'\0')
            return mutate
        self.assertNotApplied(select(unit('us-il'), index=add(b'us-il/statutes/a\nb.yaml')), 'not a plain repository path')
        self.assertNotApplied(select(unit('us-il'), index=add(b'us-il/statutes/a\\b.yaml')), 'not a plain repository path')
        self.assertNotApplied(select(unit('us-il'), index=add(b'us-il/statutes/\xff.yaml')), 'not UTF-8')

    def test_a_shard_list_that_is_empty_or_repeats_a_name(self):
        self.assertNotApplied(select(unit('us-il'), all_shards=[]), 'shard list')
        self.assertNotApplied(select(unit('us-il'), all_shards=['us-il', 'us-il', 'us']), 'shard list')
        self.assertNotApplied(select(unit('us-il'), env={'ALL_SHARDS': None}), 'error:')

    def test_the_answer_is_always_a_smaller_set_of_known_shards(self):
        cases = [unit('us-il'), {**unit('us'), **unit('us-ak')}, {'README.md': 'x\n'}, {}]
        for changes in cases:
            legs, _, code = select(changes)
            self.assertEqual(code, 0)
            self.assertLess(len(legs), len(SHARDS))
            self.assertEqual(legs, [shard for shard in SHARDS if shard in legs])


class StepWiring(unittest.TestCase):
    """What the workflow does with the program's answer."""

    def test_the_input_is_off_by_default(self):
        declared = DOCUMENT[True]['workflow_call']['inputs']['changed-legs-on-pull-request']
        self.assertEqual(declared['type'], 'boolean')
        self.assertIs(declared['default'], False)
        self.assertIs(declared['required'], False)
        self.assertEqual(COMPUTE['env']['CHANGED_LEGS_ON_PULL_REQUEST'],
                         '${{ inputs.changed-legs-on-pull-request }}')
        self.assertEqual(COMPUTE['env']['DEPENDENCY_PINS_CHANGED'],
                         '${{ steps.dependency_inputs.outputs.dependency_pins_changed }}')

    def test_the_program_runs_only_on_opt_in_and_a_failed_program_selects_nothing(self):
        run = COMPUTE['run']
        self.assertIn('if [ "${CHANGED_LEGS_ON_PULL_REQUEST:-false}" = "true" ]; then', run)
        # A harness runs the step under `set -u` without the new variables.
        for name in ('CHANGED_LEGS_ON_PULL_REQUEST', 'DEPENDENCY_PINS_CHANGED'):
            self.assertNotIn(f'"${name}"', run)
        self.assertIn('python3 -I > "$changed_legs_file" <<\'CHANGED_LEGS\' || : > "$changed_legs_file"', run)

    def test_a_changed_caller_input_is_decided_before_the_program(self):
        # The existing mechanism: a changed caller input makes the run full.
        run = COMPUTE['run']
        full_branch = run.index('if [ "$roots_mode" = "auto" ] && [ "${CALLER_INPUTS_CHANGED:-false}" = "true" ]; then\n'
                                '  shards=("${all_shards[@]}")\nelif [ "$roots_mode" = "auto" ]; then')
        self.assertLess(full_branch, run.index('CHANGED_LEGS_ON_PULL_REQUEST:-false'))
        self.assertEqual(run.count('CHANGED_LEGS_ON_PULL_REQUEST'), 1)

    def test_the_merge_group_and_every_other_event_keep_the_full_run(self):
        # The usual selector refuses the preselection for any other event,
        # and answers full for it before it reads a diff.
        run = COMPUTE['run']
        guard = run.index('if (event == "pull_request" and not import_aware and changed_legs')
        self.assertLess(guard, run.index('if event != "pull_request":\n    full(f"event={event or \'unknown\'}")'))
        triggers = DOCUMENT[True]
        self.assertEqual(list(triggers), ['workflow_call'])

    def test_the_required_check_is_the_aggregate_job_and_reports_for_any_matrix(self):
        complete = JOBS['validate-complete']
        self.assertEqual(complete['name'], 'validate')
        self.assertEqual(complete['needs'], 'validate')
        self.assertEqual(complete['if'], '${{ always() }}')
        self.assertIn('if [ "$VALIDATE_RESULT" != "success" ]; then', complete['steps'][0]['run'])
        self.assertEqual(JOBS['validate']['strategy']['matrix']['shard'],
                         '${{ fromJSON(needs.shards.outputs.matrix) }}')

    def test_a_selected_leg_audits_its_usual_share_of_the_waiver_ledger(self):
        steps = {step.get('name'): step for step in JOBS['validate']['steps']}
        audit = steps['Enforce validation waiver ratchet']
        self.assertEqual(JOBS['shards']['outputs']['audit-partition-keys'],
                         '${{ steps.compute.outputs.audit-partition-keys }}')
        self.assertEqual(audit['env']['AUDIT_PARTITION_KEYS_JSON'],
                         '${{ needs.shards.outputs.audit-partition-keys || needs.shards.outputs.matrix }}')
        self.assertIn('--partition-key "$SHADOW_SHARD"', audit['run'])
        self.assertIn('--partition-keys-json "$AUDIT_PARTITION_KEYS_JSON"', audit['run'])
        # Nothing else reads the keys; the shadow collector reads the legs that ran.
        self.assertEqual(SOURCE.count('needs.shards.outputs.audit-partition-keys'), 1)
        self.assertEqual(SOURCE.count('audit-partition-keys='), 1)


class WholeStep(unittest.TestCase):
    """The real compute, root and target shell on Git trees (the selection harness)."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import test_validate_rulespec_workflow as harness
        cls.harness = harness
        cls.all = harness.SELECTION_JURISDICTIONS
        module = harness.selection_module() + '# changed\n'
        cls.two = {
            'us-ma/statutes/local.yaml': module,
            'us-fl/regulations/independent.yml': module,
            '.axiom/encoding-manifests/us-ma/statutes/local.json': '{}\n',
        }
        cls.one = {'us-ma/statutes/local.yaml': module}

    def run_step(self, changes, **arguments):
        arguments.setdefault('enabled', False)
        return self.harness.run_import_aware_selection(changes, **arguments)

    def test_without_the_input_nothing_changes(self):
        for changes in (self.two, self.one, {'README.md': 'after\n'}):
            plain = self.run_step(changes)
            self.assertNotIn('changed-legs', plain['scope-diagnostics'])
            self.assertNotIn(b'audit-partition-keys', plain['raw-outputs']['compute'])
            self.assertNotIn(b'changed-legs-selected', plain['raw-outputs']['compute'])
            for value in ('false', '', 'TRUE', '1'):
                same = self.run_step(changes, changed_legs=value)
                self.assertEqual(same['raw-outputs'], plain['raw-outputs'], value)
                self.assertEqual(same['scope-diagnostics'], plain['scope-diagnostics'], value)

    def test_two_changed_jurisdictions_run_two_legs_that_do_what_they_do_in_the_full_run(self):
        full = self.run_step(self.two)
        self.assertEqual(full['matrix'], self.all)
        self.assertIn('scope=full (cross-cutting path .axiom/encoding-manifests/', full['scope-diagnostics'])
        light = self.run_step(self.two, changed_legs='true')
        self.assertEqual(light['matrix'], ['us-fl', 'us-ma'])
        self.assertEqual(light['first'], 'us-fl')
        self.assertIn('scope=changed-legs (us-fl us-ma)', light['scope-diagnostics'])
        # The audit keys stay the complete shard list.
        self.assertEqual(json.loads(light['audit-partition-keys']), self.all)
        # Each leg that runs has the roots and the targets of the same leg of the full run.
        for key in ('roots', 'allowed-extra', 'revalidate'):
            self.assertEqual(light[key], full[key], key)
        self.assertEqual(light.get('full-targets'), full.get('full-targets'))
        for shard in light['matrix']:
            self.assertEqual(light['targets'][shard], full['targets'][shard], shard)
            self.assertEqual(light['targets'][shard][0], 'changed')
            self.assertTrue(light['targets'][shard][1], shard)
        # The legs that do not run had nothing of their own to validate.
        for shard in set(self.all) - set(light['matrix']):
            self.assertEqual(full['targets'][shard], ('changed', [], []), shard)

    def test_one_changed_jurisdiction_keeps_the_complete_audit_keys(self):
        plain = self.run_step(self.one)
        self.assertEqual(plain['matrix'], ['us-ma'])
        self.assertNotIn('audit-partition-keys', plain)
        light = self.run_step(self.one, changed_legs='true')
        self.assertEqual(light['matrix'], ['us-ma'])
        self.assertEqual(json.loads(light['audit-partition-keys']), self.all)
        self.assertEqual(light['targets'], plain['targets'])

    def test_with_the_input_every_other_case_is_the_run_without_it(self):
        cases = {
            'shared file': dict(changes={**self.two, 'README.md': 'after\n'}),
            'toolchain': dict(changes={**self.two, '.axiom/toolchain.toml': self.harness.SELECTOR_TOOLCHAIN + '# changed\n'}),
            'push': dict(changes=self.two, event='push'),
            'merge group': dict(changes=self.two, event='merge_group'),
            'manual run': dict(changes=self.two, event='workflow_dispatch'),
            'schedule': dict(changes=self.two, event='schedule'),
            'missing base': dict(changes=self.two, base_override='f' * 40),
            'git diff fails': dict(changes=self.two, fail_git='diff'),
            'dependency pin changed': dict(changes=self.two, dependency_pins_changed=True),
            'import-aware selection': dict(changes=self.two, enabled=True),
            'changed caller input': dict(changes=self.two, compute_env={
                'CALLER_INPUTS_CHANGED': 'true',
                'CALLER_VALIDATION_ROOTS': json.dumps({'base': ['auto'], 'candidate': ['auto']}),
            }),
            'explicit roots': dict(changes=self.two, roots_input='us-ma us-fl'),
        }
        for name, arguments in cases.items():
            with self.subTest(case=name):
                changes = arguments.pop('changes')
                plain = self.run_step(changes, **arguments)
                light = self.run_step(changes, changed_legs='true', **arguments)
                self.assertEqual(light['raw-outputs'], plain['raw-outputs'], name)
                self.assertNotIn('audit-partition-keys', light, name)
                self.assertNotIn('scope=changed-legs', light['scope-diagnostics'], name)
                if name not in ('import-aware selection', 'explicit roots'):
                    self.assertEqual(light['matrix'], self.all, name)

    def stubbed(self, answer, **arguments):
        # Replace the program by one that prints `answer`, to test what the
        # rest of the step accepts from it.
        return self.run_step(self.two, changed_legs='true', stub_changed_legs=True,
                             compute_env={'CHANGED_LEGS_TEST_ANSWER': answer}, **arguments)

    def test_the_step_takes_only_a_smaller_list_of_known_shards_on_a_pull_request(self):
        full = self.run_step(self.two)
        taken = self.stubbed('us-ma')
        self.assertEqual(taken['matrix'], ['us-ma'])
        self.assertEqual(json.loads(taken['audit-partition-keys']), self.all)
        for value in ('us-zz', 'us-ma us-ma', ' '.join(self.all), 'us-ma us-zz', ''):
            with self.subTest(value=value):
                refused = self.stubbed(value)
                self.assertEqual(refused['raw-outputs'], full['raw-outputs'], value)
        for event in ('push', 'merge_group', 'workflow_dispatch', 'schedule'):
            with self.subTest(event=event):
                plain = self.run_step(self.two, event=event)
                refused = self.stubbed('us-ma', event=event)
                self.assertEqual(refused['raw-outputs'], plain['raw-outputs'], event)
                self.assertEqual(refused['matrix'], self.all, event)
        plain = self.run_step(self.two, enabled=True)
        refused = self.stubbed('us-ma', enabled=True)
        self.assertEqual(refused['raw-outputs'], plain['raw-outputs'])


if __name__ == '__main__':
    unittest.main()

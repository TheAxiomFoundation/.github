"""split-legs runs one jurisdiction's validation leg as several chunk legs.

The tests run the workflow's own shell (scripts/split_legs_coverage.py):
the shards job's "Compute validation shards", then root resolution and
target selection for each leg, on Git trees. They check that

* every value that is not a valid plan fails the shards job (never a
  silent fallback to the unsplit matrix);
* the chunk legs of a jurisdiction select exactly the unsplit leg's
  validation targets and companion tests, each once, a module with its
  test, in full-push, changed, changed-legs, import-aware and drift runs,
  and for the change closure and the companion-test workers;
* every step that must run once per run or per jurisdiction cannot run in a
  chunk leg after the first;
* with the input empty or absent, the workflow does what it did before.

Known-bad cases (a dropped file, a file in two chunks, a run-once step in
chunk 2) are fed to the same checks, which must reject them.
"""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
import split_legs_coverage as coverage  # noqa: E402

ROOT = coverage.ROOT
WORKFLOW = coverage.WORKFLOW
SOURCE = WORKFLOW.read_text()
DOCUMENT = yaml.safe_load(SOURCE)
INPUTS = DOCUMENT[True]['workflow_call']['inputs']
JOBS = DOCUMENT['jobs']
STEPS = JOBS['validate']['steps']
BY_NAME = {step['name']: step for step in STEPS}
COMPUTE = next(step for step in JOBS['shards']['steps'] if step.get('id') == 'compute')
PROGRAM = COMPUTE['env']['SPLIT_LEGS_PROGRAM']
JURISDICTIONS = ['us-ak', 'us-co', 'us']
MODULE = 'format: rulespec/v1\nrules: []\n'
BASH4 = coverage.bash_major() >= 4


def program(*arguments, env=None, stdin='', source=PROGRAM):
    return subprocess.run(
        [sys.executable, '-I', '-c', source, *arguments],
        env={**{k: v for k, v in os.environ.items() if not k.startswith('SPLIT_LEGS')}, **(env or {})},
        input=stdin, capture_output=True, text=True,
    )


def plan_result(value, shards=JURISDICTIONS):
    return program('plan', env={'SPLIT_LEGS': value, 'ALL_SHARDS': ' '.join(shards)})


def tree_files(jurisdictions=JURISDICTIONS, count=24):
    """Modules (some .yml, some without a test), plus files that are not targets."""
    files = {'README.md': 'before\n'}
    for jurisdiction in jurisdictions:
        for index in range(count):
            folder = ('statutes', 'regulations', 'policies', 'legislation')[index % 4]
            suffix = 'yml' if index % 5 == 0 else 'yaml'
            files[f'{jurisdiction}/{folder}/{index // 4}/m{index}.{suffix}'] = MODULE
            if index % 7:
                files[f'{jurisdiction}/{folder}/{index // 4}/m{index}.test.{suffix}'] = 'tests: []\n'
        files[f'{jurisdiction}/manual/context.yaml'] = 'source: context\n'
    files['programs/us-co/snap.yaml'] = 'program: snap\n'
    return files


def write(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content)


def make_tree(root, files, changes=None):
    """A repository with a base commit and a head commit; returns (base, head)."""
    coverage.git(root, 'init', '-q', '-b', 'main')
    coverage.git(root, 'config', 'user.email', 'workflow-test@example.com')
    coverage.git(root, 'config', 'user.name', 'Workflow Test')
    coverage.git(root, 'config', 'commit.gpgsign', 'false')
    for path, content in files.items():
        write(root, path, content)
    coverage.git(root, 'add', '-A')
    coverage.git(root, 'commit', '-qm', 'base')
    base = coverage.git(root, 'rev-parse', 'HEAD')
    for path, content in (changes or {}).items():
        if content is None:
            (root / path).unlink()
        else:
            write(root, path, content)
    coverage.git(root, 'add', '-A')
    coverage.git(root, 'commit', '-q', '--allow-empty', '-m', 'head')
    return base, coverage.git(root, 'rev-parse', 'HEAD')


def runs(files, changes=None, *, event='push', plan=None, **arguments):
    """The unsplit and the split run of the same tree and change."""
    with tempfile.TemporaryDirectory(prefix='split-legs-') as directory:
        root = Path(directory)
        base, head = make_tree(root, files, changes)
        unsplit = coverage.run_legs(root, event=event, base=base, head=head, **arguments)
        split = coverage.run_legs(root, event=event, base=base, head=head,
                                  split_legs=None if plan is None else json.dumps(plan), **arguments)
        return unsplit, split


def edits(jurisdiction, *indexes, count=24):
    changed = {}
    for path, content in tree_files([jurisdiction], count).items():
        match = re.search(r'/m(\d+)\.(?:test\.)?ya?ml$', path)
        if match and int(match[1]) in indexes:
            changed[path] = content + '# changed\n'
    return changed


class Declaration(unittest.TestCase):
    def test_the_input_is_an_optional_string_that_defaults_to_empty(self):
        declared = INPUTS['split-legs']
        self.assertEqual(declared['type'], 'string')
        self.assertEqual(declared['default'], '')
        self.assertIs(declared['required'], False)

    def test_the_shards_job_reads_the_input_and_passes_the_checked_plan_on(self):
        self.assertEqual(COMPUTE['env']['SPLIT_LEGS'], '${{ inputs.split-legs }}')
        self.assertEqual(JOBS['shards']['outputs']['split-legs'], '${{ steps.compute.outputs.split-legs }}')
        resolve = BY_NAME['Resolve shard validation roots']
        self.assertEqual(resolve['env']['SPLIT_LEGS_PLAN'], '${{ needs.shards.outputs.split-legs }}')

    def test_every_consumer_runs_the_one_program(self):
        consumers = [name for name, step in BY_NAME.items() if 'SPLIT_LEGS_PROGRAM' in step.get('env', {})]
        self.assertEqual(consumers, ['Resolve shard validation roots', 'Validate the change closure first',
                                     'Select RuleSpec validation targets'])
        for name in consumers:
            self.assertEqual(BY_NAME[name]['env']['SPLIT_LEGS_PROGRAM'], PROGRAM, name)
        # One anchor, one alias per consumer: a copy cannot drift.
        self.assertEqual(SOURCE.count('&split-legs-program'), 1)
        self.assertEqual(SOURCE.count('*split-legs-program'), 3)

    def test_the_chunk_identity_reaches_the_steps_that_use_it(self):
        resolve_output = '${{ steps.resolve_roots.outputs.%s }}'
        expected = {
            'Validate the change closure first': {
                'SPLIT_LEGS_CHUNK': resolve_output % 'split-chunk',
                'SPLIT_LEGS_CHUNKS': resolve_output % 'split-chunks'},
            'Select RuleSpec validation targets': {
                'SPLIT_LEGS_JURISDICTION': resolve_output % 'split-jurisdiction',
                'SPLIT_LEGS_CHUNK': resolve_output % 'split-chunk',
                'SPLIT_LEGS_CHUNKS': resolve_output % 'split-chunks'},
            'Validate PolicyEngine oracle coverage classification': {
                'SPLIT_LEGS_CHUNK': resolve_output % 'split-chunk'},
        }
        for name, step in BY_NAME.items():
            found = {key: value for key, value in step.get('env', {}).items()
                     if key.startswith('SPLIT_LEGS') and key not in ('SPLIT_LEGS_PROGRAM', 'SPLIT_LEGS_PLAN')}
            self.assertEqual(found, expected.get(name, {}), name)


class FailClosed(unittest.TestCase):
    """Every value that is not a valid plan fails; nothing falls back."""

    BAD = {
        'unknown jurisdiction': '{"us-zz": 2}',
        'a path, not a jurisdiction': '{"us-co/statutes": 2}',
        'a chunk leg name': '{"us-co.2": 2}',
        'zero': '{"us-co": 0}',
        'negative': '{"us-co": -1}',
        'above the bound': '{"us-co": 9}',
        'far above the bound': '{"us-co": 100000}',
        'a fraction': '{"us-co": 2.5}',
        'an integral float': '{"us-co": 2.0}',
        'an exponent': '{"us-co": 2e0}',
        'a string count': '{"us-co": "2"}',
        'a boolean count': '{"us-co": true}',
        'a null count': '{"us-co": null}',
        'a list count': '{"us-co": [2]}',
        'NaN': '{"us-co": NaN}',
        'Infinity': '{"us-co": Infinity}',
        'a duplicate key': '{"us-co": 2, "us-co": 3}',
        'a duplicate key with the same count': '{"us": 2, "us": 2}',
        'malformed JSON': '{"us-co": 2',
        'trailing text': '{"us-co": 2} x',
        'single quotes': "{'us-co': 2}",
        'not JSON at all': 'us-co=3',
        'a bare number': '3',
        'a list': '["us-co"]',
        'an empty object': '{}',
        'null': 'null',
        'only whitespace': ' ',
        'a newline': '\n',
    }

    def test_each_bad_value_is_refused_by_the_program(self):
        for name, value in self.BAD.items():
            with self.subTest(case=name):
                result = plan_result(value)
                self.assertEqual(result.returncode, 1, name)
                self.assertEqual(result.stdout, '', name)
                self.assertIn('::error::split-legs: ', result.stderr, name)

    def test_each_bad_value_fails_the_shards_job_before_any_leg(self):
        with tempfile.TemporaryDirectory(prefix='split-legs-') as directory:
            root = Path(directory)
            base, head = make_tree(root, tree_files())
            for name, value in self.BAD.items():
                with self.subTest(case=name):
                    result = coverage.run_legs(root, event='push', base=base, head=head, split_legs=value)
                    self.assertEqual(result['returncode'], 1, name)
                    self.assertIn('::error::split-legs: ', result['stderr'], name)
                    self.assertNotIn('matrix', result, name)

    def test_explicit_validation_roots_are_refused(self):
        with tempfile.TemporaryDirectory(prefix='split-legs-') as directory:
            root = Path(directory)
            base, head = make_tree(root, tree_files())
            for value in ('{"us-co": 2}', 'not even JSON'):
                result = coverage.run_legs(root, event='push', base=base, head=head, split_legs=value,
                                           compute_env={'VALIDATE_ROOTS_INPUT': 'us-co/statutes'})
                self.assertEqual(result['returncode'], 1, value)
                self.assertIn('needs validate-roots "auto"', result['stderr'])

    def test_caller_roots_that_resolve_to_explicit_roots_are_refused(self):
        # validate-roots stays "auto", but a changed caller input names a root
        # outside the auto shards: the run resolves to one explicit leg.
        caller = {'CALLER_INPUTS_CHANGED': 'true',
                  'CALLER_VALIDATION_ROOTS': json.dumps({'base': ['us-co/manual'], 'candidate': ['auto']})}
        with tempfile.TemporaryDirectory(prefix='split-legs-') as directory:
            root = Path(directory)
            base, head = make_tree(root, tree_files())
            plain = coverage.run_legs(root, event='pull_request', base=base, head=head, compute_env=caller,
                                      legs=set())
            self.assertEqual(plain['matrix'], ['__all__'])
            result = coverage.run_legs(root, event='pull_request', base=base, head=head, compute_env=caller,
                                       split_legs='{"us-co": 2}')
            self.assertEqual(result['returncode'], 1)
            self.assertIn('resolved explicit roots (explicit, from the validate-roots input or the caller-roots check)',
                          result['stderr'])

    def test_good_values_give_a_canonical_plan(self):
        for value, expected in (('{"us-co": 3, "us": 3}', '{"us":3,"us-co":3}'),
                                (' {"us-co":1} ', '{"us-co":1}'),
                                ('{"us-ak": 8}', '{"us-ak":8}')):
            result = plan_result(value)
            self.assertEqual((result.returncode, result.stdout.strip()), (0, expected), result.stderr)

    def test_a_matrix_above_the_github_limit_is_refused(self):
        shards = [f'us-x{index:02d}' for index in range(33)]
        plan = json.dumps({shard: 8 for shard in shards})
        self.assertEqual(plan_result(plan, shards).returncode, 0)
        result = program('expand', env={'SPLIT_LEGS_PLAN': plan}, stdin='\n'.join(shards))
        self.assertEqual(result.returncode, 1)
        self.assertIn('264 legs, more than the 256', result.stderr)
        plan = json.dumps({shard: 8 for shard in shards[:32]})
        result = program('expand', env={'SPLIT_LEGS_PLAN': plan}, stdin='\n'.join(shards[:32]))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(len(result.stdout.split()), 256)

    def test_a_leg_outside_the_plan_has_no_chunk_identity(self):
        plan = '{"us":3,"us-co":3}'
        for shard in ('us-co.1', 'us-co.4', 'us-co.02', 'us-ak.2', '__all__', 'us-co.', '.2', 'us-co.2.2', ''):
            with self.subTest(shard=shard):
                result = program('identity', env={'SPLIT_LEGS_PLAN': plan, 'SHARD': shard})
                self.assertEqual(result.returncode, 1, result.stdout)
        for shard, expected in (('us-co', 'us-co 1 3'), ('us-co.3', 'us-co 3 3'),
                                ('us.2', 'us 2 3'), ('us-ak', 'us-ak 1 1')):
            result = program('identity', env={'SPLIT_LEGS_PLAN': plan, 'SHARD': shard})
            self.assertEqual(result.stdout.strip(), expected, result.stderr)

    def test_a_chunk_leg_without_the_plan_fails(self):
        resolve = BY_NAME['Resolve shard validation roots']
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / 'output'
            for shard, code in (('us-co.2', 1), ('us-co', 0)):
                output.write_text('')
                env = {**os.environ, 'SHARD': shard, 'VALIDATE_ROOTS_INPUT': 'auto', 'GITHUB_OUTPUT': str(output),
                       'SPLIT_LEGS_PROGRAM': PROGRAM}
                env.pop('SPLIT_LEGS_PLAN', None)
                result = subprocess.run(['bash', '-c', resolve['run']], env=env, capture_output=True, text=True)
                self.assertEqual(result.returncode, code, result.stdout + result.stderr)
                if code:
                    self.assertIn('::error::split-legs: leg us-co.2 is a chunk leg', result.stderr)
                    self.assertNotIn('roots=', output.read_text())
                else:
                    self.assertIn('roots=us-co\n', output.read_text())

    def test_a_stored_plan_is_checked_again(self):
        for plan in ('', '{}', '{"us-co": 9}', '{"us-co": "3"}', '{"US": 2}', '[]', '{"us-co":2,"us-co":3}'):
            with self.subTest(plan=plan):
                self.assertEqual(program('identity', env={'SPLIT_LEGS_PLAN': plan, 'SHARD': 'us-co'}).returncode, 1)
                self.assertEqual(program('expand', env={'SPLIT_LEGS_PLAN': plan}, stdin='us-co\n').returncode, 1)

    def test_the_filter_refuses_bad_arguments_and_lists(self):
        with tempfile.TemporaryDirectory() as directory:
            listing = Path(directory) / 'list.txt'
            for arguments in (('1', '1'), ('0', '3'), ('4', '3'), ('', '3'), ('1', '9'), ('x', '3'),
                              ('01', '3'), ('1', '3.0'), ('1',), ()):
                listing.write_bytes(b'us-co/statutes/a.yaml\n')
                with self.subTest(arguments=arguments):
                    paths = [str(listing)] if len(arguments) == 2 else []
                    result = program('filter', *arguments, *paths)
                    self.assertEqual(result.returncode, 1)
                    self.assertEqual(listing.read_bytes(), b'us-co/statutes/a.yaml\n')
            for content in (b'a.yaml', b'a.yaml\na.yaml\n', b'a.yaml\n\nb.yaml\n'):
                listing.write_bytes(content)
                result = program('filter', '1', '2', str(listing))
                self.assertEqual(result.returncode, 1, content)
                self.assertEqual(listing.read_bytes(), content)
            self.assertEqual(program('nothing').returncode, 1)
            self.assertEqual(program().returncode, 1)


class Expansion(unittest.TestCase):
    PLAN = {'us-co': 3, 'us': 2}

    def test_each_planned_leg_is_followed_by_its_chunk_legs_and_first_stays(self):
        unsplit, split = runs(tree_files(), plan=self.PLAN, legs=set())
        self.assertEqual(unsplit['matrix'], ['us-ak', 'us-co', 'us'])
        self.assertEqual(split['matrix'], ['us-ak', 'us-co', 'us-co.2', 'us-co.3', 'us', 'us.2'])
        self.assertEqual(split['first'], unsplit['first'])
        self.assertEqual(split['split-legs'], '{"us":2,"us-co":3}')
        # A full run deals the waiver ledger over the matrix: chunk legs are keys.
        self.assertNotIn('audit-partition-keys', split)
        self.assertNotIn('split-legs', unsplit)

    def test_required_check_names_do_not_change(self):
        self.assertEqual(JOBS['validate']['name'], 'validate')
        self.assertEqual(JOBS['validate-complete']['name'], 'validate')
        self.assertEqual(JOBS['validate']['strategy']['matrix']['shard'],
                         '${{ fromJSON(needs.shards.outputs.matrix) }}')
        unsplit, split = runs(tree_files(), plan=self.PLAN, legs=set())
        # Every leg of the unsplit run keeps its name (validate (<leg>)), in order.
        self.assertEqual([leg for leg in split['matrix'] if '.' not in leg], unsplit['matrix'])

    def test_a_count_of_one_adds_no_leg(self):
        unsplit, split = runs(tree_files(), plan={'us-co': 1}, legs=set())
        self.assertEqual(split['matrix'], unsplit['matrix'])

    def test_leg_start_order_can_name_chunk_legs_and_first_does_not_follow(self):
        unsplit, split = runs(tree_files(), plan=self.PLAN, legs=set(), leg_start_order='us-co.3 us us-co.2')
        self.assertEqual(split['matrix'], ['us-co.3', 'us', 'us-co.2', 'us-ak', 'us-co', 'us.2'])
        self.assertEqual(split['first'], 'us-ak')

    def test_a_changed_caller_input_runs_every_leg_with_its_chunk_legs(self):
        changes = {'us-co/statutes/0/m0.yml': MODULE + '# changed\n'}
        caller = {'CALLER_INPUTS_CHANGED': 'true',
                  'CALLER_VALIDATION_ROOTS': json.dumps({'base': ['auto'], 'candidate': ['auto']})}
        unsplit, split = runs(tree_files(), changes, event='pull_request', plan=self.PLAN,
                              compute_env=caller)
        self.assertEqual(split['matrix'], ['us-ak', 'us-co', 'us-co.2', 'us-co.3', 'us', 'us.2'])
        self.assertEqual(coverage.coverage_problems(unsplit, split, self.PLAN), [])
        self.assertEqual(split['targets']['us-co'][0], 'full-caller-inputs')

    def test_a_narrowed_pull_request_keeps_the_complete_expanded_audit_keys(self):
        # changed-legs-on-pull-request (#170, #178): the program's answer is
        # stubbed; the step expands the selected legs and the complete list.
        changes = edits('us-co', 1, 2, 3)
        unsplit, split = runs(tree_files(), changes, event='pull_request', plan=self.PLAN,
                              changed_legs='true', stub_changed_legs='us-co')
        self.assertEqual(unsplit['matrix'], ['us-co'])
        self.assertEqual(json.loads(unsplit['audit-partition-keys']), JURISDICTIONS)
        self.assertEqual(split['matrix'], ['us-co', 'us-co.2', 'us-co.3'])
        self.assertEqual(json.loads(split['audit-partition-keys']),
                         ['us-ak', 'us-co', 'us-co.2', 'us-co.3', 'us', 'us.2'])
        self.assertEqual(coverage.coverage_problems(unsplit, split, self.PLAN), [])

    def test_the_narrowed_audit_keys_equal_the_full_runs_matrix(self):
        # The same records go to the same keys in a narrowed and a full run.
        full_unsplit, full = runs(tree_files(), plan=self.PLAN, legs=set())
        unsplit, narrowed = runs(tree_files(), edits('us', 1), event='pull_request', plan=self.PLAN,
                                 changed_legs='true', stub_changed_legs='us')
        self.assertEqual(narrowed['matrix'], ['us', 'us.2'])
        self.assertEqual(json.loads(narrowed['audit-partition-keys']), full['matrix'])

    def test_a_plan_for_a_jurisdiction_that_is_not_selected_adds_no_leg(self):
        unsplit, split = runs(tree_files(), edits('us-ak', 2), event='pull_request', plan=self.PLAN)
        self.assertEqual(unsplit['matrix'], ['us-ak'])
        self.assertEqual(split['matrix'], ['us-ak'])
        self.assertEqual(split['targets']['us-ak'], unsplit['targets']['us-ak'])


class Coverage(unittest.TestCase):
    """The union of a jurisdiction's chunks equals its unsplit leg, each file once."""

    def assertCovered(self, unsplit, split, plan, minimum=1):
        self.assertEqual(coverage.coverage_problems(unsplit, split, plan), [])
        for jurisdiction in plan:
            if jurisdiction in unsplit['targets']:
                self.assertGreaterEqual(len(unsplit['targets'][jurisdiction][1]), minimum, jurisdiction)

    def test_full_push_mode(self):
        for plan in ({'us-co': 2}, {'us-co': 3, 'us': 3}, {'us-ak': 8, 'us-co': 5, 'us': 4}):
            with self.subTest(plan=plan):
                unsplit, split = runs(tree_files(count=40), plan=plan)
                self.assertEqual(split['targets']['us-co'][0], 'full-push')
                self.assertCovered(unsplit, split, plan, minimum=40)

    def test_changed_mode_with_edits_additions_and_removals(self):
        changes = {**edits('us-co', 0, 3, 4, 9, 10, 15), 'us-co/statutes/1/m4.yaml': None,
                   'us-co/statutes/9/new.yaml': MODULE, 'us-co/statutes/9/new.test.yaml': 'tests: []\n',
                   'us-co/regulations/2/m9.test.yaml': 'tests: [changed]\n'}
        unsplit, split = runs(tree_files(), changes, event='pull_request', plan={'us-co': 3})
        self.assertEqual(split['matrix'], ['us-co', 'us-co.2', 'us-co.3'])
        self.assertEqual(unsplit['targets']['us-co'][0], 'changed')
        self.assertCovered(unsplit, split, {'us-co': 3}, minimum=5)

    def test_changed_legs_mode(self):
        changes = {**edits('us-co', 1, 2, 3, 5, 6), **edits('us', 1, 2, 7)}
        unsplit, split = runs(tree_files(), changes, event='pull_request', plan={'us-co': 2, 'us': 3},
                              changed_legs='true', stub_changed_legs='us-co us')
        self.assertEqual(split['matrix'], ['us-co', 'us-co.2', 'us', 'us.2', 'us.3'])
        self.assertCovered(unsplit, split, {'us-co': 2, 'us': 3}, minimum=3)

    def test_import_aware_revalidation_names_the_jurisdiction_for_every_chunk(self):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import test_validate_rulespec_workflow as harness
        files = harness.selection_files()
        files['us-sc/statutes/local.yaml'] = harness.selection_module('us-ma:statutes/local#first')
        for index in range(12):
            files[f'us-sc/statutes/extra{index}.yaml'] = harness.selection_module()
            files[f'us-sc/statutes/extra{index}.test.yaml'] = 'tests: []\n'
        provider = 'us-ma/statutes/local.yaml'
        plan = {'us-sc': 3, 'us-ma': 2}
        unsplit, split = runs(files, {provider: files[provider] + '# changed\n'}, event='pull_request',
                              plan=plan, import_aware='true')
        self.assertIn('us-sc', json.loads(unsplit['revalidate-shards']))
        self.assertEqual(split['revalidate-shards'], unsplit['revalidate-shards'])
        for leg in ('us-sc', 'us-sc.2', 'us-sc.3'):
            self.assertEqual(split['targets'][leg][0], 'full-dependencies', leg)
        self.assertCovered(unsplit, split, plan)
        self.assertGreaterEqual(len(unsplit['targets']['us-sc'][1]), 13)

    def test_scoped_drift_run(self):
        targets = [path for path in tree_files() if path.startswith('us-co/') and path.endswith('ml')
                   and '/manual/' not in path][:15]
        drift = {'DRIFT_TARGETS': json.dumps(targets)}
        unsplit, split = runs(tree_files(), event='schedule', plan={'us-co': 3}, compute_env=drift)
        self.assertEqual(unsplit['targets']['us-co'][0], 'drift-targets')
        self.assertCovered(unsplit, split, {'us-co': 3}, minimum=5)

    def test_the_known_bad_partitions_are_rejected(self):
        unsplit = ['a.yaml', 'b.yaml', 'c.yaml']
        self.assertEqual(coverage.partition_problems(unsplit, {1: ['a.yaml', 'c.yaml'], 2: ['b.yaml']}), [])
        self.assertEqual(coverage.partition_problems(unsplit, {1: ['a.yaml'], 2: ['b.yaml']}),
                         ['in no chunk: c.yaml'])
        self.assertEqual(coverage.partition_problems(unsplit, {1: ['a.yaml', 'c.yaml'], 2: ['b.yaml', 'c.yaml']}),
                         ['in 2 chunks: c.yaml'])
        self.assertEqual(coverage.partition_problems(unsplit, {1: unsplit, 2: ['d.yaml']}),
                         ['not in the unsplit leg: d.yaml'])
        self.assertEqual(coverage.pairing_problems({1: ['a.yaml'], 2: []}, {1: [], 2: ['a.test.yaml']}),
                         ['test a.test.yaml in chunk 2, module in chunk 1'])
        # A chunk leg beyond the plan, holding a copy of a share.
        plan = {'us-co': 2}
        unsplit = {'matrix': ['us-co'], 'targets': {'us-co': ('full-push', unsplit_files := ['a.yaml', 'b.yaml'], [])}}
        good = {'matrix': ['us-co', 'us-co.2'],
                'targets': {'us-co': ('full-push', ['a.yaml'], []), 'us-co.2': ('full-push', ['b.yaml'], [])}}
        self.assertEqual(coverage.coverage_problems(unsplit, good, plan), [])
        extra = {'matrix': good['matrix'] + ['us-co.3'],
                 'targets': {**good['targets'], 'us-co.3': ('full-push', unsplit_files[:1], [])}}
        self.assertEqual(coverage.coverage_problems(unsplit, extra, plan), [
            "the split matrix ['us-co', 'us-co.2', 'us-co.3'] is not the unsplit matrix with its chunk legs",
            'us-co.3: a chunk leg outside the plan'])
        stray = {'matrix': good['matrix'] + ['us.2'], 'targets': {**good['targets'], 'us.2': ('full-push', [], [])}}
        unsplit_us = {**unsplit, 'matrix': ['us-co', 'us']}
        self.assertIn('us.2: a chunk leg outside the plan', coverage.coverage_problems(unsplit_us, stray, plan))
        reordered = {**good, 'matrix': ['us-co.2', 'us-co']}
        self.assertEqual(coverage.coverage_problems(unsplit, reordered, plan), [])

    def mutated(self, old, new):
        assert SOURCE.count(old) == 1, old
        return SOURCE.replace(old, new)

    def test_a_filter_that_drops_a_file_is_caught(self):
        # The leg does not fail: only the coverage comparison sees the loss.
        text = self.mutated('mine = deal(entries, chunks)[chunk]', 'mine = deal(entries, chunks)[chunk][1:]')
        self.assertMutantCaught(text, leg_fails=False)

    def test_a_filter_that_keeps_a_file_in_two_chunks_is_caught(self):
        text = self.mutated('mine = deal(entries, chunks)[chunk]',
                            'mine = deal(entries, chunks)[chunk] + deal(entries, chunks).get(chunk + 1, [])')
        self.assertMutantCaught(text)

    def assertMutantCaught(self, text, leg_fails=None):
        plan = {'us-co': 3}
        with tempfile.TemporaryDirectory(prefix='split-legs-') as directory:
            root = Path(directory)
            base, head = make_tree(root, tree_files(count=40))
            unsplit = coverage.run_legs(root, event='push', base=base, head=head)
            try:
                split = coverage.run_legs(root, event='push', base=base, head=head,
                                          split_legs=json.dumps(plan), workflow_text=text)
            except AssertionError:
                self.assertIsNot(leg_fails, False, 'the mutant should run and lose files')
                return  # the mutant failed a leg: caught
            problems = coverage.coverage_problems(unsplit, split, plan)
            self.assertNotEqual(problems, [])
            if leg_fails is False:
                self.assertTrue(all('in no chunk' in problem for problem in problems), problems)

    @unittest.skipUnless(BASH4, 'the closure step needs Bash 4 (the workflow runs Bash 5)')
    def test_the_change_closure_is_dealt_like_the_full_selection(self):
        files = tree_files(count=40)
        # Importers of the changed module, in the jurisdiction and outside it.
        for index in range(1, 30, 3):
            files[f'us-co/statutes/{index // 4}/m{index}.yaml'] = MODULE + 'imports: [us-co:statutes/0/m0]\n'
        files['us/statutes/x.yaml'] = MODULE + 'imports: [us-co:statutes/0/m0]\n'
        changes = {'us-co/statutes/0/m0.yml': None, 'us-co/statutes/0/m0.yaml': MODULE + '# new\n',
                   **edits('us-co', 8, count=40)}
        plan = {'us-co': 3}
        with tempfile.TemporaryDirectory(prefix='split-legs-') as directory:
            root = Path(directory)
            base, head = make_tree(root, files, changes)
            whole = coverage.run_closure(root, base=base, head=head, jurisdiction='us-co')
            self.assertGreaterEqual(len(whole), 10)
            shares = {chunk: coverage.run_closure(root, base=base, head=head, jurisdiction='us-co',
                                                  chunk=chunk, chunks=3) for chunk in (1, 2, 3)}
            self.assertEqual(coverage.partition_problems(whole, shares), [])
            # A chunk validates early only modules that it validates in full:
            # the full-push targets of the same tree, dealt the same way.
            split = coverage.run_legs(root, event='push', base=head, head=head, split_legs=json.dumps(plan))
            for chunk, leg in coverage.chunk_legs(plan, 'us-co').items():
                self.assertLessEqual(set(shares[chunk]), set(split['targets'][leg][1]), leg)

    @unittest.skipUnless(BASH4, 'the companion step needs Bash 4 (the workflow runs Bash 5)')
    def test_companion_test_workers_run_each_chunks_share_once(self):
        unsplit, split = runs(tree_files(count=40), plan={'us-co': 3})
        expected = sorted(unsplit['targets']['us-co'][2])
        ran = []
        for leg in ('us-co', 'us-co.2', 'us-co.3'):
            ran += coverage.companion_runs(split['targets'][leg][2], '4')
        self.assertEqual(sorted(ran), expected)


# Each step of a validation leg and how a chunk leg runs it. A new step must
# be added here, so that someone decides how it runs in a chunk leg.
#   setup: runs in every leg (the leg needs it); identical work, no targets.
#   per-leg: runs in every leg on that leg's own share (audit key, artifact).
#   split: runs on the leg's target list, which the chunk filter dealt.
#   first: the first leg only (repository-wide gates); never a chunk leg.
#   chunk-1: chunk 1 only (a check that every leg runs alike).
STEP_CLASSES = {
    'Free runner disk space': 'setup',
    'Checkout rules repository': 'setup',
    'Authorize exact reviewed migration': 'setup',
    'Resolve shard validation roots': 'setup',
    'Set up Python': 'setup',
    'Install the rollback ledger parser': 'setup',
    'Prove exact protected-main rollback rewind': 'setup',
    'Resolve RuleSpec toolchain': 'setup',
    'Reserve isolated dependency directories': 'setup',
    'Checkout axiom-encode': 'setup',
    'Relocate dependency axiom-encode': 'setup',
    'Checkout axiom-rules-engine': 'setup',
    'Relocate dependency axiom-rules-engine': 'setup',
    'Checkout axiom-corpus': 'setup',
    'Relocate dependency axiom-corpus': 'setup',
    'Checkout rulespec-us canonical targets': 'setup',
    'Relocate dependency rulespec-us': 'setup',
    'Authenticate dependency commits': 'setup',
    'Validate composer pin': 'setup',
    'Checkout axiom-compose': 'setup',
    'Relocate dependency axiom-compose': 'setup',
    'Release dependency staging directory': 'setup',
    'Authenticate composer commit': 'setup',
    'Snapshot authenticated dependency sources': 'setup',
    'Install uv': 'setup',
    'Install Rust toolchain': 'setup',
    'Set up Go 1.26.1': 'setup',
    'Install Python dependencies': 'setup',
    # Its repository-wide part runs on the first leg only (IS_FIRST_SHARD);
    # every leg needs the skip list it writes.
    'Verify immutable retired-schema freeze': 'setup',
    'Fetch pinned signed corpus release object': 'setup',
    'Authenticate signed corpus provenance commit': 'setup',
    "Place the pinned corpus release's provisions": 'setup',
    'Provision protected verification supervisor': 'setup',
    'Build protected axiom-compose runtime': 'setup',
    'Build axiom-rules-engine': 'setup',
    'Expose axiom-rules-engine on PATH': 'setup',
    'Link axiom-rules-engine as sibling checkout': 'setup',
    'Report the background disk cleanup': 'setup',
    'Reject obsolete generated files': 'first',
    'Reject disallowed repository layout': 'first',
    'Validate the change closure first': 'split',
    'Stage the waiver shadow preparation': 'per-leg',
    'Stage the verifier restate check': 'per-leg',
    # The audit is dealt over the partition keys; each chunk leg is a key.
    'Enforce validation waiver ratchet': 'per-leg',
    'Upload incremental waiver shadow record': 'per-leg',
    'Upload validation waiver audit report': 'per-leg',
    'Prepare protected-base manifest audit': 'first',
    'Select RuleSpec validation targets': 'split',
    'Record the encoder-main verifier': 'first',
    'Stage the carry base-release placement': 'first',
    'Reject manual RuleSpec changes': 'first',
    'Validate RuleSpec YAML': 'split',
    'Execute RuleSpec companion tests': 'split',
    'Validate RuleSpec proofs and claims': 'split',
    'Require money proof atoms': 'first',
    'Validate PolicyEngine oracle coverage classification': 'chunk-1',
    'Reserve oracle coverage staging directory': 'setup',
    'Checkout changed-file oracle coverage classifier': 'setup',
    'Relocate dependency axiom-encode-oracle-coverage': 'setup',
    'Release oracle coverage staging directory': 'setup',
    'Install changed-file oracle coverage classifier': 'setup',
    'Validate changed PolicyEngine oracle coverage classification': 'split',
    'Run repository tests': 'first',
}
FIRST = 'matrix.shard == needs.shards.outputs.first'
LISTS = ('$RULESPEC_FILE_LIST', '$RULESPEC_TEST_FILE_LIST')


def run_once_problems(document, legs_of_plans):
    """How a run-once step could run in a chunk leg after the first."""
    problems = []
    steps = document['jobs']['validate']['steps']
    for step in steps:
        kind = STEP_CLASSES.get(step['name'])
        if kind == 'first' and FIRST not in step.get('if', ''):
            problems.append(f"{step['name']}: not gated to the first leg")
        if kind == 'split' and step['name'] not in ('Select RuleSpec validation targets',
                                                    'Validate the change closure first'):
            if not any(name in step['run'] for name in LISTS):
                problems.append(f"{step['name']}: does not read the dealt target lists")
        if kind == 'chunk-1':
            for chunk, expected in (('2', False), ('3', False), ('1', True), ('', True)):
                if oracle_step_runs(step, chunk) != expected:
                    problems.append(f"{step['name']}: runs={not expected} in chunk {chunk or 'unset'}")
        if (kind in ('split', 'per-leg') and 'if' in step and 'needs.shards.outputs.first' in step['if']):
            problems.append(f"{step['name']}: a {kind} step tied to the first leg")
    # `first` is always a jurisdiction leg, never a chunk leg.
    for legs, first in legs_of_plans:
        if '.' in first or first not in legs:
            problems.append(f'first leg {first} is a chunk leg or not a leg')
    return problems


def oracle_step_runs(step, chunk):
    """Run the step's script with a stand-in encoder; True when it was called."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        bin_path = root / 'bin'
        bin_path.mkdir()
        marker = root / 'called'
        encoder = bin_path / 'axiom-encode'
        encoder.write_text(f'#!/bin/sh\ntouch {marker}\n')
        encoder.chmod(encoder.stat().st_mode | stat.S_IXUSR)
        (bin_path / 'python').symlink_to(sys.executable)
        integrity = root / 'check.py'
        integrity.write_text('raise SystemExit(0)\n')
        source = step['run'].replace('/opt/axiom-dependency-integrity/check.py', str(integrity))
        env = {'PATH': f"{bin_path}:{os.environ['PATH']}", 'HOME': str(root), 'GITHUB_WORKSPACE': str(root),
               'ORACLE_COVERAGE_FAIL_ON_EMPTY': 'false', 'SPLIT_LEGS_CHUNK': chunk}
        result = subprocess.run(['bash', '-c', source], env=env, capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        return marker.exists()


class RunOnce(unittest.TestCase):
    def test_every_step_of_a_leg_is_classified(self):
        self.assertEqual([step['name'] for step in STEPS], list(STEP_CLASSES))

    def plans(self):
        legs_of_plans = []
        for plan in ({'us-co': 3}, {'us-ak': 2}, {'us-ak': 8, 'us': 2}, {'us-ak': 1, 'us-co': 2, 'us': 3}):
            unsplit, split = runs(tree_files(count=4), plan=plan, legs=set())
            legs_of_plans.append((split['matrix'], split['first']))
            unsplit, split = runs(tree_files(count=4), plan=plan, legs=set(), leg_start_order='us-ak.2 us.2')
            legs_of_plans.append((split['matrix'], split['first']))
        return legs_of_plans

    def test_no_run_once_step_can_run_in_a_later_chunk(self):
        self.assertEqual(run_once_problems(DOCUMENT, self.plans()), [])

    def test_a_run_once_step_in_chunk_2_is_caught(self):
        # Known bad: the oracle gate removed, a first-leg gate removed, and a
        # first leg that is a chunk leg.
        ungated = SOURCE.replace(
            '          if [ "${SPLIT_LEGS_CHUNK:-1}" != "1" ]; then\n'
            '            echo "split-legs: chunk $SPLIT_LEGS_CHUNK leaves', '          if false; then\n'
            '            echo "split-legs: chunk $SPLIT_LEGS_CHUNK leaves', 1)
        self.assertNotEqual(ungated, SOURCE)
        problems = run_once_problems(yaml.safe_load(ungated), [])
        self.assertIn('Validate PolicyEngine oracle coverage classification: runs=True in chunk 2', problems)
        document = yaml.safe_load(SOURCE)
        steps = {step['name']: step for step in document['jobs']['validate']['steps']}
        steps['Run repository tests']['if'] = '${{ inputs.run-pytest }}'
        self.assertEqual(run_once_problems(document, []), ['Run repository tests: not gated to the first leg'])
        self.assertEqual(run_once_problems(DOCUMENT, [(['us-co.2', 'us-co'], 'us-co.2')]),
                         ['first leg us-co.2 is a chunk leg or not a leg'])

    def test_the_target_lists_are_written_only_by_the_selection(self):
        writers = [step['name'] for step in STEPS if 'RULESPEC_FILE_LIST=' in step.get('run', '')]
        self.assertEqual(writers, ['Select RuleSpec validation targets'])

    def test_the_filter_runs_after_the_last_change_to_the_lists(self):
        run = BY_NAME['Select RuleSpec validation targets']['run']
        filtered = run.index('"$SPLIT_LEGS_PROGRAM" filter')
        self.assertLess(run.index('sort -u "$test_file_list" -o "$test_file_list"'), filtered)
        self.assertLess(filtered, run.index('echo "RULESPEC_FILE_LIST=$rulespec_file_list"'))
        self.assertNotIn('>> "$rulespec_file_list"', run[filtered:])
        self.assertNotIn('add_rulespec_target', run[filtered:])


class OffEquivalence(unittest.TestCase):
    """With the input empty or absent, the workflow is the one before the input."""

    STRIPPED = coverage.strip_split_legs(SOURCE)

    def test_the_blocks_are_balanced_and_removing_them_removes_the_input(self):
        starts = re.findall(r'(?m)^ *# split-legs-start$', SOURCE)
        ends = re.findall(r'(?m)^ *# split-legs-end$', SOURCE)
        self.assertEqual(len(starts), len(ends))
        self.assertGreater(len(starts), 0)
        for name in ('split-legs', 'SPLIT_LEGS', 'split_legs', 'split-chunk', 'split-jurisdiction'):
            self.assertNotIn(name, self.STRIPPED, name)
        stripped = yaml.safe_load(self.STRIPPED)
        self.assertNotIn('split-legs', stripped[True]['workflow_call']['inputs'])
        self.assertEqual([step['name'] for step in stripped['jobs']['validate']['steps']], list(STEP_CLASSES))

    def test_every_block_is_inert_without_a_plan(self):
        # Each shell block opens with a test that is false when the input is
        # empty: the plan, the jurisdiction or the chunk count is empty.
        blocks = re.findall(r'(?ms)^ *# split-legs-start\n(.*?)^ *# split-legs-end$', SOURCE)
        guards = ('if [ -n "${SPLIT_LEGS:-}" ]; then', 'if [ -n "$split_legs_plan" ]',
                  'if [ -n "${SPLIT_LEGS_PLAN:-}" ]; then', 'if [ -n "${SPLIT_LEGS_JURISDICTION:-}" ]; then',
                  'if [ "${SPLIT_LEGS_CHUNKS:-1}" != "1" ]; then', 'if [ "${SPLIT_LEGS_CHUNK:-1}" != "1" ]; then')
        shell = 0
        for block in blocks:
            code = [line.strip() for line in block.splitlines() if line.strip() and not line.strip().startswith('#')]
            if re.match(r'[A-Za-z_-]+:( |$)', code[0]):
                continue  # YAML: the input, an output or environment bindings
            shell += 1
            self.assertTrue(code[0].startswith(guards) or code[0] == 'split_legs_plan=""', code[0])
        self.assertEqual(shell, 8)

    def test_without_the_input_every_output_is_the_one_before(self):
        cases = {
            'push': dict(changes=None, event='push'),
            'pull request': dict(changes=edits('us-co', 1, 2), event='pull_request'),
            'two jurisdictions': dict(changes={**edits('us-co', 1), **edits('us', 2)}, event='pull_request'),
            'changed legs': dict(changes={**edits('us-co', 1), **edits('us', 2)}, event='pull_request',
                                 changed_legs='true', stub_changed_legs='us-co'),
            'caller input': dict(changes=edits('us-co', 1), event='pull_request', compute_env={
                'CALLER_INPUTS_CHANGED': 'true',
                'CALLER_VALIDATION_ROOTS': json.dumps({'base': ['auto'], 'candidate': ['auto']})}),
        }
        for name, arguments in cases.items():
            with self.subTest(case=name), tempfile.TemporaryDirectory(prefix='split-legs-') as directory:
                root = Path(directory)
                base, head = make_tree(root, tree_files(count=8), arguments.pop('changes'))
                before = coverage.run_legs(root, base=base, head=head, workflow_text=self.STRIPPED, **arguments)
                for value in (None, ''):
                    after = coverage.run_legs(root, base=base, head=head, split_legs=value, **arguments)
                    self.assertEqual(after['raw'], before['raw'], (name, value))
                    self.assertEqual(after['stderr'], before['stderr'], (name, value))


if __name__ == '__main__':
    unittest.main()

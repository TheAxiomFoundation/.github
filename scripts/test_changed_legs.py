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


def repository(root, shards, extra=(), base_files=None):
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
    for path, content in (base_files or {}).items():
        write(root, path, content)
    return commit(root)


def write(root, path, content):
    target = root / path
    target.parent.mkdir(parents=True, exist_ok=True)
    if isinstance(content, bytes):
        target.write_bytes(content)
    else:
        target.write_text(content)


def commit(root, index=None):
    git(root, 'add', '-A')
    if index is not None:
        # Names that a host filesystem cannot hold go into the tree directly.
        index(root)
    git(root, 'commit', '-q', '--allow-empty', '-m', 'commit')
    return git(root, 'rev-parse', 'HEAD')


def select(changes=None, *, shards=SHARDS, env=None, mutate=None, index=None, base=None, head=None,
           path_prefix=None, all_shards=None, extra=(), base_files=None):
    """Run the workflow's program on a real two-commit repository.

    Returns (legs, stderr, returncode). `legs` is the list that the step
    reads; an empty list means "not applied": the usual selection decides.
    """
    with tempfile.TemporaryDirectory(prefix='changed-legs-') as directory:
        root = Path(directory)
        base_commit = repository(root, shards, extra, base_files)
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
            'PR_BASE_SHA': base_commit if base is None else (base(root) if callable(base) else base),
            'HEAD_SHA': head_commit if head is None else (head(root) if callable(head) else head),
            'REPOSITORY': 'TheAxiomFoundation/rulespec-us',
            'PR_HEAD_REPOSITORY': 'TheAxiomFoundation/rulespec-us',
            'DEFAULT_BRANCH': 'main',
            'PR_BASE_REF': 'main',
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


def manifest(*paths):
    return json.dumps({'applied_files': [{'path': path, 'sha256': 'a' * 64} for path in paths]}) + '\n'


def unit(shard, name='b'):
    """One encoded unit: its module, its companion test and its manifest."""
    return {
        f'{shard}/statutes/{name}.yaml': MODULE,
        f'{shard}/statutes/{name}.test.yaml': 'tests: []\n',
        f'.axiom/encoding-manifests/{shard}/statutes/{name}.json': manifest(
            f'{shard}/statutes/{name}.yaml', f'{shard}/statutes/{name}.test.yaml',
        ),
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
        self.assertLegs(['us-ms'], select({
            '.axiom/encoding-manifests/us-ms/statutes/a.json': manifest('us-ms/statutes/a.yaml'),
        }))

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

    def test_a_merge_commit_head_gives_the_pull_request_changes_only(self):
        # The real shape: the base is the tip of main, which moved (a shared
        # file) after the branch started, and the head is GitHub's merge of
        # the branch into that tip.
        def merge(root):
            git(root, 'checkout', '-q', '-b', 'candidate')
            for path, content in unit('us-il').items():
                write(root, path, content)
            commit(root)
            git(root, 'checkout', '-q', 'main')
            write(root, 'tools/check.py', 'after\n')
            commit(root)
            git(root, 'merge', '-q', '--no-ff', '-m', 'merge', 'candidate')
        # (The helper adds an empty commit after `merge`; the head is the merge.)
        result = select(mutate=merge, head=lambda root: git(root, 'rev-parse', 'HEAD~1'),
                        base=lambda root: git(root, 'rev-parse', 'HEAD~1^1'))
        self.assertLegs(['us-il'], result)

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

    def test_a_manifest_that_names_a_file_of_another_jurisdiction_or_cannot_be_read(self):
        path = '.axiom/encoding-manifests/us-il/statutes/b.json'
        reason = {
            manifest('us-co/statutes/a.yaml'): 'outside its jurisdiction',
            manifest('us-il/statutes/b.yaml', 'us-co/statutes/a.yaml'): 'outside its jurisdiction',
            manifest('us-il/../us-co/statutes/a.yaml'): 'outside its jurisdiction',
            manifest('us-il'): 'outside its jurisdiction',
            manifest('us-il-old/statutes/a.yaml'): 'outside its jurisdiction',
            json.dumps({'applied_files': [{'sha256': 'a' * 64}]}): 'outside its jurisdiction',
            json.dumps({'applied_files': ['us-il/statutes/b.yaml']}): 'outside its jurisdiction',
            json.dumps({'applied_files': []}): 'names no applied file',
            json.dumps({'applied_files': {'path': 'us-il/statutes/b.yaml'}}): 'names no applied file',
            json.dumps({'files': []}): 'cannot be parsed',
            json.dumps(['us-il/statutes/b.yaml']): 'cannot be parsed',
            '{not json': 'cannot be parsed',
            '': 'cannot be parsed',
        }
        for content, expected in reason.items():
            with self.subTest(content=content):
                changes = {**unit('us-il'), path: content}
                self.assertNotApplied(select(changes), expected)
        # A manifest that is not a .json file, and one that the head removes.
        self.assertNotApplied(select({**unit('us-il'), path[:-5] + '.txt': manifest('us-il/statutes/b.yaml')}),
                              'manifest removed or not JSON')
        removed = '.axiom/encoding-manifests/us-il/statutes/old.json'
        self.assertNotApplied(select({removed: None, **unit('us-il')}, extra=(removed,)),
                              'manifest removed or not JSON')

    def test_a_symbolic_link_or_a_submodule_in_the_diff(self):
        def link(path, target):
            def mutate(root):
                (root / path).parent.mkdir(parents=True, exist_ok=True)
                (root / path).symlink_to(target)
            return mutate
        reason = 'a symbolic link or not a regular file'
        # A directory of one jurisdiction that points at another one.
        self.assertNotApplied(select(mutate=link('us-il/regulations', '../us-co/statutes')), reason)
        self.assertNotApplied(select(unit('us-il'), mutate=link('us-il/statutes/c.yaml', 'a.yaml')), reason)
        # A link that the head replaces by a regular file: the base side counts.
        def replace(root):
            (root / 'us-il/statutes/link.yaml').unlink()
            (root / 'us-il/statutes/link.yaml').write_text(MODULE)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository(root, SHARDS)
            (root / 'us-il/statutes/link.yaml').symlink_to('a.yaml')
            base = commit(root)
            replace(root)
            head = commit(root)
            result = subprocess.run(
                [sys.executable, '-I', '-c', PROGRAM.group(1)], cwd=root, capture_output=True, text=True,
                env={**os.environ, 'ALL_SHARDS': ' '.join(SHARDS), 'EVENT_NAME': 'pull_request',
                     'PR_BASE_SHA': base, 'HEAD_SHA': head, 'IMPORT_AWARE_SELECTION': 'false',
                     'DEPENDENCY_PINS_CHANGED': 'false', 'REPOSITORY': 'o/r', 'PR_HEAD_REPOSITORY': 'o/r',
                     'DEFAULT_BRANCH': 'main', 'PR_BASE_REF': 'main'},
            )
            self.assertNotApplied((result.stdout.split(), result.stderr, result.returncode), reason)
        def submodule(root):
            git(root, 'update-index', '--add', '--cacheinfo', f'160000,{"1" * 40},us-il/vendor')
        self.assertNotApplied(select(unit('us-il'), index=submodule), reason)

    def test_a_fork_or_a_base_that_is_not_the_default_branch(self):
        for env, reason in (
            ({'PR_HEAD_REPOSITORY': 'someone/rulespec-us'}, 'fork'),
            ({'PR_HEAD_REPOSITORY': ''}, 'fork'),
            ({'PR_HEAD_REPOSITORY': None}, 'fork'),
            ({'REPOSITORY': '', 'PR_HEAD_REPOSITORY': ''}, 'fork'),
            ({'REPOSITORY': None, 'PR_HEAD_REPOSITORY': None}, 'fork'),
            ({'PR_BASE_REF': 'release'}, 'not the default branch'),
            ({'PR_BASE_REF': ''}, 'not the default branch'),
            ({'PR_BASE_REF': None}, 'not the default branch'),
            ({'DEFAULT_BRANCH': '', 'PR_BASE_REF': ''}, 'not the default branch'),
            ({'DEFAULT_BRANCH': None, 'PR_BASE_REF': None}, 'not the default branch'),
        ):
            with self.subTest(env=env):
                self.assertNotApplied(select(unit('us-il'), env=env), reason)

    def test_a_top_level_file_with_the_name_of_a_shard(self):
        # Not a file of a jurisdiction directory: one path segment only.
        self.assertNotApplied(select({'us-zz': 'x\n', **unit('us-il')}, all_shards=SHARDS + ['us-zz']),
                              "shared or unknown path 'us-zz'")

    def test_a_base_that_is_a_tree_of_this_repository(self):
        # `git diff <tree> <commit>` works; only a commit is an exact base.
        tree = lambda root: git(root, 'rev-parse', 'HEAD~1^{tree}')
        self.assertNotApplied(select(unit('us-il'), base=tree), 'not available')
        self.assertNotApplied(select(unit('us-il'), head=lambda root: git(root, 'rev-parse', 'HEAD^{tree}')),
                              'not available')

    def test_paths_that_only_look_like_the_index_or_a_manifest(self):
        for path in ('.axiom/index-x/a.json', '.axiom/indexes/a.json', '.axiom/index.json',
                     'foo/encoding-manifests/us-il/a.json', 'us-zz/encoding-manifests/us-il/a.json',
                     '.axiom/encoding-manifests-x/us-il/a.json'):
            with self.subTest(path=path):
                self.assertNotApplied(select({path: manifest('us-il/statutes/b.yaml'), **unit('us-il')}),
                                      'shared or unknown path')

    def test_a_base_that_the_head_does_not_hold(self):
        # The base moved (a shared file) after the head was made. Everything
        # that differs between the two counts, not only the head's own commits.
        def diverge(root):
            git(root, 'checkout', '-q', '-b', 'candidate')
            for path, content in unit('us-il').items():
                write(root, path, content)
            commit(root)
            git(root, 'checkout', '-q', 'main')
            write(root, 'tools/check.py', 'after\n')
            commit(root)
            git(root, 'checkout', '-q', 'candidate')
        self.assertNotApplied(
            select(mutate=diverge, base=lambda root: git(root, 'rev-parse', 'main')),
            "shared or unknown path 'tools/check.py'",
        )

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
        self.assertNotApplied(select(unit('us-il'), index=add(b'us-il/statutes/a\x7fb.yaml')), 'not a plain repository path')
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
        # The shadow collector requires one record per leg that ran (the
        # matrix), and each record names the audit's key count, so it reads
        # the keys too. Nothing else does.
        collector = JOBS['waiver-shadow']['steps'][1]
        self.assertEqual(collector['env']['SHADOW_MATRIX'], '${{ needs.shards.outputs.matrix }}')
        self.assertEqual(collector['env']['SHADOW_PARTITION_KEYS'],
                         '${{ needs.shards.outputs.audit-partition-keys }}')
        self.assertEqual(SOURCE.count('needs.shards.outputs.audit-partition-keys'), 2)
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
            '.axiom/encoding-manifests/us-ma/statutes/local.json': manifest('us-ma/statutes/local.yaml'),
        }
        cls.one = {'us-ma/statutes/local.yaml': module}

    def run_step(self, changes, **arguments):
        arguments.setdefault('enabled', False)
        # A branch of the repository against its default branch.
        arguments['compute_env'] = {
            'REPOSITORY': 'TheAxiomFoundation/rulespec-us',
            'PR_HEAD_REPOSITORY': 'TheAxiomFoundation/rulespec-us',
            'DEFAULT_BRANCH': 'main', 'PR_BASE_REF': 'main',
            **(arguments.get('compute_env') or {}),
        }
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
            'fork': dict(changes=self.two, compute_env={'PR_HEAD_REPOSITORY': 'someone/rulespec-us'}),
            'base not main': dict(changes=self.two, compute_env={'PR_BASE_REF': 'release'}),
            'manifest of another jurisdiction': dict(changes={
                **self.two,
                '.axiom/encoding-manifests/us-ma/statutes/local.json': manifest('us-sc/statutes/local.yaml'),
            }),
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


class ShadowCollector(unittest.TestCase):
    """The real "waiver shadow" collector on a narrowed run."""

    @classmethod
    def setUpClass(cls):
        sys.path.insert(0, str(ROOT / 'scripts'))
        import test_validate_rulespec_workflow as harness
        import test_waiver_shadow_workflow as shadow
        cls.shadow = shadow
        # The matrix and the audit keys of a real one-leg narrowed run.
        light = harness.run_import_aware_selection(
            {'us-ma/statutes/local.yaml': harness.selection_module() + '# changed\n'},
            enabled=False, changed_legs='true', compute_env={
                'REPOSITORY': 'o/r', 'PR_HEAD_REPOSITORY': 'o/r',
                'DEFAULT_BRANCH': 'main', 'PR_BASE_REF': 'main',
            })
        cls.matrix = light['matrix']
        cls.keys = light['audit-partition-keys']
        cls.count = len(json.loads(cls.keys))

    def files(self, count):
        shadow = self.shadow
        return {f'waiver-shadow-{shard}': {
            'expected.json': shadow.expected(shard),
            'record.json': shadow.record(shard, partition={'key': shard, 'count': count}),
        } for shard in self.matrix}

    def test_a_one_leg_narrowed_run_passes_with_the_audit_key_count(self):
        self.assertEqual(self.matrix, ['us-ma'])
        self.assertGreater(self.count, 1)
        # The leg's record names the complete key list's count.
        result, summary = self.shadow.run_collector(
            self.files(self.count), matrix=self.matrix, partition_keys=self.keys)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertIn('"agree": 1', result.stdout)
        # Without the keys the collector expects the matrix length: unbound.
        result, _ = self.shadow.run_collector(self.files(self.count), matrix=self.matrix)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn('unbound', result.stdout)

    def test_a_record_dealt_over_the_matrix_alone_is_refused_on_a_narrowed_run(self):
        result, _ = self.shadow.run_collector(
            self.files(len(self.matrix)), matrix=self.matrix, partition_keys=self.keys)
        self.assertEqual(result.returncode, 1, result.stdout)
        self.assertIn(f"expected 'us-ma' of {self.count}", result.stdout)

    def test_keys_that_are_not_a_list_of_distinct_names_that_holds_the_matrix_are_refused(self):
        for keys in ('["us-fl", "us-sc"]', '["us-ma", "us-ma"]', '{"us-ma": 1}', 'us-ma', '[1]', '[""]'):
            with self.subTest(keys=keys):
                result, _ = self.shadow.run_collector(
                    self.files(2), matrix=self.matrix, partition_keys=keys)
                self.assertEqual(result.returncode, 1, result.stdout)
                self.assertIn('audit partition keys', result.stdout)

    def test_a_full_run_is_unchanged(self):
        shadow = self.shadow
        for keys in (None, ''):
            result, _ = shadow.run_collector(shadow.complete(), partition_keys=keys)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)


PENDING_HEADER = (
    '# Declared oracle-coverage debt.\n'
    '# Maintained by: axiom-encode oracle-coverage-pending sync.\n'
    'version: 1\n'
    'issue: https://github.com/TheAxiomFoundation/rulespec-us/issues/1236\n'
)


def pending(*records, ceiling=2, header=PENDING_HEADER):
    """The oracle pending list as its sync tool writes it."""
    body = ''.join(
        f"- legal_id: {legal_id}\n  source: {source}\n  since: '{since}'\n"
        for legal_id, source, since in records
    )
    return f'{header}ceiling: {ceiling}\nentries:\n{body}'


BASE_RECORDS = (
    ('us-ak:policies/a#x', 'bulk', '2026-11-30'),
    ('us-tx:statutes/a#y', 'manual', '2026-07-22'),
)
PENDING_BASE = {'oracle-coverage-pending.yaml': pending(*BASE_RECORDS)}


class OraclePendingList(unittest.TestCase):
    """A merge train adds pending records of the outputs it lands.

    The list is one shared file. It narrows the run only when every record
    the change adds or removes names a known jurisdiction; those legs run.
    Every other change of it runs every leg.
    """

    def run_change(self, content, *, units=(), extra_changes=None):
        changes = {'oracle-coverage-pending.yaml': content}
        for shard in units:
            changes.update(unit(shard))
        changes.update(extra_changes or {})
        return select(changes, base_files=PENDING_BASE)

    def assertLegs(self, expected, result):
        legs, stderr, code = result
        self.assertEqual(code, 0, stderr)
        self.assertEqual(legs, expected, stderr)
        self.assertIn('scope=changed-legs (' + ' '.join(expected) + ')', stderr)

    def assertNotApplied(self, result, reason):
        legs, stderr, code = result
        self.assertEqual(code, 0, stderr)
        self.assertEqual(legs, [], stderr)
        self.assertIn('changed-legs: not applied (', stderr)
        self.assertIn(reason, stderr)

    def test_a_train_adds_the_records_of_its_units(self):
        added = (('us-il:statutes/b#z', 'bulk', '2026-12-19'),
                 ('us:statutes/7/b#w', 'bulk', '2026-12-19'))
        self.assertLegs(['us-il', 'us'], self.run_change(
            pending(*BASE_RECORDS, *added, ceiling=4), units=('us-il', 'us')))

    def test_a_record_of_a_jurisdiction_without_files_adds_its_leg(self):
        added = (('us-co:policies/c#v', 'bulk', '2026-12-19'),)
        self.assertLegs(['us-co', 'us-il'], self.run_change(
            pending(*BASE_RECORDS, *added, ceiling=3), units=('us-il',)))

    def test_a_removed_record_and_a_changed_record_add_their_legs(self):
        self.assertLegs(['us-ak', 'us-il'], self.run_change(
            pending(('us-tx:statutes/a#y', 'manual', '2026-07-22'), ceiling=1), units=('us-il',)))
        changed = (('us-ak:policies/a#x', 'bulk', '2026-12-01'), BASE_RECORDS[1])
        self.assertLegs(['us-ak', 'us-il'], self.run_change(pending(*changed), units=('us-il',)))
        reordered = (BASE_RECORDS[1], BASE_RECORDS[0])
        self.assertNotApplied(self.run_change(pending(*reordered), units=('us-il',)),
                              'the oracle pending list changed no record')

    def test_a_record_of_an_unknown_jurisdiction(self):
        added = (('us-zz:policies/c#v', 'bulk', '2026-12-19'),)
        self.assertNotApplied(self.run_change(pending(*BASE_RECORDS, *added, ceiling=3), units=('us-il',)),
                              "the oracle pending list names an unknown jurisdiction 'us-zz'")

    def test_only_the_ceiling_changed(self):
        self.assertNotApplied(self.run_change(pending(*BASE_RECORDS, ceiling=9), units=('us-il',)),
                              'the oracle pending list changed no record')

    def test_the_header_changed_beyond_the_ceiling(self):
        added = (('us-il:statutes/b#z', 'bulk', '2026-12-19'),)
        for header in (PENDING_HEADER.replace('version: 1', 'version: 2'),
                       PENDING_HEADER + 'strict: false\n',
                       PENDING_HEADER.replace('# Declared', '# Changed')):
            with self.subTest(header=header):
                self.assertNotApplied(
                    self.run_change(pending(*BASE_RECORDS, *added, ceiling=3, header=header), units=('us-il',)),
                    'the oracle pending list header changed beyond its ceiling')

    def test_an_unknown_form_of_the_list(self):
        good = pending(*BASE_RECORDS, ('us-il:statutes/b#z', 'bulk', '2026-12-19'), ceiling=3)
        broken = {
            'a fourth record line': good + '  note: extra\n',
            'a record without its output name': good.replace('us-il:statutes/b#z', 'us-il:statutes/b'),
            'a record without a jurisdiction': good.replace('us-il:statutes/b#z', 'statutes/b#z'),
            'an unquoted date': good.replace("'2026-12-19'", '2026-12-19'),
            'a flow-style record': good.replace("- legal_id: us-il:statutes/b#z\n  source: bulk\n  since: '2026-12-19'\n",
                                                "- {legal_id: us-il:statutes/b#z, source: bulk, since: '2026-12-19'}\n"),
            'two entries keys': good + 'entries:\n',
            'no ceiling': good.replace('ceiling: 3\n', ''),
            'two ceilings': good.replace('ceiling: 3\n', 'ceiling: 3\nceiling: 4\n'),
            'an indented record': good.replace('- legal_id: us-il', '  - legal_id: us-il'),
            'not text': good.encode() + b'\xff\n',
            'trailing content after a record id': good.replace('us-il:statutes/b#z', 'us-il:statutes/b#z x'),
            'a comment after a source': good.replace('  source: bulk\n  since: \'2026-12-19\'', '  source: bulk # c\n  since: \'2026-12-19\''),
            'an unknown source word': good.replace('  source: bulk\n  since: \'2026-12-19\'', '  source: Bulk\n  since: \'2026-12-19\''),
            'a lone trailing record line': good + '- legal_id: us-il:statutes/c#q\n',
            'a comment after the ceiling': good.replace('ceiling: 3\n', 'ceiling: 3 # x\n'),
            'CRLF line ends': good.replace('\n', '\r\n'),
            'an added byte order mark': '\ufeff' + good,
            'an empty list': PENDING_HEADER + 'ceiling: 0\nentries: []\n',
        }
        for name, content in broken.items():
            with self.subTest(name=name):
                self.assertNotApplied(self.run_change(content, units=('us-il',)), 'the oracle pending list')

    def test_a_duplicated_record_counts_as_added(self):
        duplicated = pending(*BASE_RECORDS, BASE_RECORDS[0], ceiling=3)
        self.assertLegs(['us-ak', 'us-il'], self.run_change(duplicated, units=('us-il',)))

    def test_a_list_in_an_unknown_form_on_the_base(self):
        added = pending(*BASE_RECORDS, ('us-il:statutes/b#z', 'bulk', '2026-12-19'), ceiling=3)
        changes = {'oracle-coverage-pending.yaml': added, **unit('us-il')}
        self.assertNotApplied(select(changes, base_files={'oracle-coverage-pending.yaml': 'before\n'}),
                              'the oracle pending list has an unknown form')

    def test_a_removed_or_added_list_runs_every_leg(self):
        self.assertNotApplied(select({'oracle-coverage-pending.yaml': None, **unit('us-il')},
                                     base_files=PENDING_BASE), 'shared or unknown path')
        # Added: the base does not hold the list.
        legs, stderr, code = select(
            {'oracle-coverage-pending.yaml': pending(*BASE_RECORDS), **unit('us-il')},
            base=_base_without_pending_list,
        )
        self.assertEqual(code, 0, stderr)
        self.assertEqual(legs, [], stderr)
        self.assertIn('shared or unknown path', stderr)

    def test_a_list_that_is_not_a_regular_file(self):
        def link(root):
            target = root / 'oracle-coverage-pending.yaml'
            target.unlink()
            target.symlink_to('us-il/statutes/a.yaml')
        self.assertNotApplied(select(unit('us-il'), mutate=link, base_files=PENDING_BASE),
                              'symbolic link or not a regular file')

    def test_the_records_still_count_against_the_leg_limit(self):
        shards = [f'us-s{index:02d}' for index in range(12)] + ['us']
        added = tuple((f'{shard}:statutes/b#z', 'bulk', '2026-12-19') for shard in shards[:11])
        base = {'oracle-coverage-pending.yaml': pending(*BASE_RECORDS)}
        result = select({'oracle-coverage-pending.yaml': pending(*BASE_RECORDS, *added, ceiling=13)},
                        shards=shards + ['us-ak', 'us-tx'], base_files=base)
        self.assertNotApplied(result, 'more than 10')


def _base_without_pending_list(root):
    """A commit before the base that does not hold the list (the list is added)."""
    git(root, 'rm', '-q', '--cached', 'oracle-coverage-pending.yaml')
    git(root, 'commit', '-q', '-m', 'no list')
    commit_without = git(root, 'rev-parse', 'HEAD')
    return commit_without


if __name__ == '__main__':
    unittest.main()

"""pending-waiver-light-run gives a light run to a change that only adds
pending records to the validation waiver ledger.

The classifier under test is the program in the shards job's step "Classify a
pending-waiver-only change". It may answer "pending-waiver-light" only for a
pull request or merge group whose diff holds exactly the ledger and its digest
pin, whose two ledgers parse strictly, whose base records are all unchanged in
the head, and whose other head records are all new pending records. Every other
case, every doubt and every error must answer nothing: the run stays full.

The known-bad cases come first. Each one must stay "not applied"; a classifier
that is loosened on one of its conditions fails here (see the mutant list in
the pull request that added this file).

The light leg's own check (step "Enforce validation waiver ratchet") is run
too. Its verifier-parser part needs an interpreter with axiom_encode: set
PENDING_WAIVER_CHECK_PYTHON to one, or those cases are skipped.
"""
import datetime
import hashlib
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile
import textwrap
import unittest

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/validate-rulespec.yml'
SOURCE = WORKFLOW.read_text()
DOCUMENT = yaml.safe_load(SOURCE)
JOBS = DOCUMENT['jobs']
INPUTS = DOCUMENT[True]['workflow_call']['inputs']
SHARDS_STEPS = JOBS['shards']['steps']
STEP = next(step for step in SHARDS_STEPS if step.get('id') == 'pending_waiver')
COMPUTE = next(step for step in SHARDS_STEPS if step.get('id') == 'compute')
VALIDATE_STEPS = {step.get('name'): step for step in JOBS['validate']['steps']}
RATCHET = VALIDATE_STEPS['Enforce validation waiver ratchet']
PROGRAM = re.search(
    r'^# pending-waiver-light-program-start\n(.*?)^# pending-waiver-light-program-end$',
    STEP['run'], re.S | re.M,
).group(1)
LIGHT_CHECK = re.search(
    r'^# pending-waiver-light-check-start\n(.*?)^# pending-waiver-light-check-end$',
    RATCHET['run'], re.S | re.M,
).group(1)

LEDGER = 'known-validation-gaps.yaml'
TOOLCHAIN = '.axiom/toolchain.toml'
TODAY = datetime.datetime.now(datetime.timezone.utc).date()
ISSUE = 'https://github.com/TheAxiomFoundation/rulespec-us/issues/782'
MODULES = (
    'us/statutes/a.yaml', 'us/statutes/b.yaml', 'us/statutes/e.yaml',
    'us-ak/statutes/c.yaml', 'us-ny/regulations/d.yaml', 'us-ny/regulations/f.yaml',
)


def expires(days=30):
    return (TODAY + datetime.timedelta(days=days)).isoformat()


def record(fill='a', owner='@MaxGhenis', days=30, expiry=None):
    return {
        'fingerprint': 'sha256:' + fill * 64,
        'owner': owner,
        'issue': ISSUE,
        'expires': expires(days) if expiry is None else expiry,
    }


def render(entries, header='# Known validation gaps.\n'):
    """The ledger in the form the repositories keep it."""
    lines = [header + 'validate_failures:  # ' + ISSUE]
    for path, states in entries.items():
        lines.append(f'  "{path}":')
        for state, metadata in states.items():
            lines.append(f'    {state}:')
            for key in ('fingerprint', 'owner', 'issue', 'expires'):
                lines.append(f'      {key}: "{metadata[key]}"')
    return '\n'.join(lines) + '\n'


def base_entries():
    return {
        'us/statutes/a.yaml': {'active': record('a')},
        'us-ak/statutes/c.yaml': {'pending': record('c')},
        'us-ny/regulations/d.yaml': {'active': record('d'), 'pending': record('9')},
    }


def with_new(*items):
    """The base entries with records added: (path, state, record)."""
    entries = base_entries()
    for path, state, metadata in items:
        entries.setdefault(path, {})[state] = metadata
    return entries


def toolchain(ledger_bytes, extra=''):
    digest = hashlib.sha256(ledger_bytes).hexdigest()
    return (
        '[toolchain]\n'
        'axiom_corpus_release = "us-rulespec-2026-10-29-ecfr-section-text"\n'
        f'axiom_corpus_release_content_sha256 = "{"0" * 64}"\n'
        f'validation_waiver_set_sha256 = "{digest}"\n' + extra
    )


def git(root, *args):
    return subprocess.run(['git', *args], cwd=root, check=True, capture_output=True).stdout.decode().strip()


def write(root, path, content):
    target = Path(root) / path
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_bytes(content if isinstance(content, bytes) else content.encode())


def commit(root):
    git(root, 'add', '-A')
    git(root, 'commit', '-q', '--allow-empty', '-m', 'commit')
    return git(root, 'rev-parse', 'HEAD')


def repository(root, base_ledger=None):
    git(root, 'init', '-q', '-b', 'main')
    git(root, 'config', 'user.email', 'workflow-test@example.com')
    git(root, 'config', 'user.name', 'Workflow Test')
    git(root, 'config', 'commit.gpgsign', 'false')
    for module in MODULES:
        write(root, module, 'format: rulespec/v1\nrules: []\n')
    write(root, 'README.md', 'before\n')
    write(root, '.axiom/workflow-toolchain.toml', '[workflow_toolchain]\n')
    ledger = (render(base_entries()) if base_ledger is None else base_ledger).encode()
    write(root, LEDGER, ledger)
    write(root, TOOLCHAIN, toolchain(ledger))
    return commit(root)


ENV = {
    'EVENT_NAME': 'pull_request',
    'DEPENDENCY_PINS_CHANGED': 'false',
    'CALLER_INPUTS_CHANGED': 'false',
    'RUN_GENERATED_GUARD': 'true',
    'BOOTSTRAP_SHA256': '',
}


def change(root, entries=None, *, ledger_text=None, pin=True, toolchain_extra='', files=None,
           mutate=None):
    """Write the head: a ledger (entries or raw text), its digest pin, other files."""
    if entries is not None or ledger_text is not None:
        ledger = (render(entries) if ledger_text is None else ledger_text).encode()
        write(root, LEDGER, ledger)
        if pin:
            write(root, TOOLCHAIN, toolchain(ledger, toolchain_extra))
    for path, content in (files or {}).items():
        if content is None:
            (Path(root) / path).unlink()
        else:
            write(root, path, content)
    if mutate is not None:
        mutate(root)
    return commit(root)


def classify(entries=None, *, env=None, base_ledger=None, merge_group=False, earlier=None, depth=1,
             **head):
    """Run the workflow's classifier on a real two-commit repository.

    With `earlier`, a first commit holds that ledger and the base is its
    first-parent descendant `depth` commits later.
    Returns (applied, stderr, returncode)."""
    with tempfile.TemporaryDirectory(prefix='pending-waiver-light-') as directory:
        root = Path(directory)
        if earlier is None:
            base = repository(root, base_ledger)
        else:
            repository(root, render(earlier))
            base = change(root, base_entries())
            for _ in range(depth - 1):
                base = commit(root)
        head_sha = change(root, entries, **head)
        variables = dict(ENV, HEAD_SHA=head_sha)
        if merge_group:
            variables.update(EVENT_NAME='merge_group', MERGE_GROUP_BASE_SHA=base)
        else:
            variables['PR_BASE_SHA'] = base
        variables.update(env or {})
        process_env = {key: value for key, value in os.environ.items()
                       if key not in variables and key not in ('PR_BASE_SHA', 'MERGE_GROUP_BASE_SHA')}
        process_env.update({key: value for key, value in variables.items() if value is not None})
        result = subprocess.run(
            [sys.executable, '-I', '-c', PROGRAM], cwd=root, env=process_env,
            capture_output=True, text=True,
        )
        out = result.stdout.split()
        assert out in ([], ['pending-waiver-light']), result.stdout
        return out == ['pending-waiver-light'], result.stderr, result.returncode


class Case(unittest.TestCase):
    def assertNotApplied(self, reason, entries=None, **kwargs):
        applied, stderr, code = classify(entries, **kwargs)
        self.assertEqual(code, 0, stderr)
        self.assertFalse(applied, stderr)
        self.assertIn('pending-waiver-light: not applied', stderr)
        self.assertIn(reason, stderr)

    def assertApplied(self, entries=None, **kwargs):
        applied, stderr, code = classify(entries, **kwargs)
        self.assertEqual(code, 0, stderr)
        self.assertTrue(applied, stderr)
        return stderr


class KnownBad(Case):
    """Required known-bad cases. Each must run the full matrix."""

    def test_a_rollback_shape_runs_in_full(self):
        # The base removed a pending record; the head restores the earlier
        # tree. The net change only adds that pending record, but the rollback
        # proof may rewind the comparison base, which the light leg refuses.
        restored = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        for merge_group in (False, True):
            with self.subTest(merge_group=merge_group):
                self.assertNotApplied('a rollback shape', restored, earlier=restored, merge_group=merge_group)

    def test_the_rollback_window_is_the_proofs_twenty_ancestors(self):
        restored = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        self.assertNotApplied('a rollback shape', restored, earlier=restored, depth=20)
        self.assertApplied(restored, earlier=restored, depth=21)

    def test_an_earlier_different_tree_is_not_a_rollback_shape(self):
        self.assertApplied(with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                           earlier=with_new(('us/statutes/b.yaml', 'pending', record('b')),
                                            ('us/statutes/e.yaml', 'pending', record('e'))))

    def test_adds_a_pending_record_and_activates_another(self):
        entries = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        entries['us-ak/statutes/c.yaml'] = {'active': record('c')}
        self.assertNotApplied('the record pending of us-ak/statutes/c.yaml changed or was removed', entries)

    def test_adds_an_entry_that_is_not_pending(self):
        self.assertNotApplied(
            'the new record of us/statutes/b.yaml is active, not pending',
            with_new(('us/statutes/b.yaml', 'active', record('b'))),
        )

    def test_adds_an_active_record_beside_a_new_pending_one(self):
        self.assertNotApplied(
            'is active, not pending',
            with_new(('us/statutes/b.yaml', 'pending', record('b')),
                     ('us/statutes/e.yaml', 'active', record('e'))),
        )

    def test_edits_a_pending_record_into_active(self):
        entries = base_entries()
        entries['us-ak/statutes/c.yaml'] = {'active': record('c')}
        self.assertNotApplied('the record pending of us-ak/statutes/c.yaml changed or was removed', entries)

    def test_removes_a_record(self):
        entries = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        del entries['us/statutes/a.yaml']
        self.assertNotApplied('the record active of us/statutes/a.yaml changed or was removed', entries)

    def test_removes_one_state_of_an_entry(self):
        entries = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        del entries['us-ny/regulations/d.yaml']['pending']
        self.assertNotApplied('the record pending of us-ny/regulations/d.yaml changed or was removed', entries)

    def test_changes_an_expiry(self):
        entries = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        entries['us/statutes/a.yaml']['active'] = record('a', days=31)
        self.assertNotApplied('the record active of us/statutes/a.yaml changed or was removed', entries)

    def test_changes_the_expiry_of_a_pending_record(self):
        entries = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        entries['us-ak/statutes/c.yaml']['pending'] = record('c', days=45)
        self.assertNotApplied('the record pending of us-ak/statutes/c.yaml changed or was removed', entries)

    def test_adds_a_pending_record_and_another_file(self):
        self.assertNotApplied(
            'the change holds other files than the ledger and its digest pin',
            with_new(('us/statutes/b.yaml', 'pending', record('b'))),
            files={'README.md': 'after\n'},
        )

    def test_adds_a_pending_record_and_a_module_edit(self):
        self.assertNotApplied(
            'other files than the ledger',
            with_new(('us/statutes/b.yaml', 'pending', record('b'))),
            files={'us/statutes/b.yaml': 'format: rulespec/v1\nrules: [x]\n'},
        )

    def test_unparseable_head_ledger(self):
        text = render(with_new(('us/statutes/b.yaml', 'pending', record('b')))) + '  "us/x.yaml": [\n'
        self.assertNotApplied('the ledger does not parse', ledger_text=text)

    def test_duplicate_key(self):
        text = render(base_entries()) + render(
            {'us/statutes/a.yaml': {'pending': record('b')}}, header='',
        ).split('\n', 1)[1]
        self.assertEqual(text.count('"us/statutes/a.yaml":'), 2)
        self.assertNotApplied("the ledger repeats the key 'us/statutes/a.yaml'", ledger_text=text)

    def test_duplicate_state_key(self):
        # The last entry (us/statutes/b.yaml) gets a second pending state.
        text = render(with_new(('us/statutes/b.yaml', 'pending', record('b'))))
        text += ''.join(f'      {key}: "{value}"\n' if index else '    pending:\n'
                        for index, (key, value) in enumerate([(None, None), *record('e').items()]))
        self.assertNotApplied("the ledger repeats the key 'pending'", ledger_text=text)


class OtherFullRuns(Case):
    def test_changes_an_active_fingerprint(self):
        entries = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        entries['us/statutes/a.yaml']['active'] = record('f')
        self.assertNotApplied('the record active of us/statutes/a.yaml changed', entries)

    def test_changes_a_pending_owner(self):
        entries = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        entries['us-ny/regulations/d.yaml']['pending'] = record('9', owner='@PavelMakarchuk')
        self.assertNotApplied('the record pending of us-ny/regulations/d.yaml changed', entries)

    def test_restate_of_every_record(self):
        entries = {path: {state: record('7') for state in states} for path, states in base_entries().items()}
        self.assertNotApplied('changed or was removed', entries)

    def test_adds_nothing(self):
        # The same records in another order: other bytes, no new record.
        self.assertNotApplied('no record was added', dict(reversed(list(base_entries().items()))))

    def test_comment_only_change(self):
        self.assertNotApplied('no record was added', ledger_text=render(base_entries(), header='# x\n'))

    def test_ledger_without_its_digest_pin(self):
        self.assertNotApplied(
            'other files than the ledger',
            with_new(('us/statutes/b.yaml', 'pending', record('b'))), pin=False,
        )

    def test_toolchain_change_beyond_the_digest(self):
        self.assertNotApplied(
            'the toolchain change is not exactly the ledger digest pin',
            with_new(('us/statutes/b.yaml', 'pending', record('b'))),
            toolchain_extra='axiom_extra = "x"\n',
        )

    def test_digest_pin_does_not_name_the_head_ledger(self):
        def stale(root):
            write(root, TOOLCHAIN, toolchain(b'something else'))
        self.assertNotApplied(
            'the toolchain change is not exactly the ledger digest pin',
            with_new(('us/statutes/b.yaml', 'pending', record('b'))), mutate=stale,
        )

    def test_base_digest_pin_does_not_name_the_base_ledger(self):
        # The base keeps a pin of other bytes; the head pins its own ledger.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository(root)
            write(root, TOOLCHAIN, toolchain(b'other'))
            base = commit(root)
            ledger = render(with_new(('us/statutes/b.yaml', 'pending', record('b')))).encode()
            write(root, LEDGER, ledger)
            write(root, TOOLCHAIN, toolchain(ledger))
            head = commit(root)
            env = dict(os.environ, **ENV, PR_BASE_SHA=base, HEAD_SHA=head)
            result = subprocess.run([sys.executable, '-I', '-c', PROGRAM], cwd=root, env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.stdout, '')
            self.assertIn('the base digest pin does not name the base ledger', result.stderr)

    def test_new_pending_record_of_a_missing_module(self):
        self.assertNotApplied(
            "the module of a new record is not in the head 'us/statutes/zz.yaml'",
            with_new(('us/statutes/zz.yaml', 'pending', record('b'))),
        )

    def test_new_pending_record_of_a_symbolic_link(self):
        def link(root):
            os.symlink('a.yaml', Path(root) / 'us/statutes/link.yaml')
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            repository(root)
            link(root)
            base = commit(root)
            ledger = render(with_new(('us/statutes/link.yaml', 'pending', record('b')))).encode()
            write(root, LEDGER, ledger)
            write(root, TOOLCHAIN, toolchain(ledger))
            head = commit(root)
            env = dict(os.environ, **ENV, PR_BASE_SHA=base, HEAD_SHA=head)
            result = subprocess.run([sys.executable, '-I', '-c', PROGRAM], cwd=root, env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.stdout, '')
            self.assertIn('is not a regular file', result.stderr)

    def test_expired_new_pending_record(self):
        self.assertNotApplied(
            'a head ledger record has expired',
            with_new(('us/statutes/b.yaml', 'pending', record('b', days=0))),
        )

    def test_new_pending_record_more_than_90_days_ahead(self):
        self.assertNotApplied(
            'expires more than 90 days ahead',
            with_new(('us/statutes/b.yaml', 'pending', record('b', days=91))),
        )

    def test_unquoted_expiry(self):
        text = render(with_new(('us/statutes/b.yaml', 'pending', record('b'))))
        text = text.replace(f'expires: "{expires()}"', f'expires: {expires()}', 1)
        self.assertNotApplied('a ledger record value is not a string', ledger_text=text)

    def test_extra_record_key(self):
        text = render(with_new(('us/statutes/b.yaml', 'pending', record('b'))))
        text += '      note: "x"\n'
        self.assertNotApplied('does not hold exactly fingerprint, owner, issue and expires', ledger_text=text)

    def test_unknown_state(self):
        self.assertNotApplied(
            'does not hold only active and/or pending states',
            with_new(('us/statutes/b.yaml', 'proposed', record('b'))),
        )

    def test_bad_fingerprint(self):
        self.assertNotApplied(
            'a ledger record value has an unknown form',
            with_new(('us/statutes/b.yaml', 'pending', dict(record('b'), fingerprint='sha256:abc'))),
        )

    def test_test_file_path(self):
        self.assertNotApplied(
            "unsafe ledger path 'us/statutes/a.test.yaml'",
            with_new(('us/statutes/a.test.yaml', 'pending', record('b'))),
        )

    def test_extra_root_key(self):
        text = render(with_new(('us/statutes/b.yaml', 'pending', record('b')))) + 'other: 1\n'
        self.assertNotApplied('the ledger root does not hold exactly validate_failures', ledger_text=text)

    def test_alias(self):
        text = render(with_new(('us/statutes/b.yaml', 'pending', record('b'))))
        text = text.replace('  "us/statutes/b.yaml":\n    pending:\n',
                            '  "us/statutes/b.yaml":\n    pending: &shared\n', 1)
        self.assertNotApplied('the ledger holds a YAML alias or anchor', ledger_text=text)

    def test_merge_key(self):
        text = render(with_new(('us/statutes/b.yaml', 'pending', record('b'))))
        text = text.replace('  "us/statutes/b.yaml":\n    pending:\n',
                            '  "us/statutes/b.yaml":\n    pending:\n      <<: {}\n', 1)
        self.assertNotApplied('the ledger holds a YAML merge key', ledger_text=text)

    def test_not_utf8(self):
        text = render(with_new(('us/statutes/b.yaml', 'pending', record('b')))).encode() + b'# \xff\n'
        self.assertNotApplied('the ledger is not UTF-8',
                              mutate=lambda root: (write(root, LEDGER, text),
                                                   write(root, TOOLCHAIN, toolchain(text))))

    def test_ledger_mode_change(self):
        def chmod(root):
            os.chmod(Path(root) / LEDGER, 0o755)
        self.assertNotApplied('a change is not an edit of a regular file',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))), mutate=chmod)

    def test_push_event(self):
        self.assertNotApplied('the event is not pull_request or merge_group',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                              env={'EVENT_NAME': 'push'})

    def test_missing_base(self):
        self.assertNotApplied('the base and the head are not exact commits',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                              env={'PR_BASE_SHA': ''})

    def test_merge_group_without_its_base(self):
        self.assertNotApplied('the base and the head are not exact commits',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                              merge_group=True, env={'MERGE_GROUP_BASE_SHA': ''})

    def test_bootstrap(self):
        self.assertNotApplied('a waiver bootstrap is set',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                              env={'BOOTSTRAP_SHA256': 'a' * 64})

    def test_dependency_pin_changed_or_unknown(self):
        for value in ('true', '', None):
            with self.subTest(value=value):
                self.assertNotApplied('a dependency pin changed',
                                      with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                                      env={'DEPENDENCY_PINS_CHANGED': value})

    def test_caller_inputs_changed(self):
        self.assertNotApplied('a caller input changed',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                              env={'CALLER_INPUTS_CHANGED': 'true'})

    def test_generated_guard_off(self):
        self.assertNotApplied('the generated guard is off',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                              env={'RUN_GENERATED_GUARD': 'false'})

    def test_error_fails_to_the_full_run(self):
        self.assertNotApplied('a Git object cannot be read',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                              env={'HEAD_SHA': 'f' * 40})

    def test_expired_base_record_that_stays_unchanged(self):
        # The protected base may hold an expired record (the full run fails on
        # it anyway); the classifier reads the base like the verifier does.
        base = base_entries()
        base['us/statutes/a.yaml']['active'] = record('a', days=-5)
        head = {path: dict(states) for path, states in base.items()}
        head['us/statutes/b.yaml'] = {'pending': record('b')}
        self.assertNotApplied('a head ledger record has expired', head, base_ledger=render(base))


class Applied(Case):
    def test_one_new_pending_entry(self):
        stderr = self.assertApplied(with_new(('us/statutes/b.yaml', 'pending', record('b'))))
        self.assertIn('applied (1 new pending record(s))', stderr)

    def test_pending_record_beside_an_existing_active_record(self):
        # rulespec-us#3837's form: a pending record under an active entry.
        stderr = self.assertApplied(with_new(('us/statutes/a.yaml', 'pending', record('b'))))
        self.assertIn('applied (1 new pending record(s))', stderr)

    def test_several_new_pending_records(self):
        stderr = self.assertApplied(with_new(
            ('us/statutes/a.yaml', 'pending', record('1')),
            ('us/statutes/b.yaml', 'pending', record('2')),
            ('us/statutes/e.yaml', 'pending', record('3', days=90)),
            ('us-ny/regulations/f.yaml', 'pending', record('4', days=1)),
        ))
        self.assertIn('applied (4 new pending record(s))', stderr)

    def test_merge_group(self):
        self.assertApplied(with_new(('us/statutes/b.yaml', 'pending', record('b'))), merge_group=True)

    def test_merge_group_reads_its_own_base(self):
        # A stray pull-request base (an older commit, before another file
        # changed) must not replace merge_group.base_sha.
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            older = repository(root)
            write(root, 'README.md', 'after\n')
            base = commit(root)
            head = change(root, with_new(('us/statutes/b.yaml', 'pending', record('b'))))
            env = dict(os.environ, **dict(ENV, EVENT_NAME='merge_group'), MERGE_GROUP_BASE_SHA=base,
                       PR_BASE_SHA=older, HEAD_SHA=head)
            result = subprocess.run([sys.executable, '-I', '-c', PROGRAM], cwd=root, env=env,
                                    capture_output=True, text=True)
            self.assertEqual(result.stdout.split(), ['pending-waiver-light'], result.stderr)

    def test_merge_group_with_another_entry_is_full(self):
        self.assertNotApplied('other files than the ledger',
                              with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                              merge_group=True, files={'us/statutes/e.yaml': 'format: rulespec/v1\n'})


def run_bash(script, cwd, env):
    return subprocess.run(['bash', '-c', script], cwd=cwd, env=env, capture_output=True, text=True)


class Wiring(unittest.TestCase):
    def test_input_is_off_by_default(self):
        value = INPUTS['pending-waiver-light-run']
        self.assertEqual((value['type'], value['default'], value['required']), ('boolean', False, False))

    def test_classifier_runs_only_when_opted_in(self):
        # The program refuses other events itself (test_push_event).
        self.assertEqual(STEP['if'], '${{ inputs.pending-waiver-light-run }}')
        self.assertEqual(STEP['env']['HEAD_SHA'], '${{ github.sha }}')
        self.assertEqual(STEP['env']['MERGE_GROUP_BASE_SHA'], "${{ github.event.merge_group.base_sha || '' }}")
        self.assertEqual(STEP['env']['PR_BASE_SHA'], "${{ github.event.pull_request.base.sha || '' }}")
        names = [step.get('id') for step in SHARDS_STEPS]
        self.assertLess(names.index('dependency_inputs'), names.index('pending_waiver'))
        self.assertLess(names.index('pending_waiver'), names.index('compute'))

    def test_step_writes_the_mode_only_from_the_exact_answer(self):
        self.assertIn('if [ "$(cat "$decision_file")" = "pending-waiver-light" ]; then\n'
                      '  echo "mode=pending-waiver-light" >> "$GITHUB_OUTPUT"\nelse\n'
                      '  echo "mode=full" >> "$GITHUB_OUTPUT"\nfi', STEP['run'])
        self.assertIn("<<'PENDING_WAIVER_LIGHT' || : > \"$decision_file\"", STEP['run'])

    def test_compute_reduces_the_matrix_to_the_first_shard(self):
        self.assertEqual(COMPUTE['env']['PENDING_WAIVER_MODE'], '${{ steps.pending_waiver.outputs.mode }}')
        self.assertEqual(JOBS['shards']['outputs']['pending-waiver-light'],
                         '${{ steps.compute.outputs.pending-waiver-light }}')
        run = COMPUTE['run']
        block = re.search(r'^  if \[ "\$\{PENDING_WAIVER_MODE:-\}" = "pending-waiver-light" \]; then\n.*?^  fi\n',
                          run, re.S | re.M).group(0)
        # Inside the auto branch, after the usual selection.
        self.assertLess(run.index('  shards=("${selected_shards[@]}")\n'), run.index(block))
        self.assertLess(run.index(block), run.index('else\n  shards=("__all__")\n'))
        self.assertEqual(run.count('pending-waiver-light=true'), 1)
        with tempfile.TemporaryDirectory() as directory:
            for mode, expected in (('pending-waiver-light', ['us']), ('full', ['us', 'us-ak', 'us-al']),
                                   ('', ['us', 'us-ak', 'us-al'])):
                output = Path(directory) / 'output'
                output.write_text('')
                script = ('all_shards=(us us-ak us-al)\nselected_shards=("${all_shards[@]}")\n'
                          'shards=("${selected_shards[@]}")\n' + textwrap.dedent(block)
                          + 'printf "%s\\n" "${shards[@]}"\n')
                env = dict(os.environ, GITHUB_OUTPUT=str(output), PENDING_WAIVER_MODE=mode)
                result = run_bash(script, directory, env)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.split(), expected, mode)
                self.assertEqual(output.read_text(), 'pending-waiver-light=true\n' if expected == ['us'] else '')

    def test_validate_steps_skip_only_in_a_light_run(self):
        gate = "needs.shards.outputs.pending-waiver-light != 'true'"
        for name in ('Validate RuleSpec YAML', 'Execute RuleSpec companion tests',
                     'Validate RuleSpec proofs and claims'):
            self.assertEqual(VALIDATE_STEPS[name]['if'], '${{ ' + gate + ' }}', name)
        self.assertTrue(VALIDATE_STEPS['Validate the change closure first']['if'].endswith(
            '&& ' + gate + ' }}'))
        self.assertTrue(JOBS['waiver-shadow']['if'].endswith('&& ' + gate + ' }}'))
        # Everything else keeps its condition: the light run only removes
        # module validation and the audit.
        gated = [step['name'] for step in JOBS['validate']['steps'] if 'pending-waiver-light' in str(step.get('if', ''))]
        self.assertEqual(sorted(gated), sorted([
            'Validate the change closure first', 'Validate RuleSpec YAML',
            'Execute RuleSpec companion tests', 'Validate RuleSpec proofs and claims']))
        self.assertEqual(RATCHET['env']['PENDING_WAIVER_LIGHT'], '${{ needs.shards.outputs.pending-waiver-light }}')
        self.assertEqual(JOBS['validate-complete']['name'], 'validate')
        self.assertNotIn('pending-waiver-light', str(JOBS['validate-complete']))

    def test_light_check_runs_after_the_ratchet_and_before_the_audit(self):
        run = RATCHET['run']
        ratchet_end = run.index('# waiver-ratchet-python-end')
        check = run.index('# pending-waiver-light-check-start')
        audit = run.index('run_waiver_audit() {')
        self.assertLess(ratchet_end, check)
        self.assertLess(check, audit)
        self.assertIn('            exit 0\n          fi\n', SOURCE.split('# pending-waiver-light-check-start')[1]
                      .split('# pending-waiver-light-check-end')[0])


# A minimal axiom_encode.validation_waivers for CI, which has no axiom-encode:
# it lets the light check's record-by-record logic run on every pull request.
# The real verifier runs too when PENDING_WAIVER_CHECK_PYTHON names one.
STUB_VALIDATION_WAIVERS = """
import datetime
from dataclasses import dataclass
from pathlib import Path

import yaml

DEFAULT_WAIVER_PATH = "known-validation-gaps.yaml"


class ValidationWaiverError(ValueError):
    pass


@dataclass(frozen=True)
class WaiverEntry:
    path: str
    active: tuple = None
    pending: tuple = None


@dataclass(frozen=True)
class ValidationWaiverSet:
    entries: dict


def load_validation_waivers(path, *, repo_root=None, allow_expired=False, require_paths=True):
    document = yaml.safe_load(Path(path).read_text())
    entries = {}
    for module, states in document["validate_failures"].items():
        if repo_root is not None and require_paths and not (Path(repo_root) / module).is_file():
            raise ValidationWaiverError(f"validate_failures path does not exist: {module}")
        for record in states.values():
            if not allow_expired and datetime.date.fromisoformat(record["expires"]) <= datetime.date.today():
                raise ValidationWaiverError(f"{module} expired")
        def freeze(record):
            return None if record is None else tuple(sorted(record.items()))
        entries[module] = WaiverEntry(module, freeze(states.get("active")), freeze(states.get("pending")))
    return ValidationWaiverSet(entries)


def protected_base_transition_issues(base, head, *, changed_paths, **options):
    return ()
"""

FAKE_SUPERVISOR = """
import json, os, sys
args = sys.argv[1:]
with open(os.environ["FAKE_LOG"], "a") as log:
    log.write(json.dumps(args) + "\\n")
modules = args[args.index("--axiom-rules-engine-path") + 2:]
mode = os.environ.get("FAKE_FINGERPRINT", "pass")
rows = [{"path": module, "passed": not (mode == "fail" and module.endswith("/b.yaml")),
         "fingerprint": "sha256:" + "0" * 64} for module in modules]
if mode == "drop":
    rows = rows[1:]
print(json.dumps({"success": mode != "unsuccessful", "root": ".", "modules": rows}))
"""

CHECK_PYTHON = os.environ.get('PENDING_WAIVER_CHECK_PYTHON', '')
BASH_MAJOR = int(subprocess.run(['bash', '-c', 'printf %s "${BASH_VERSINFO[0]}"'],
                                capture_output=True, text=True, check=True).stdout)
BASH3_MAPFILE = '''mapfile() {
  [ "$1" = -t ] || return 2
  eval "$2=()"
  while IFS= read -r line || [ -n "$line" ]; do eval "$2+=(\\"\\$line\\")"; done
}
'''


def verifiers():
    """(label, interpreter, prelude): the stand-in always, the real one if set."""
    found = [('stand-in', sys.executable, 'import sys; sys.path.insert(0, STUB_DIRECTORY)')]
    if CHECK_PYTHON:
        found.append(('axiom-encode', CHECK_PYTHON, ''))
    return found


WITHOUT_TRANSITION_RULES = ('from axiom_encode import validation_waivers as w; '
                            'w.protected_base_transition_issues = lambda *a, **k: ()')


def light_leg(*, bootstrap='', rewound=False, changed='known-validation-gaps.yaml\n',
              head_entries=None, base_entries_=None, verifier=None, prelude='', event='pull_request',
              fingerprint='pass'):
    """Run the light leg's check block on a checkout.

    Returns (process, supervisor calls)."""
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory) / 'rulespec-us'
        for module in MODULES:
            write(root, module, 'format: rulespec/v1\n')
        base_ledger = render(base_entries() if base_entries_ is None else base_entries_)
        head_ledger = render(with_new(('us/statutes/b.yaml', 'pending', record('b')))
                             if head_entries is None else head_entries)
        write(root, LEDGER, head_ledger)
        temp = Path(directory) / 'runner'
        tools = temp / 'bin'
        stub = temp / 'stub' / 'axiom_encode'
        stub.mkdir(parents=True)
        (stub / '__init__.py').write_text('')
        (stub / 'validation_waivers.py').write_text(STUB_VALIDATION_WAIVERS)
        tools.mkdir()
        (tools / 'python').symlink_to(sys.executable)
        (temp / 'base.yaml').write_text(base_ledger)
        (temp / 'changed.txt').write_text(changed)
        supervisor = tools / 'supervisor'
        supervisor.write_text(f'#!{sys.executable}\n' + FAKE_SUPERVISOR)
        supervisor.chmod(0o755)
        interpreter = 'false'
        if verifier is not None:
            wrapper = tools / 'check-python'
            wrapper.write_text(
                '#!/bin/sh\nshift 3\nexec "$REAL_PYTHON" -I -B -c "$PRELUDE\nimport sys\n'
                'exec(compile(sys.stdin.read(), \'<check>\', \'exec\'))" "$@"\n')
            wrapper.chmod(0o755)
            interpreter = str(wrapper)
            prelude = '\n'.join(part for part in (
                verifier[2].replace('STUB_DIRECTORY', repr(str(stub.parent))), prelude) if part)
        script = LIGHT_CHECK.replace('python -I /opt/axiom-dependency-integrity/check.py verify', 'true')
        script = script.replace('"/opt/axiom-verification/python/bin/python${PYTHON_VERSION}"', '"$CHECK_PYTHON"')
        script = script.replace('/opt/axiom-verification/axiom-encode-signing-supervisor', '"$FAKE_SUPERVISOR"')
        script = textwrap.dedent(script) + 'echo REACHED-AUDIT\n'
        if BASH_MAJOR < 5:
            # The workflow runs Bash 5. Older local Bash has no mapfile and
            # calls an empty array unbound under set -u.
            script = BASH3_MAPFILE + script.replace(
                '"${light_composer_args[@]}" "${light_dependency_args[@]}"',
                '${light_composer_args[@]+"${light_composer_args[@]}"} '
                '${light_dependency_args[@]+"${light_dependency_args[@]}"}')
        log = temp / 'supervisor.log'
        log.write_text('')
        env = dict(
            os.environ, PENDING_WAIVER_LIGHT='true', EVENT_NAME=event, BOOTSTRAP_SHA256=bootstrap,
            CHECK_PYTHON=interpreter, REAL_PYTHON=verifier[1] if verifier else '', PRELUDE=prelude,
            GITHUB_WORKSPACE=str(root), RUNNER_TEMP=str(temp), FAKE_SUPERVISOR=str(supervisor),
            FAKE_LOG=str(log), FAKE_FINGERPRINT=fingerprint, AXIOM_COMPOSE_REF='',
            AXIOM_DEPENDENCY_ROOT=str(temp / 'dependencies'), PYTHON_VERSION='3.13',
            PATH=f'{tools}{os.pathsep}{os.environ["PATH"]}',
        )
        prefix = (f'set -euo pipefail\nbase_ref={"a" * 40}\ncomparison_base={("b" if rewound else "a") * 40}\n'
                  f'protected_base="{temp}/base.yaml"\naudit_changed_paths="{temp}/changed.txt"\n')
        result = run_bash(prefix + script, root, env)
        calls = [json.loads(line) for line in log.read_text().splitlines()]
        return result, calls


class LightLeg(unittest.TestCase):
    def test_bootstrap_fails_the_leg(self):
        result, _ = light_leg(bootstrap='a' * 64)
        self.assertEqual(result.returncode, 1)
        self.assertIn('PendingWaiverLight: a bootstrap or a rewound comparison base', result.stderr)

    def test_rewound_base_fails_the_leg(self):
        result, _ = light_leg(rewound=True)
        self.assertEqual(result.returncode, 1)
        self.assertIn('a rewound comparison base', result.stderr)

    def test_other_event_fails_the_leg(self):
        result, _ = light_leg(event='push')
        self.assertEqual(result.returncode, 1)
        self.assertIn('only for pull requests and merge groups', result.stderr)

    def test_ratchet_without_the_exact_companion_fails_the_leg(self):
        for changed in ('known-validation-gaps.yaml\n.axiom/toolchain.toml\n', 'known-validation-gaps.yaml',
                        'README.md\n', ''):
            with self.subTest(changed=changed):
                result, _ = light_leg(changed=changed)
                self.assertEqual(result.returncode, 1)
                self.assertIn('the ratchet did not find exactly the ledger', result.stderr)

    def test_failed_interpreter_fails_the_leg(self):
        result, calls = light_leg()
        self.assertNotEqual(result.returncode, 0)
        self.assertNotIn('REACHED-AUDIT', result.stdout)
        self.assertEqual(calls, [])

    def test_new_pending_only_modules_must_pass_the_audits_check(self):
        head = with_new(('us/statutes/b.yaml', 'pending', record('b')),
                        ('us/statutes/a.yaml', 'pending', record('1')),
                        ('us/statutes/e.yaml', 'pending', record('e')))
        for verifier in verifiers():
            with self.subTest(verifier[0]):
                result, calls = light_leg(head_entries=head, verifier=verifier)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('3 new pending record(s), 2 of them in new pending-only entries', result.stdout)
                self.assertIn('the 2 module(s) of new pending-only entries pass', result.stdout)
                self.assertNotIn('REACHED-AUDIT', result.stdout)
                # One call of the audit's own command, for exactly those modules.
                self.assertEqual(len(calls), 1)
                self.assertEqual(calls[0][calls[0].index('--') + 1:calls[0].index('--') + 5], [
                    '/opt/axiom-verification/axiom-encode', 'validation-waivers', 'fingerprint', '--json'])
                self.assertEqual(calls[0][-2:], ['us/statutes/b.yaml', 'us/statutes/e.yaml'])
                for mode, message in (('fail', 'requires the current module to pass: us/statutes/b.yaml'),
                                      ('drop', 'does not cover exactly the new pending-only modules'),
                                      ('unsuccessful', 'does not cover exactly the new pending-only modules')):
                    result, _ = light_leg(head_entries=head, verifier=verifier, fingerprint=mode)
                    self.assertEqual(result.returncode, 1, (mode, result.stdout))
                    self.assertIn('PendingWaiverLight: ' , result.stderr)
                    self.assertIn(message, result.stderr)
                    self.assertNotIn('REACHED-AUDIT', result.stdout)

    def test_a_pending_record_beside_an_active_one_needs_no_execution(self):
        # The audit keeps checking the active fingerprint there, as on the base.
        for verifier in verifiers():
            with self.subTest(verifier[0]):
                result, calls = light_leg(head_entries=with_new(('us/statutes/a.yaml', 'pending', record('b'))),
                                          verifier=verifier)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn('1 new pending record(s), 0 of them in new pending-only entries', result.stdout)
                self.assertEqual(calls, [])

    def test_verifier_refuses_every_other_ledger_change(self):
        activate = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        activate['us-ak/statutes/c.yaml'] = {'active': record('c')}
        new_active = with_new(('us/statutes/b.yaml', 'active', record('b')))
        new_active_and_pending = with_new(('us/statutes/b.yaml', 'active', record('b')),
                                          ('us/statutes/b.yaml', 'pending', record('e')))
        removed = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        del removed['us/statutes/a.yaml']
        expiry = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        expiry['us/statutes/a.yaml']['active'] = record('a', days=31)
        pending_edit = with_new(('us/statutes/b.yaml', 'pending', record('b')))
        pending_edit['us-ny/regulations/d.yaml']['pending'] = record('8')
        missing = with_new(('us/statutes/zz.yaml', 'pending', record('b')))
        cases = (
            ('activation', activate, 'removed or its active record changed'),
            ('new active', new_active, 'a new entry must hold only a pending record'),
            ('new active and pending', new_active_and_pending, 'a new entry must hold only a pending record'),
            ('removal', removed, 'removed or its active record changed'),
            ('expiry', expiry, 'removed or its active record changed'),
            ('pending edit', pending_edit, 'the protected-base pending record changed'),
            ('no addition', base_entries(), 'the change adds no pending record'),
            ('missing module', missing, 'the ledger does not parse'),
        )
        for verifier in verifiers():
            # The real verifier twice: with its transition rules, and without
            # them, so that the record-by-record check alone is tested too.
            preludes = ('', WITHOUT_TRANSITION_RULES) if verifier[0] == 'axiom-encode' else ('',)
            for prelude in preludes:
                for name, head, message in cases:
                    with self.subTest(name, verifier=verifier[0], record_check_alone=bool(prelude)):
                        result, calls = light_leg(head_entries=head, verifier=verifier, prelude=prelude)
                        self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
                        self.assertIn('PendingWaiverLight', result.stderr)
                        if prelude or verifier[0] == 'stand-in' or name in ('removal', 'expiry', 'pending edit',
                                                                            'no addition', 'missing module'):
                            self.assertIn(message, result.stderr)
                        self.assertNotIn('REACHED-AUDIT', result.stdout)
                        self.assertEqual(calls, [])


RATCHET_PROGRAM = re.search(
    r"^# waiver-ratchet-python-start\n.*?<<'PY'\n(.*?)^PY\n# waiver-ratchet-python-end$",
    RATCHET['run'], re.S | re.M,
).group(1)


class RatchetToLightCheck(unittest.TestCase):
    """The ratchet program writes the audit change list that the light check
    requires: exactly the ledger, for an applied change."""

    def ratchet(self, head_entries, *, toolchain_extra=''):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            base_ledger = render(base_entries()).encode()
            head_ledger = render(head_entries).encode()
            files = {
                'base.yaml': base_ledger, 'head.yaml': head_ledger,
                'base.toml': toolchain(base_ledger).encode(),
                'head.toml': toolchain(head_ledger, toolchain_extra).encode(),
                'changed.txt': b'.axiom/toolchain.toml\nknown-validation-gaps.yaml\n',
            }
            for name, content in files.items():
                (root / name).write_bytes(content)
            env = {key: value for key, value in os.environ.items() if key != 'BASE_WORKFLOW_TOOLCHAIN'}
            result = subprocess.run(
                [sys.executable, '-I', '-', *(str(root / name) for name in (
                    'base.yaml', 'head.yaml', 'base.toml', 'head.toml', 'changed.txt', 'audit.txt'))],
                input=RATCHET_PROGRAM, cwd=root, env=env, capture_output=True, text=True,
            )
            audit = (root / 'audit.txt').read_text() if (root / 'audit.txt').exists() else None
            return result, audit

    def test_applied_change_gives_exactly_the_ledger(self):
        for head in (with_new(('us/statutes/b.yaml', 'pending', record('b'))),
                     with_new(('us/statutes/a.yaml', 'pending', record('b')),
                              ('us/statutes/e.yaml', 'pending', record('e')))):
            result, audit = self.ratchet(head)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(audit, 'known-validation-gaps.yaml\n')
            applied, stderr, _ = classify(head)
            self.assertTrue(applied, stderr)

    def test_other_growth_fails_the_ratchet(self):
        result, audit = self.ratchet(with_new(('us/statutes/b.yaml', 'active', record('b'))))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('ValidationWaiverRatchetGrowth', result.stderr)
        self.assertIsNone(audit)


if __name__ == '__main__':
    unittest.main()

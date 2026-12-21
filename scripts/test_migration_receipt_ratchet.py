"""The waiver ratchet admits a retired source metadata migration receipt.

The program under test is the step "Enforce validation waiver ratchet" of the
validate job. Its inline ratchet refuses every new, changed or broadened
waiver record. One exception: a change that adds exactly one canonical
`.axiom/retired-source-metadata-migrations/<identity>.json` receipt may change
the records of the modules that the receipt's waiver transition names. The
ratchet only hands such a ledger on: the supervised audit later in the same
step refuses any head ledger other than the protected-base ledger with the
receipt's operations applied, byte for byte.

The known-good case is the real rulespec-us#3966 change (fixtures in
tests/fixtures/migration-receipt-3966: base cabb10782c6d, head fbc4a0a7668e).
Each known-bad case changes one thing of it and must stay refused. The last
tests prove from the workflow text that the supervised audit is a required
part of the same step of the same required job, so the admission never relies
on a step that might not run.
"""
import copy
import gzip
import hashlib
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
VALIDATE_STEPS = {step.get('name'): step for step in JOBS['validate']['steps']}
RATCHET = VALIDATE_STEPS['Enforce validation waiver ratchet']
RATCHET_PROGRAM = re.search(
    r"^# waiver-ratchet-python-start\n.*?<<'PY'\n(.*?)^PY\n# waiver-ratchet-python-end$",
    RATCHET['run'], re.S | re.M,
).group(1)

FIXTURES = ROOT / 'tests/fixtures/migration-receipt-3966'
RECEIPT_DIR = '.axiom/retired-source-metadata-migrations/'
RECEIPT_NAME = '3a3c8b32e9bea1db621547cb1ac92cecdeb60e231c407ea6b32cd8d0737aca64.json'


def gunzip(name):
    return gzip.decompress((FIXTURES / name).read_bytes())


BASE_LEDGER = gunzip('base-ledger.yaml.gz')
HEAD_LEDGER = gunzip('head-ledger.yaml.gz')
RECEIPT = json.loads(gunzip('receipt.json.gz'))
BASE_TOOLCHAIN = (FIXTURES / 'base-toolchain.toml').read_bytes()
HEAD_TOOLCHAIN = (FIXTURES / 'head-toolchain.toml').read_bytes()
CHANGED = (FIXTURES / 'changed-paths.txt').read_text().splitlines()
ADDED = (FIXTURES / 'added-paths.txt').read_text().splitlines()


def identity(receipt):
    return hashlib.sha256(json.dumps(
        {key: value for key, value in receipt.items() if key != 'identity_sha256'},
        sort_keys=True, separators=(',', ':'), ensure_ascii=True, allow_nan=False,
    ).encode('ascii')).hexdigest()


def renamed(receipt):
    """Give an edited receipt its own correct identity, so that only the edit
    under test can refuse it."""
    receipt = copy.deepcopy(receipt)
    receipt['identity_sha256'] = identity(receipt)
    return receipt


def receipt_path(receipt):
    return RECEIPT_DIR + receipt['identity_sha256'] + '.json'


def run(*, receipts=None, changed=None, added=None, base_ledger=BASE_LEDGER,
        head_ledger=HEAD_LEDGER, base_toolchain=BASE_TOOLCHAIN,
        head_toolchain=HEAD_TOOLCHAIN, eligible='true', marker=True,
        added_list=True, extra_env=None):
    """Run the ratchet program as the step does: in the checkout, with the
    receipt files at their paths. ``receipts`` maps a path to its bytes."""
    if receipts is None:
        receipts = {RECEIPT_DIR + RECEIPT_NAME: gunzip('receipt.json.gz')}
    if changed is None:
        changed = CHANGED
    if added is None:
        added = ADDED
    with tempfile.TemporaryDirectory() as directory:
        root = Path(directory)
        work = root / 'checkout'
        temp = root / 'temp'
        work.mkdir()
        temp.mkdir()
        for path, raw in receipts.items():
            target = work / path
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_bytes(raw)
        files = {
            'base.yaml': base_ledger, 'head.yaml': head_ledger,
            'base.toml': base_toolchain, 'head.toml': head_toolchain,
            'changed.txt': ''.join(f'{path}\n' for path in changed).encode(),
            'added.txt': ''.join(f'{path}\n' for path in added).encode(),
        }
        for name, raw in files.items():
            (temp / name).write_bytes(raw)
        env = {key: value for key, value in os.environ.items() if not key.startswith((
            'BASE_WORKFLOW_TOOLCHAIN', 'VERIFIER_RESTATE', 'WAIVER_RECEIPT'))}
        env['WAIVER_RECEIPT_ELIGIBLE'] = eligible
        if marker:
            env['WAIVER_RECEIPT_ADMITTED_MARKER'] = str(temp / 'admitted')
        if added_list:
            env['WAIVER_RECEIPT_ADDED_PATHS'] = str(temp / 'added.txt')
        for key, value in (extra_env or {}).items():
            env[key] = value(temp) if callable(value) else value
        result = subprocess.run(
            [sys.executable, '-I', '-', *(str(temp / name) for name in (
                'base.yaml', 'head.yaml', 'base.toml', 'head.toml', 'changed.txt', 'audit.txt'))],
            input=RATCHET_PROGRAM, cwd=work, env=env, capture_output=True, text=True,
        )
        admitted = (temp / 'admitted').read_text() if (temp / 'admitted').exists() else None
        audit = (temp / 'audit.txt').read_text() if (temp / 'audit.txt').exists() else None
        return result, admitted, audit


def with_receipt(receipt, *, changed=None, added=None):
    """The real change with the real receipt replaced by ``receipt``."""
    path = receipt_path(receipt)
    real = RECEIPT_DIR + RECEIPT_NAME
    changed = [path if item == real else item for item in (changed or CHANGED)]
    added = [path if item == real else item for item in (added or ADDED)]
    raw = json.dumps(receipt, sort_keys=True, indent=2).encode()
    return {'receipts': {path: raw}, 'changed': changed, 'added': added}


def head_with(module, state, metadata):
    document = yaml.safe_load(HEAD_LEDGER)
    document['validate_failures'].setdefault(module, {})[state] = metadata
    return yaml.safe_dump(document, sort_keys=False).encode()


def toolchain_for(ledger):
    return re.sub(
        rb'validation_waiver_set_sha256 = "[0-9a-f]{64}"',
        b'validation_waiver_set_sha256 = "' + hashlib.sha256(ledger).hexdigest().encode() + b'"',
        HEAD_TOOLCHAIN,
    )


def pin(toolchain, ledger):
    return re.sub(
        rb'validation_waiver_set_sha256 = "[0-9a-f]{64}"',
        b'validation_waiver_set_sha256 = "' + hashlib.sha256(ledger).hexdigest().encode() + b'"',
        toolchain,
    )


def rebased(edit_base, edit_head, edit_receipt=None):
    """The real change on another protected-base ledger: both ledgers
    edited, the transition rebound to the new base, the receipt renamed."""
    base = yaml.safe_load(BASE_LEDGER)
    head = yaml.safe_load(HEAD_LEDGER)
    edit_base(base['validate_failures'])
    edit_head(head['validate_failures'])
    base_raw = yaml.safe_dump(base, sort_keys=False).encode()
    head_raw = yaml.safe_dump(head, sort_keys=False).encode()
    receipt = copy.deepcopy(RECEIPT)
    receipt['plan']['waiver_transition']['base_ledger_sha256'] = hashlib.sha256(base_raw).hexdigest()
    if edit_receipt:
        edit_receipt(receipt)
    return dict(with_receipt(renamed(receipt)), base_ledger=base_raw, head_ledger=head_raw,
                base_toolchain=pin(BASE_TOOLCHAIN, base_raw),
                head_toolchain=pin(BASE_TOOLCHAIN, head_raw))


def named_modules():
    return {item['path']: item['operation'] for item in RECEIPT['plan']['waiver_transition']['operations']}


class KnownGood(unittest.TestCase):
    def test_the_real_3966_change_is_handed_to_the_audit(self):
        self.assertEqual(identity(RECEIPT), RECEIPT['identity_sha256'])
        self.assertEqual(RECEIPT_NAME, RECEIPT['identity_sha256'] + '.json')
        result, admitted, audit = run()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('Migration receipt ' + RECEIPT_NAME, result.stdout)
        self.assertEqual(admitted, RECEIPT_DIR + RECEIPT_NAME + '\n')
        # The audit gets the complete change list, receipt included: its
        # transition check reads the receipt from that list.
        self.assertEqual(audit, ''.join(f'{path}\n' for path in CHANGED))

    def test_the_real_change_without_its_receipt_is_growth(self):
        """Without the receipt, the same ledger is refused as before."""
        real = RECEIPT_DIR + RECEIPT_NAME
        result, admitted, audit = run(
            receipts={}, changed=[path for path in CHANGED if path != real],
            added=[path for path in ADDED if path != real])
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('ValidationWaiverRatchetGrowth', result.stderr)
        self.assertNotIn('ValidationWaiverMigrationReceipt', result.stderr)
        self.assertIsNone(admitted)
        self.assertIsNone(audit)


class KnownBad(unittest.TestCase):
    def refused(self, reason, **kwargs):
        result, admitted, audit = run(**kwargs)
        self.assertNotEqual(result.returncode, 0, result.stdout)
        self.assertIn('ValidationWaiverRatchetGrowth', result.stderr)
        self.assertIn('ValidationWaiverMigrationReceipt: not admitted', result.stderr)
        self.assertIn(reason, result.stderr)
        self.assertIsNone(admitted)
        self.assertIsNone(audit)

    def test_two_receipts(self):
        other = renamed({**RECEIPT, 'base_tree': '0' * 40})
        path = receipt_path(other)
        receipts = {
            RECEIPT_DIR + RECEIPT_NAME: gunzip('receipt.json.gz'),
            path: json.dumps(other).encode(),
        }
        self.refused('exactly one receipt path', receipts=receipts,
                     changed=CHANGED + [path], added=ADDED + [path])

    def test_a_second_path_under_the_receipt_directory(self):
        for extra in (RECEIPT_DIR + 'notes.txt', RECEIPT_DIR + 'sub/' + RECEIPT_NAME,
                      '.axiom/Retired-Source-Metadata-Migrations/' + RECEIPT_NAME):
            with self.subTest(extra):
                self.refused('exactly one receipt path', changed=CHANGED + [extra],
                             added=ADDED + [extra])

    def test_a_receipt_not_at_the_canonical_path(self):
        raw = gunzip('receipt.json.gz')
        real = RECEIPT_DIR + RECEIPT_NAME
        for path in (RECEIPT_DIR + 'sub/' + RECEIPT_NAME,
                     RECEIPT_DIR + RECEIPT_NAME.upper().replace('.JSON', '.json'),
                     RECEIPT_DIR + RECEIPT_NAME[:-5],
                     RECEIPT_DIR + RECEIPT_NAME + '.bak',
                     '.axiom/Retired-Source-Metadata-Migrations/' + RECEIPT_NAME):
            with self.subTest(path):
                self.refused(
                    'not a canonical receipt path', receipts={path: raw},
                    changed=[path if item == real else item for item in CHANGED],
                    added=[path if item == real else item for item in ADDED])

    def test_a_receipt_whose_hash_differs_from_its_name(self):
        raw = gunzip('receipt.json.gz')
        real = RECEIPT_DIR + RECEIPT_NAME
        wrong = RECEIPT_DIR + 'f' * 64 + '.json'
        self.refused('identity hash', receipts={wrong: raw},
                     changed=[wrong if item == real else item for item in CHANGED],
                     added=[wrong if item == real else item for item in ADDED])

    def test_an_edited_receipt_under_its_old_name(self):
        edited = copy.deepcopy(RECEIPT)
        edited['plan']['waiver_transition']['operations'][0]['post_fingerprint'] = 'f' * 64
        self.refused('identity hash',
                     receipts={RECEIPT_DIR + RECEIPT_NAME: json.dumps(edited).encode()})

    def test_a_receipt_that_this_change_does_not_add(self):
        real = RECEIPT_DIR + RECEIPT_NAME
        self.refused('is not added by this change',
                     added=[path for path in ADDED if path != real])

    def test_a_symlinked_or_missing_receipt(self):
        self.refused('is not a regular file', receipts={})

    def test_a_receipt_that_is_not_strict_json(self):
        raw = gunzip('receipt.json.gz')
        for label, bad in (('duplicate key', b'{"plan": {}, ' + raw[1:]),
                           ('not json', b'not json'),
                           ('array', b'[]')):
            with self.subTest(label):
                self.refused('not admitted', receipts={RECEIPT_DIR + RECEIPT_NAME: bad})

    def test_a_transition_bound_to_another_ledger(self):
        other = BASE_LEDGER + b'# another ledger\n'
        self.refused('bound to another ledger', base_ledger=other,
                     base_toolchain=re.sub(
                         rb'validation_waiver_set_sha256 = "[0-9a-f]{64}"',
                         b'validation_waiver_set_sha256 = "'
                         + hashlib.sha256(other).hexdigest().encode() + b'"',
                         BASE_TOOLCHAIN))

    def test_a_receipt_without_a_waiver_transition(self):
        edited = renamed({**RECEIPT, 'plan': {
            key: value for key, value in RECEIPT['plan'].items() if key != 'waiver_transition'}})
        self.refused('no v1 waiver transition', **with_receipt(edited))

    def test_a_named_module_outside_the_changed_set(self):
        migrated = next(path for path, kind in named_modules().items()
                        if path not in RECEIPT['plan']['waiver_transition']['importers'])
        self.refused('not a file that the receipt migrates in this change',
                     changed=[path for path in CHANGED if path != migrated])
        importer = RECEIPT['plan']['waiver_transition']['importers'][0]
        self.refused('an importer that this change modifies', changed=CHANGED + [importer])
        edited = copy.deepcopy(RECEIPT)
        edited['files'] = [item for item in edited['files'] if item['path'] != migrated]
        self.refused('not a file that the receipt migrates in this change',
                     **with_receipt(renamed(edited)))

    def test_a_named_module_without_a_protected_base_entry(self):
        edited = copy.deepcopy(RECEIPT)
        operation = copy.deepcopy(edited['plan']['waiver_transition']['operations'][0])
        operation['path'] = 'us/statutes/not-in-the-ledger.yaml'
        edited['plan']['waiver_transition']['operations'].append(operation)
        edited['plan']['waiver_transition']['importers'] = sorted(
            edited['plan']['waiver_transition']['importers'] + [operation['path']])
        self.refused('no protected-base entry', **with_receipt(renamed(edited)))

    def test_an_operation_that_does_not_fit_the_head_entry(self):
        retired = next(path for path, kind in named_modules().items() if kind == 'retire')
        head = head_with(retired, 'active', {'owner': 'kept'})
        self.refused('retire keeps the entry', head_ledger=head, head_toolchain=toolchain_for(head))
        reduced = next(path for path, kind in named_modules().items() if kind == 'reduce')
        document = yaml.safe_load(HEAD_LEDGER)
        document['validate_failures'][reduced]['pending'] = document['validate_failures'][reduced]['active']
        head = yaml.safe_dump(document, sort_keys=False).encode()
        self.refused('reduce must keep the entry', head_ledger=head,
                     head_toolchain=toolchain_for(head))
        consumed = next(path for path, kind in named_modules().items() if kind == 'consume')
        document = yaml.safe_load(HEAD_LEDGER)
        document['validate_failures'][consumed]['pending'] = {'owner': 'staged again'}
        head = yaml.safe_dump(document, sort_keys=False).encode()
        self.refused('consume must leave exactly one active record', head_ledger=head,
                     head_toolchain=toolchain_for(head))

    def test_consume_or_reduce_without_the_base_record(self):
        consumed = next(path for path, kind in named_modules().items() if kind == 'consume')
        reduced = next(path for path, kind in named_modules().items() if kind == 'reduce')

        def drop(state, module):
            def edit(entries):
                entries[module].pop(state)
                if not entries[module]:
                    entries[module] = {'active': {'owner': 'other'}} if state == 'pending' else {
                        'pending': {'owner': 'other'}}
            return edit

        self.refused('consume without a protected-base pending record',
                     **rebased(drop('pending', consumed), lambda entries: None))
        self.refused('reduce without a protected-base active record',
                     **rebased(drop('active', reduced), lambda entries: None))


    def test_growth_outside_the_named_modules(self):
        document = yaml.safe_load(HEAD_LEDGER)
        named = named_modules()
        unnamed = next(path for path in sorted(document['validate_failures']) if path not in named)
        document['validate_failures'][unnamed] = {'active': {'owner': 'grown', 'reason': 'grown'}}
        head = yaml.safe_dump(document, sort_keys=False).encode()
        self.refused('growth on modules that the receipt does not name: ' + unnamed,
                     head_ledger=head, head_toolchain=toolchain_for(head))
        document = yaml.safe_load(HEAD_LEDGER)
        document['validate_failures']['us/statutes/a-new-waiver.yaml'] = {'active': {'owner': 'new'}}
        head = yaml.safe_dump(document, sort_keys=False).encode()
        self.refused('growth on modules that the receipt does not name: us/statutes/a-new-waiver.yaml',
                     head_ledger=head, head_toolchain=toolchain_for(head))

    def test_an_operation_named_twice(self):
        def twice(receipt):
            operations = receipt['plan']['waiver_transition']['operations']
            operations.append(copy.deepcopy(operations[0]))
        receipt = copy.deepcopy(RECEIPT)
        twice(receipt)
        self.refused('names ' + RECEIPT['plan']['waiver_transition']['operations'][0]['path'] + ' twice',
                     **with_receipt(renamed(receipt)))

    def test_a_symlinked_receipt(self):
        real = RECEIPT_DIR + RECEIPT_NAME
        with tempfile.TemporaryDirectory() as directory:
            target = Path(directory) / 'receipt.json'
            target.write_bytes(gunzip('receipt.json.gz'))
            # run() writes bytes; a symlink needs the path itself.
            original = Path.write_bytes

            def write(path, data):
                if path.name == RECEIPT_NAME:
                    path.symlink_to(target)
                    return len(data)
                return original(path, data)
            Path.write_bytes = write
            try:
                self.refused('is not a regular file')
            finally:
                Path.write_bytes = original

    def test_a_receipt_larger_than_16_mib(self):
        receipt = copy.deepcopy(RECEIPT)
        receipt['padding'] = 'x' * (16 * 1024 * 1024)
        receipt = renamed(receipt)
        self.refused('larger than 16 MiB', **with_receipt(receipt))

    def test_a_verifier_restate_beside_the_receipt(self):
        reduced = next(path for path, kind in named_modules().items() if kind == 'reduce')

        def check(temp):
            script = temp / 'restate-check.py'
            script.write_text('import json\nprint(json.dumps({"restated": [%r], "removed": [], '
                              '"activated": [], "switch": False, "summary": ""}))\n' % reduced)
            return str(script)
        self.refused('a verifier restate cannot carry a migration receipt', extra_env={
            'BASE_WORKFLOW_TOOLCHAIN': lambda temp: str(temp / 'base.toml'),
            'VERIFIER_RESTATE_CHECK': check,
            'VERIFIER_RESTATE_MARKER': lambda temp: str(temp / 'restate-marker'),
        })

    def test_a_bootstrap_or_rewound_base(self):
        self.refused('no single protected ledger', eligible='false')
        self.refused('no single protected ledger', eligible='')

    def test_missing_workflow_inputs(self):
        self.refused('no admission marker path', marker=False)
        self.refused('no list of added paths', added_list=False)

    def test_a_ledger_without_the_exact_digest_companion(self):
        self.refused('digest-only toolchain companion',
                     changed=[path for path in CHANGED if path != '.axiom/toolchain.toml'])

    def test_a_corpus_re_pin_beside_the_receipt(self):
        head_toolchain = HEAD_TOOLCHAIN.replace(
            b'us-rulespec-2026-10-29-ecfr-section-text', b'us-rulespec-2026-12-22-other')
        result, admitted, _ = run(head_toolchain=head_toolchain)
        self.assertNotEqual(result.returncode, 0)
        self.assertIsNone(admitted)


class ReduceBesideAPendingRecord(unittest.TestCase):
    """The encoder's ledger postimage keeps a pending record beside a
    reduced active record (validation_waiver_migration.transitioned_waiver_set)."""

    def setUp(self):
        self.reduced = next(path for path, kind in named_modules().items() if kind == 'reduce')
        self.staged = {'owner': '@owner', 'reason': 'staged', 'fingerprint': 'a' * 64}

    def test_an_unchanged_pending_record_is_admitted(self):
        def stage(entries):
            entries[self.reduced]['pending'] = dict(self.staged)
        result, admitted, _ = run(**rebased(stage, stage))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNotNone(admitted)

    def test_a_changed_or_dropped_pending_record_is_refused(self):
        def stage(entries):
            entries[self.reduced]['pending'] = dict(self.staged)

        def changed(entries):
            entries[self.reduced]['pending'] = dict(self.staged, reason='changed')
        for label, head in (('changed', changed), ('dropped', lambda entries: None)):
            with self.subTest(label):
                result, admitted, _ = run(**rebased(stage, head))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('reduce must keep the entry', result.stderr)
                self.assertIsNone(admitted)


    def test_a_head_state_that_the_base_entry_lacks_is_refused(self):
        def extra(entries):
            entries[self.reduced]['proposed'] = dict(self.staged)
        result, admitted, _ = run(**rebased(lambda entries: None, extra))
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('reduce must keep the entry', result.stderr)
        self.assertIsNone(admitted)


class TamperedLedgerReachesTheAudit(unittest.TestCase):
    def test_a_tampered_named_record_is_left_to_the_byte_exact_audit(self):
        """The inline ratchet does not recompute the operations: an edit of a
        named module's record passes it, with the marker set, and the
        supervised audit that the marker forces refuses it (proved on CI by
        the #3966 probe; the structure tests below prove that it runs)."""
        reduced = next(path for path, kind in named_modules().items() if kind == 'reduce')
        document = yaml.safe_load(HEAD_LEDGER)
        document['validate_failures'][reduced]['active']['reason'] = 'tampered'
        head = yaml.safe_dump(document, sort_keys=False).encode()
        result, admitted, audit = run(head_ledger=head, head_toolchain=toolchain_for(head))
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIsNotNone(admitted)
        self.assertEqual(audit, ''.join(f'{path}\n' for path in CHANGED))


class TheAuditAlwaysRunsAfterAnAdmission(unittest.TestCase):
    """The admission is sound only because the supervised audit runs after it,
    in the same step of the same required job, with the full change list."""

    def test_the_step_is_unconditional_in_the_required_job(self):
        self.assertNotIn('if', RATCHET)
        self.assertNotIn('continue-on-error', RATCHET)
        self.assertNotIn('continue-on-error', JOBS['validate'])
        self.assertEqual(JOBS['validate']['name'], 'validate')
        complete = JOBS['validate-complete']
        self.assertEqual(complete['name'], 'validate')
        self.assertEqual(complete['needs'], 'validate')
        self.assertIn('if [ "$VALIDATE_RESULT" != "success" ]', complete['steps'][0]['run'])
        self.assertEqual(complete['steps'][0]['env']['VALIDATE_RESULT'], '${{ needs.validate.result }}')

    def test_the_audit_follows_the_ratchet_in_the_same_script(self):
        script = RATCHET['run']
        self.assertTrue(script.startswith('set -euo pipefail\n'))
        after = script.split('# waiver-ratchet-python-end', 1)[1]
        audit = after.index('run_waiver_audit \\\n  --json')
        tail = after[audit:]
        self.assertIn('--protected-base "$protected_base"', tail)
        self.assertIn('--changed-paths "$audit_changed_paths"', tail)
        # The audit's status is the step's status: pipefail with a tee that
        # cannot fail.
        self.assertIn('| { tee "$audit_report_file" 2>/dev/null || true; }', tail)
        before = after[:audit]
        # The only early successful exit before the audit is the light run,
        # and the first thing it does is refuse an admitted receipt.
        self.assertEqual(len(re.findall(r'^\s*exit 0\s*$', before, re.M)), 1)
        light = before.index('if [ "${PENDING_WAIVER_LIGHT:-}" = "true" ]; then')
        refusal = before.index('if [ -e "$RUNNER_TEMP/waiver-migration-receipt-admitted" ]; then')
        self.assertLess(light, refusal)
        self.assertLess(refusal, before.index('exit 0'))
        self.assertNotIn('return 0', before)
        # A restate audit skips the receipt's ledger check: refused together.
        self.assertIn(
            'if [ -e "$RUNNER_TEMP/waiver-verifier-restate" ] && [ -e "$RUNNER_TEMP/waiver-migration-receipt-admitted" ]; then',
            before)

    def test_the_inputs_are_set_for_every_event(self):
        script = RATCHET['run']
        block = script.split('# migration-receipt-inputs-start', 1)[1].split(
            '# migration-receipt-inputs-end', 1)[0]
        self.assertIn('rm -f "$WAIVER_RECEIPT_ADDED_PATHS" "$WAIVER_RECEIPT_ADMITTED_MARKER"', block)
        # The shell checks after the ratchet read this same file.
        self.assertIn(
            'export WAIVER_RECEIPT_ADMITTED_MARKER="$RUNNER_TEMP/waiver-migration-receipt-admitted"',
            block)
        self.assertIn('--diff-filter=A', block)
        self.assertIn('"$base_ref" "$GITHUB_SHA"', block)
        self.assertNotIn('EVENT_NAME', block)
        self.assertLess(script.index('# migration-receipt-inputs-end'),
                        script.index('# waiver-ratchet-python-start'))
        self.assertIn('[ -z "$BOOTSTRAP_SHA256" ]', block)
        # base_ref is the merge group's own base for merge groups.
        self.assertIn('base_ref="${MERGE_GROUP_BASE_SHA:-}"', script)

    def test_only_the_inputs_block_sets_eligibility(self):
        # A later assignment would bypass the eligibility test that the
        # inputs block runs.
        script = RATCHET['run']
        block = script.split('# migration-receipt-inputs-start', 1)[1].split(
            '# migration-receipt-inputs-end', 1)[0]
        self.assertEqual(script.count('WAIVER_RECEIPT_ELIGIBLE='), 2)
        self.assertEqual(block.count('export WAIVER_RECEIPT_ELIGIBLE=true'), 1)
        self.assertEqual(block.count('export WAIVER_RECEIPT_ELIGIBLE=false'), 1)


class TheInputsBlockRuns(unittest.TestCase):
    """Run the inputs block in a real repository for each way that the step
    names its base. A scheduled run names it HEAD~1 while the rewind check
    gives the same commit as a sha."""

    BLOCK = RATCHET['run'].split('# migration-receipt-inputs-start', 1)[1].split(
        '# migration-receipt-inputs-end', 1)[0]

    def inputs(self, base_ref, comparison_base, bootstrap=''):
        """base_ref and comparison_base: 'base' (sha of HEAD~1), 'head' (sha
        of HEAD), or any literal string."""
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)

            def git(*args):
                return subprocess.run(['git', '-C', str(root), *args], check=True,
                                      capture_output=True, text=True).stdout.strip()
            git('init', '-q')
            git('config', 'user.email', 'test@example.invalid')
            git('config', 'user.name', 'test')
            (root / 'a.txt').write_text('a\n')
            git('add', '.')
            git('commit', '-q', '-m', 'base')
            receipt = root / RECEIPT_DIR / RECEIPT_NAME
            receipt.parent.mkdir(parents=True)
            receipt.write_text('{}\n')
            (root / 'a.txt').write_text('b\n')
            git('add', '.')
            git('commit', '-q', '-m', 'head')
            names = {'base': git('rev-parse', 'HEAD~1'), 'head': git('rev-parse', 'HEAD')}
            temp = root / '.temp'
            temp.mkdir()
            env = dict(os.environ, RUNNER_TEMP=str(temp), GITHUB_SHA=names['head'],
                       BOOTSTRAP_SHA256=bootstrap)
            result = subprocess.run(
                ['bash', '-c', 'set -euo pipefail\nbase_ref="$1"\ncomparison_base="$2"\n'
                 + self.BLOCK + '\nprintf "%s\\n" "$WAIVER_RECEIPT_ELIGIBLE"\n', 'step',
                 names.get(base_ref, base_ref), names.get(comparison_base, comparison_base)],
                cwd=root, env=env, capture_output=True, text=True)
            added = (temp / 'waiver-added-paths.txt')
            return result, added.read_text().splitlines() if added.exists() else None

    def test_pull_request_merge_group_and_push(self):
        result, added = self.inputs('base', 'base')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'true')
        self.assertEqual(added, [RECEIPT_DIR + RECEIPT_NAME])

    def test_scheduled_run(self):
        result, added = self.inputs('HEAD~1', 'base')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), 'true')
        self.assertEqual(added, [RECEIPT_DIR + RECEIPT_NAME])

    def test_rewound_base_and_bootstrap_are_not_eligible(self):
        for label, args in (('rewound', ('base', 'head', '')),
                            ('bootstrap', ('base', 'base', 'a' * 64))):
            with self.subTest(label):
                result, _ = self.inputs(*args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.strip(), 'false')

    def test_an_unknown_base_is_never_eligible(self):
        result, _ = self.inputs('0' * 40, '0' * 40)
        # The added-paths diff fails on an unknown base (as the step's
        # changed-paths diff does); the leg fails either way.
        self.assertTrue(result.returncode != 0 or result.stdout.strip() == 'false', result.stdout)


    def test_two_unresolved_bases_are_not_eligible(self):
        # The added-paths diff already fails on an unknown base; the
        # eligibility test must also refuse it on its own (two empty
        # rev-parse results must not compare equal).
        test = 'if [ -z "$BOOTSTRAP_SHA256" ]' + self.BLOCK.split('if [ -z "$BOOTSTRAP_SHA256" ]', 1)[1]
        self.assertIn('export WAIVER_RECEIPT_ELIGIBLE=false', test)
        with tempfile.TemporaryDirectory() as directory:
            subprocess.run(['git', '-C', directory, 'init', '-q'], check=True)
            for base_ref, comparison_base in (('0' * 40, '1' * 40), ('0' * 40, '0' * 40),
                                              ('no-such-ref', 'no-such-ref')):
                with self.subTest(base_ref=base_ref, comparison_base=comparison_base):
                    result = subprocess.run(
                        ['bash', '-c', 'set -euo pipefail\nbase_ref="$1"\ncomparison_base="$2"\n'
                         + test + '\nprintf "%s\\n" "$WAIVER_RECEIPT_ELIGIBLE"\n', 'step',
                         base_ref, comparison_base],
                        cwd=directory, env=dict(os.environ, BOOTSTRAP_SHA256=''),
                        capture_output=True, text=True)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), 'false')

if __name__ == '__main__':
    unittest.main()

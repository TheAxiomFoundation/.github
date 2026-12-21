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
        added_list=True):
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
        self.refused('must leave exactly one active record', head_ledger=head,
                     head_toolchain=toolchain_for(head))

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
        self.assertIn('[ -z "$BOOTSTRAP_SHA256" ] && [ "$comparison_base" = "$base_ref" ]', block)
        self.assertNotIn('EVENT_NAME', block)
        self.assertLess(script.index('# migration-receipt-inputs-end'),
                        script.index('# waiver-ratchet-python-start'))
        # base_ref is the merge group's own base for merge groups.
        self.assertIn('base_ref="${MERGE_GROUP_BASE_SHA:-}"', script)


if __name__ == '__main__':
    unittest.main()

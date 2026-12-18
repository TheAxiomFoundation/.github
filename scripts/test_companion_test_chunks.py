"""The companion-test-workers input runs each companion test file exactly once.

The step "Execute RuleSpec companion tests" runs here end to end under Bash 4+
with a recording stand-in for `axiom-encode`. The chunk check of the step is
also run on its own against known-bad sets of chunks.
"""
import json
import os
from pathlib import Path
import re
import stat
import subprocess
import sys
import tempfile
import textwrap
import unittest

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/validate-rulespec.yml'
DOCUMENT = yaml.safe_load(WORKFLOW.read_text())
STEP = next(
    step for step in DOCUMENT['jobs']['validate']['steps']
    if step.get('name') == 'Execute RuleSpec companion tests'
)
CHECK = re.search(
    r"companion_chunk_check=\$\(cat <<'COMPANION_CHUNK_CHECK'\n(.*?)\nCOMPANION_CHUNK_CHECK\n\)",
    STEP['run'],
    re.S,
)
INTEGRITY = '/opt/axiom-dependency-integrity'

# Stands in for the encoder's `test` command. It records each invocation and
# answers as the encoder does: one line for a pass, a list for failures.
FAKE_ENCODER = textwrap.dedent('''\
    #!/usr/bin/env python3
    import json, os, sys
    arguments = sys.argv[1:]
    assert arguments[0] == "test", arguments
    root = arguments[arguments.index("--root") + 1]
    engine = arguments[arguments.index("--axiom-rules-engine-path") + 1]
    files = arguments[arguments.index("--axiom-rules-engine-path") + 2:]
    names = [os.path.basename(root) + "/" + name for name in files]
    record = json.dumps({"root": root, "engine": engine, "files": files}) + "\\n"
    descriptor = os.open(os.environ["FAKE_RECORD"], os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    os.write(descriptor, record.encode())
    os.close(descriptor)
    behaviour = json.loads(os.environ.get("FAKE_BEHAVIOUR", "{}"))
    if behaviour.get("meet"):
        # Wait until that many invocations have started: only concurrent chunks can.
        import time
        deadline = time.monotonic() + 30
        while open(os.environ["FAKE_RECORD"]).read().count("\\n") < behaviour["meet"]:
            if time.monotonic() > deadline:
                print("stand-in: the other chunks did not start", file=sys.stderr)
                sys.exit(4)
            time.sleep(0.05)
    failing = [name for name in names if name in behaviour.get("fail", [])]
    if any(name in behaviour.get("crash", []) for name in names):
        print("Traceback (most recent call last): stand-in crash", file=sys.stderr)
        sys.exit(3)
    if failing:
        print(f"RuleSpec companion tests failed: {len(failing)} failure(s) across {2 * len(files)} case(s)")
        for name in failing:
            print(f"- {name} :: case_one :: expected 1, got 2")
        sys.exit(1)
    if any(name in behaviour.get("silent", []) for name in names):
        sys.exit(0)
    reported = len(files) - (1 if any(name in behaviour.get("undercount", []) for name in names) else 0)
    line = f"RuleSpec companion tests passed: {reported} file(s), {2 * len(files)} case(s)"
    print(line)
    if any(name in behaviour.get("twice", []) for name in names):
        print(line)
''')


def run_step(tests, workers=None, behaviour=None, skip=(), script=None):
    """Run the step on `tests`; return (process, invocations)."""
    with tempfile.TemporaryDirectory() as temporary:
        root = Path(temporary)
        workspace = root / 'rulespec-us'
        runner_temp = root / 'runner-temp'
        bin_path = root / 'bin'
        for path in (workspace, runner_temp, bin_path, runner_temp / 'integrity'):
            path.mkdir(parents=True)
        (runner_temp / 'integrity/check.py').write_text('raise SystemExit(0)\n')
        encoder = bin_path / 'axiom-encode'
        encoder.write_text(FAKE_ENCODER)
        encoder.chmod(encoder.stat().st_mode | stat.S_IXUSR)
        # The step calls `python`; some machines only have `python3`.
        (bin_path / 'python').symlink_to(sys.executable)
        # Bytes, as the selection step writes them: no newline translation.
        (runner_temp / 'tests.txt').write_bytes(b''.join(as_bytes(name) + b'\n' for name in tests))
        (runner_temp / 'validate-skip.txt').write_text(''.join(f'{name}\n' for name in skip))
        record = root / 'record.jsonl'
        record.write_text('')
        environment = {
            'PATH': f"{bin_path}:{os.environ['PATH']}",
            'HOME': str(root),
            'RUNNER_TEMP': str(runner_temp),
            'GITHUB_WORKSPACE': str(workspace),
            'AXIOM_DEPENDENCY_ROOT': str(root / 'dependencies'),
            'AXIOM_COMPOSE_REF': '',
            'RULESPEC_TEST_FILE_LIST': str(runner_temp / 'tests.txt'),
            'FAKE_RECORD': str(record),
            'FAKE_BEHAVIOUR': json.dumps(behaviour or {}),
        }
        if workers is not None:
            environment['COMPANION_TEST_WORKERS'] = workers
        source = (script or STEP['run']).replace(INTEGRITY, str(runner_temp / 'integrity'))
        process = subprocess.run(
            ['bash', '-c', source], cwd=workspace, env=environment,
            capture_output=True, text=True,
        )
        invocations = [json.loads(line) for line in record.read_text().splitlines()]
        for invocation in invocations:
            invocation['jurisdiction'] = Path(invocation['root']).name
            assert invocation['root'] == str(workspace / invocation['jurisdiction']), invocation
            assert invocation['engine'] == str(root / 'dependencies/axiom-rules-engine'), invocation
        return process, invocations


def as_bytes(name):
    return name if isinstance(name, bytes) else name.encode('utf-8', 'surrogateescape')


def as_text(name):
    return name.decode('utf-8', 'surrogateescape') if isinstance(name, bytes) else name


def executed(invocations):
    """Every test file the stand-in was given, with repeats, as repository paths."""
    return sorted(
        f"{invocation['jurisdiction']}/{name}"
        for invocation in invocations for name in invocation['files']
    )


def failure_lines(process):
    return sorted(line for line in process.stdout.splitlines() if line.startswith('- '))


def names(jurisdiction, count):
    return [f'{jurisdiction}/statutes/{index:03d}.test.yaml' for index in range(count)]


def check(directory, *arguments):
    return subprocess.run(
        [sys.executable, '-I', '-c', CHECK.group(1), *arguments[:1], str(directory), *arguments[1:]],
        capture_output=True, text=True,
    )


def chunk_directory(root, serial, chunks, logs=None):
    directory = Path(root)
    (directory / 'serial.txt').write_bytes(b''.join(as_bytes(name) + b'\n' for name in serial))
    for index, chunk in enumerate(chunks):
        (directory / f'{index}.txt').write_bytes(b''.join(as_bytes(name) + b'\n' for name in chunk))
    for index, log in enumerate(logs or []):
        (directory / f'{index}.log').write_text(log)
    return directory


def passed(files, cases=7):
    return f'noise\nRuleSpec companion tests passed: {files} file(s), {cases} case(s)\n'


class InputTests(unittest.TestCase):
    def test_the_input_defaults_to_one_process_and_reaches_the_step(self):
        declared = DOCUMENT[True]['workflow_call']['inputs']['companion-test-workers']
        self.assertEqual(declared['default'], 1)
        self.assertEqual(declared['type'], 'number')
        self.assertFalse(declared['required'])
        self.assertEqual(STEP['env']['COMPANION_TEST_WORKERS'], '${{ inputs.companion-test-workers }}')
        self.assertIsNotNone(CHECK)
        # The step timeout does not grow with the input.
        self.assertEqual(STEP['timeout-minutes'], 60)

    def test_no_other_step_reads_the_input(self):
        text = WORKFLOW.read_text()
        self.assertEqual(text.count('inputs.companion-test-workers'), 1)
        self.assertEqual(text.count('COMPANION_TEST_WORKERS: ${{'), 1)

    def test_a_value_outside_one_to_four_is_refused_before_any_test_runs(self):
        for value in ('0', '5', '-1', '1.5', '2x', 'four', '2 3', '10'):
            process, invocations = run_step(names('us', 6), workers=value)
            self.assertEqual(process.returncode, 1, value)
            self.assertIn('companion-test-workers must be an integer between 1 and 4', process.stderr)
            self.assertEqual(invocations, [], value)

    def test_a_wrong_value_is_refused_also_when_no_test_is_selected(self):
        for tests, skip in (([], ()), (names('us', 2), ('us/statutes/000.yaml', 'us/statutes/001.yaml'))):
            for value in ('0', '5', '2x'):
                process, invocations = run_step(tests, workers=value, skip=skip)
                self.assertEqual(process.returncode, 1, (tests, value))
                self.assertIn('companion-test-workers must be an integer between 1 and 4', process.stderr)
                self.assertNotIn('No RuleSpec companion tests selected', process.stdout)
                self.assertEqual(invocations, [])
        run = STEP['run']
        self.assertLess(run.index('companion-test-workers must be'), run.index('mapfile -t test_files'))


class OneProcessTests(unittest.TestCase):
    """With the default the step runs as it did before the input existed."""

    def test_one_invocation_for_each_jurisdiction_with_every_file(self):
        tests = names('us', 5) + names('us-co', 3)
        for workers in (None, '1'):
            process, invocations = run_step(tests, workers=workers)
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertEqual(len(invocations), 2)
            by_jurisdiction = {invocation['jurisdiction']: invocation['files'] for invocation in invocations}
            self.assertEqual(by_jurisdiction['us'], [name.split('/', 1)[1] for name in names('us', 5)])
            self.assertEqual(by_jurisdiction['us-co'], [name.split('/', 1)[1] for name in names('us-co', 3)])
            self.assertNotIn('RULESPEC_COMPANION_TEST', process.stdout)
            self.assertEqual(
                sorted(process.stdout.splitlines()),
                ['RuleSpec companion tests passed: 3 file(s), 6 case(s)',
                 'RuleSpec companion tests passed: 5 file(s), 10 case(s)'],
            )

    def test_the_variable_is_read_with_a_default(self):
        # A harness runs the step under `set -u` without the input.
        self.assertNotIn('"$COMPANION_TEST_WORKERS"', STEP['run'])
        self.assertIn('"${COMPANION_TEST_WORKERS:-1}"', STEP['run'])

    def test_a_failure_exits_with_the_encoder_status(self):
        process, _ = run_step(names('us', 4), behaviour={'fail': ['us/statutes/002.test.yaml']})
        self.assertEqual(process.returncode, 1)
        process, _ = run_step(names('us', 4), behaviour={'crash': ['us/statutes/002.test.yaml']})
        self.assertEqual(process.returncode, 3)

    def test_no_selected_test_is_the_same_early_exit(self):
        for workers in (None, '4'):
            process, invocations = run_step([], workers=workers)
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertIn('No RuleSpec companion tests selected; skipping.', process.stdout)
            self.assertEqual(invocations, [])


class ChunkedRunTests(unittest.TestCase):
    def test_every_file_runs_exactly_once_for_each_worker_count_and_size(self):
        for workers in (2, 3, 4):
            for size in (1, 2, 3, 4, 5, 7, 8, 9, 13):
                tests = names('us', size) + names('us-co', max(1, size - 2))
                serial, serial_invocations = run_step(tests)
                process, invocations = run_step(tests, workers=str(workers))
                self.assertEqual(process.returncode, 0, process.stderr)
                # The union of the chunks is the serial set, and nothing repeats.
                self.assertEqual(executed(invocations), sorted(tests), (workers, size))
                self.assertEqual(executed(invocations), executed(serial_invocations))
                for jurisdiction, count in (('us', size), ('us-co', max(1, size - 2))):
                    chunks = [i['files'] for i in invocations if i['jurisdiction'] == jurisdiction]
                    self.assertEqual(len(chunks), min(workers, count), (workers, size, jurisdiction))
                    self.assertTrue(all(chunks), (workers, size, jurisdiction))
                    # A chunk keeps the list order of the serial run.
                    serial_files = [name.split('/', 1)[1] for name in tests if name.startswith(jurisdiction + '/')]
                    self.assertEqual(
                        sorted(chunks),
                        sorted(serial_files[index::min(workers, count)] for index in range(min(workers, count))),
                    )

    def test_the_chunks_run_at_the_same_time(self):
        for workers in (2, 4):
            process, invocations = run_step(names('us', 8), workers=str(workers), behaviour={'meet': workers})
            self.assertEqual(process.returncode, 0, process.stdout + process.stderr)
            self.assertEqual(len(invocations), workers)

    def test_a_jurisdiction_with_one_file_is_one_chunk_under_the_same_check(self):
        process, invocations = run_step(names('us', 1), workers='4')
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(len(invocations), 1)
        self.assertIn('RULESPEC_COMPANION_TEST_CHUNKS total=1 files=1', process.stdout)
        self.assertIn('RULESPEC_COMPANION_TEST_TOTAL chunks=1 files=1 cases=2', process.stdout)
        for behaviour in ('silent', 'undercount'):
            process, _ = run_step(names('us', 1), workers='2', behaviour={behaviour: ['us/statutes/000.test.yaml']})
            self.assertEqual(process.returncode, 1, behaviour)
            self.assertIn('::error::companion test chunks: chunk 0 ', process.stderr)

    def test_a_listed_file_that_the_encoder_does_not_run_is_refused_only_with_more_workers(self):
        # The encoder leaves some listed names out without an error (for
        # example a `.test.yml` name) and reports fewer files. With more than
        # one worker that is refused. The one-process default is as it was:
        # it does not compare the count, so there the step still passes.
        tests = names('us', 6)
        dropped = {'undercount': ['us/statutes/004.test.yaml']}
        for workers in ('2', '3', '4'):
            process, _ = run_step(tests, workers=workers, behaviour=dropped)
            self.assertEqual(process.returncode, 1, workers)
            self.assertIn('file(s), expected', process.stderr)
        for workers in (None, '1'):
            process, _ = run_step(tests, workers=workers, behaviour=dropped)
            self.assertEqual(process.returncode, 0, process.stderr)

    def test_a_name_with_a_carriage_return_or_bytes_that_are_not_utf8_runs_as_in_one_process(self):
        tests = [b'us/statutes/a\rb.test.yaml', b'us/statutes/c\xff\xfe.test.yaml',
                 b'us/statutes/d.test.yaml', b'us/statutes/e\r.test.yaml', b'us/statutes/\xc3(.test.yaml']
        serial, serial_invocations = run_step(tests)
        self.assertEqual(serial.returncode, 0, serial.stderr)
        self.assertEqual(executed(serial_invocations), sorted(as_text(name) for name in tests))
        for workers in ('2', '3', '4'):
            process, invocations = run_step(tests, workers=workers)
            self.assertEqual(process.returncode, 0, process.stderr)
            self.assertEqual(executed(invocations), executed(serial_invocations), workers)
            self.assertEqual(len(invocations), int(workers))

    def test_the_log_names_each_chunk_and_the_total(self):
        process, _ = run_step(names('us', 10), workers='4')
        self.assertEqual(process.returncode, 0, process.stderr)
        lines = process.stdout.splitlines()
        self.assertIn('RULESPEC_COMPANION_TEST_CHUNKS total=4 files=10', lines)
        for index, files in enumerate((3, 3, 2, 2)):
            self.assertIn(f'RULESPEC_COMPANION_TEST_CHUNK jurisdiction=us index={index} files={files} status=0', lines)
        self.assertIn('RULESPEC_COMPANION_TEST_TOTAL chunks=4 files=10 cases=20', lines)
        # Each chunk's own log comes before its result line.
        self.assertEqual(sum(1 for line in lines if line.startswith('RuleSpec companion tests passed: ')), 4)

    def test_a_waived_module_is_skipped_as_in_the_one_process_run(self):
        tests = names('us', 6)
        skip = ['us/statutes/001.yaml', 'us/statutes/004.yaml']
        serial, serial_invocations = run_step(tests, skip=skip)
        process, invocations = run_step(tests, workers='3', skip=skip)
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(executed(invocations), executed(serial_invocations))
        self.assertEqual(len(executed(invocations)), 4)
        skipped = [line for line in process.stdout.splitlines() if line.startswith('SKIPPED companion')]
        self.assertEqual(skipped, [line for line in serial.stdout.splitlines() if line.startswith('SKIPPED companion')])
        self.assertEqual(len(skipped), 2)

    def test_a_name_with_a_space_stays_one_file(self):
        tests = ['us/statutes/a b.test.yaml', 'us/statutes/c.test.yaml', 'us/statutes/d e f.test.yaml']
        process, invocations = run_step(tests, workers='2')
        self.assertEqual(process.returncode, 0, process.stderr)
        self.assertEqual(executed(invocations), sorted(tests))

    def test_a_failing_chunk_fails_the_leg_and_every_chunk_still_runs(self):
        tests = names('us', 9)
        bad = {'fail': ['us/statutes/002.test.yaml', 'us/statutes/007.test.yaml']}
        serial, _ = run_step(tests, behaviour=bad)
        for workers in ('2', '3', '4'):
            process, invocations = run_step(tests, workers=workers, behaviour=bad)
            self.assertEqual(process.returncode, serial.returncode, workers)
            self.assertEqual(process.returncode, 1)
            self.assertEqual(executed(invocations), sorted(tests), workers)
            # The same failures are reported as in the one-process run.
            self.assertEqual(failure_lines(process), failure_lines(serial), workers)
            self.assertEqual(len(failure_lines(process)), 2)
            self.assertIn('failed_chunks=', process.stdout)
            self.assertNotIn('RULESPEC_COMPANION_TEST_TOTAL chunks=%s files=' % workers, process.stdout)

    def test_a_crashed_chunk_fails_the_leg_with_its_status(self):
        tests = names('us', 8)
        bad = {'crash': ['us/statutes/005.test.yaml']}
        serial, _ = run_step(tests, behaviour=bad)
        process, invocations = run_step(tests, workers='4', behaviour=bad)
        self.assertEqual(serial.returncode, 3)
        self.assertEqual(process.returncode, 3)
        self.assertEqual(executed(invocations), sorted(tests))
        self.assertIn('stand-in crash', process.stdout)
        self.assertIn('index=1 files=2 status=3', process.stdout)

    def test_a_failure_in_one_jurisdiction_fails_the_leg(self):
        tests = names('us', 4) + names('us-co', 4)
        for name in ('us/statutes/001.test.yaml', 'us-co/statutes/003.test.yaml'):
            process, _ = run_step(tests, workers='2', behaviour={'fail': [name]})
            self.assertEqual(process.returncode, 1, name)
            self.assertIn(f'- {name} :: case_one', process.stdout)

    def test_a_chunk_that_exits_zero_without_a_result_is_not_a_pass(self):
        tests = names('us', 8)
        process, invocations = run_step(tests, workers='4', behaviour={'silent': ['us/statutes/006.test.yaml']})
        self.assertEqual(process.returncode, 1)
        self.assertIn('chunk 2 exited 0 with 0 pass line(s), expected 1', process.stderr)
        self.assertEqual(executed(invocations), sorted(tests))

    def test_a_chunk_that_reports_fewer_files_is_not_a_pass(self):
        process, _ = run_step(names('us', 8), workers='4', behaviour={'undercount': ['us/statutes/003.test.yaml']})
        self.assertEqual(process.returncode, 1)
        self.assertIn('chunk 3 passed 1 file(s), expected 2', process.stderr)

    def test_a_chunk_that_reports_twice_is_not_a_pass(self):
        process, _ = run_step(names('us', 8), workers='2', behaviour={'twice': ['us/statutes/000.test.yaml']})
        self.assertEqual(process.returncode, 1)
        self.assertIn('chunk 0 exited 0 with 2 pass line(s), expected 1', process.stderr)


class BrokenDealTests(unittest.TestCase):
    """A step whose deal is wrong stops before any test runs."""

    def mutate(self, old, new):
        self.assertEqual(STEP['run'].count(old), 1, old)
        return STEP['run'].replace(old, new)

    def test_a_deal_that_drops_a_test_file_is_refused(self):
        script = self.mutate(
            'for ((index = 0; index < ${#group[@]}; index++)); do',
            'for ((index = 1; index < ${#group[@]}; index++)); do',
        )
        process, invocations = run_step(names('us', 9), workers='4', script=script)
        self.assertEqual(process.returncode, 1)
        self.assertIn('test file in no chunk: statutes/000.test.yaml (1 file(s))', process.stderr)
        self.assertEqual(invocations, [])

    def test_a_deal_that_repeats_a_test_file_is_refused(self):
        script = self.mutate(
            '''>> "$chunk_dir/$((index % worker_count)).txt"\n''',
            '''>> "$chunk_dir/$((index % worker_count)).txt"\n'''
            '''  if [ "$index" -eq 3 ]; then printf '%s\\n' "${group[$index]}" >> "$chunk_dir/0.txt"; fi\n''',
        )
        process, invocations = run_step(names('us', 9), workers='4', script=script)
        self.assertEqual(process.returncode, 1)
        self.assertIn('test file in more than one place: statutes/003.test.yaml', process.stderr)
        self.assertEqual(invocations, [])

    def test_a_deal_that_leaves_a_chunk_empty_is_refused(self):
        script = self.mutate('$((index % worker_count)).txt"', '$((index % (worker_count - 1))).txt"')
        process, invocations = run_step(names('us', 9), workers='3', script=script)
        self.assertEqual(process.returncode, 1)
        self.assertIn('chunk 2 holds no test file', process.stderr)
        self.assertEqual(invocations, [])

    def test_a_step_that_ignores_chunk_statuses_is_caught_by_the_tests_above(self):
        # The exit status of the step comes from the `result` check, which
        # receives the real statuses; this pins that wiring.
        self.assertIn(
            'python -I -c "$companion_chunk_check" result "$chunk_dir" "$worker_count" "${statuses[@]}"',
            STEP['run'],
        )
        self.assertIn('python -I -c "$companion_chunk_check" plan "$chunk_dir" "$worker_count"', STEP['run'])
        self.assertLess(
            STEP['run'].index('"$companion_chunk_check" plan'),
            STEP['run'].index('> "$chunk_dir/$worker.log" 2>&1 &'),
        )


class ChunkCheckTests(unittest.TestCase):
    SERIAL = [f'statutes/{index}.test.yaml' for index in range(7)]

    def deal(self, count):
        return [self.SERIAL[index::count] for index in range(count)]

    def test_the_round_robin_deal_is_accepted(self):
        for count in (2, 3, 4):
            with tempfile.TemporaryDirectory() as root:
                result = check(chunk_directory(root, self.SERIAL, self.deal(count)), 'plan', str(count))
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, f'RULESPEC_COMPANION_TEST_CHUNKS total={count} files=7\n')

    def refused(self, serial, chunks, count, message, mode='plan', statuses=(), logs=None):
        with tempfile.TemporaryDirectory() as root:
            result = check(chunk_directory(root, serial, chunks, logs), mode, str(count), *statuses)
            self.assertEqual(result.returncode, 1, (result.stdout, result.stderr))
            self.assertIn('::error::companion test chunks: ' + message, result.stderr)
            self.assertEqual(result.stdout, '')

    def test_a_test_file_dropped_from_a_chunk_is_refused(self):
        chunks = self.deal(3)
        chunks[1] = chunks[1][:-1]
        self.refused(self.SERIAL, chunks, 3, 'test file in no chunk: statutes/4.test.yaml (1 file(s))')

    def test_a_test_file_in_two_chunks_is_refused(self):
        chunks = self.deal(3)
        chunks[2] = chunks[2] + [chunks[0][0]]
        self.refused(self.SERIAL, chunks, 3, 'test file in more than one place: statutes/0.test.yaml')

    def test_a_test_file_twice_in_one_chunk_is_refused(self):
        chunks = self.deal(2)
        chunks[0] = chunks[0] + [chunks[0][1]]
        self.refused(self.SERIAL, chunks, 2, 'test file in more than one place: statutes/2.test.yaml')

    def test_an_empty_chunk_is_refused(self):
        self.refused(self.SERIAL, [self.SERIAL, []], 2, 'chunk 1 holds no test file')

    def test_a_file_that_is_not_in_the_serial_list_is_refused(self):
        chunks = self.deal(2)
        chunks[1] = chunks[1] + ['statutes/other.test.yaml']
        self.refused(self.SERIAL, chunks, 2, 'test file not in the serial list: statutes/other.test.yaml')

    def test_a_complete_deal_in_another_arrangement_is_refused(self):
        chunks = self.deal(2)
        chunks[0][0], chunks[1][0] = chunks[1][0], chunks[0][0]
        self.refused(self.SERIAL, chunks, 2, 'chunk 0 is not the round-robin deal of the serial list')
        # Two files change places between chunks that are not the first.
        for count, first, second in ((3, 1, 2), (4, 1, 3), (4, 2, 3)):
            chunks = self.deal(count)
            chunks[first][0], chunks[second][0] = chunks[second][0], chunks[first][0]
            self.refused(self.SERIAL, chunks, count, f'chunk {first} is not the round-robin deal of the serial list')
        # The right files in a chunk, in another order.
        chunks = self.deal(3)
        chunks[2].reverse()
        self.refused(self.SERIAL, chunks, 3, 'chunk 2 is not the round-robin deal of the serial list')

    def test_one_chunk_is_accepted(self):
        with tempfile.TemporaryDirectory() as root:
            directory = chunk_directory(root, self.SERIAL[:1], [self.SERIAL[:1]], [passed(1)])
            self.assertEqual(check(directory, 'plan', '1').stdout, 'RULESPEC_COMPANION_TEST_CHUNKS total=1 files=1\n')
            result = check(directory, 'result', '1', '0')
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_names_are_bytes_of_one_line(self):
        serial = [b'statutes/a\rb.test.yaml', b'statutes/\xff.test.yaml', b'statutes/c.test.yaml', b'statutes/d\r.test.yaml']
        with tempfile.TemporaryDirectory() as root:
            result = check(chunk_directory(root, serial, [serial[0::2], serial[1::2]]), 'plan', '2')
            self.assertEqual(result.returncode, 0, result.stderr)
        # A dropped name that is not UTF-8 is named, escaped, in the refusal.
        with tempfile.TemporaryDirectory() as root:
            result = check(chunk_directory(root, serial, [serial[0::2], serial[3:]]), 'plan', '2')
            self.assertEqual(result.returncode, 1)
            self.assertIn('test file in no chunk: statutes/\\udcff.test.yaml', result.stderr)

    def test_a_chunk_file_beyond_the_count_is_refused(self):
        self.refused(self.SERIAL, self.deal(3), 2, "chunk files are ['0.txt', '1.txt', '2.txt']")

    def test_a_missing_chunk_file_is_refused(self):
        self.refused(self.SERIAL, self.deal(2), 3, "chunk files are ['0.txt', '1.txt']")

    def test_a_serial_list_with_a_repeat_or_nothing_is_refused(self):
        self.refused(self.SERIAL + self.SERIAL[:1], self.deal(2), 2, 'the serial list names a test file twice')
        self.refused([], [[], []], 2, 'the serial list is empty')

    def test_more_chunks_than_test_files_is_refused(self):
        self.refused(self.SERIAL[:2], [self.SERIAL[:1], self.SERIAL[1:2], []], 3, '3 chunks for 2 test file(s)')

    def test_a_count_outside_two_to_four_is_refused(self):
        for count in ('5', '0', '2x', '', '-1'):
            self.refused(self.SERIAL, self.deal(2), count, 'chunk count')

    def test_passing_chunks_give_the_total(self):
        chunks = self.deal(3)
        logs = [passed(len(chunk), cases=5 + index) for index, chunk in enumerate(chunks)]
        with tempfile.TemporaryDirectory() as root:
            result = check(chunk_directory(root, self.SERIAL, chunks, logs), 'result', '3', '0', '0', '0')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, 'RULESPEC_COMPANION_TEST_TOTAL chunks=3 files=7 cases=18\n')

    def test_the_first_failed_status_is_the_exit_status(self):
        chunks = self.deal(3)
        logs = [passed(len(chunks[0])), 'failed\n', 'crashed\n']
        with tempfile.TemporaryDirectory() as root:
            result = check(chunk_directory(root, self.SERIAL, chunks, logs), 'result', '3', '0', '1', '3')
            self.assertEqual(result.returncode, 1)
            self.assertEqual(result.stdout, 'RULESPEC_COMPANION_TEST_TOTAL chunks=3 failed_chunks=2\n')
            result = check(chunk_directory(root, self.SERIAL, chunks, logs), 'result', '3', '0', '3', '1')
            self.assertEqual(result.returncode, 3)

    def test_a_zero_status_without_the_pass_line_is_refused(self):
        chunks = self.deal(2)
        for log in ('', 'RuleSpec companion tests passed: 4 file(s)\n', ' RuleSpec companion tests passed: 4 file(s), 1 case(s)\n'):
            self.refused(
                self.SERIAL, chunks, 2, 'chunk 0 exited 0 with 0 pass line(s), expected 1',
                mode='result', statuses=('0', '0'), logs=[log, passed(3)],
            )

    def test_a_pass_line_for_another_file_count_is_refused(self):
        chunks = self.deal(2)
        for reported in (0, 3, 5, 7):
            self.refused(
                self.SERIAL, chunks, 2, f'chunk 0 passed {reported} file(s), expected 4',
                mode='result', statuses=('0', '0'), logs=[passed(reported), passed(3)],
            )

    def test_a_silent_chunk_is_refused_also_when_another_chunk_failed(self):
        chunks = self.deal(2)
        self.refused(
            self.SERIAL, chunks, 2, 'chunk 1 exited 0 with 0 pass line(s), expected 1',
            mode='result', statuses=('1', '0'), logs=['failed\n', ''],
        )

    def test_the_statuses_must_match_the_chunks(self):
        chunks = self.deal(2)
        logs = [passed(4), passed(3)]
        for statuses in ((), ('0',), ('0', '0', '0'), ('0', 'x'), ('0', '-1')):
            self.refused(self.SERIAL, chunks, 2, 'expected 2 exit statuses', mode='result', statuses=statuses, logs=logs)

    def test_the_result_check_repeats_the_plan_check(self):
        chunks = self.deal(2)
        chunks[1] = chunks[1][:-1]
        self.refused(
            self.SERIAL, chunks, 2, 'test file in no chunk',
            mode='result', statuses=('0', '0'), logs=[passed(4), passed(2)],
        )


if __name__ == '__main__':
    unittest.main()

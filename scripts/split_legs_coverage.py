"""Coverage proof for split-legs: the chunks of a leg select exactly its targets.

This runs the workflow's own shell: the "Compute validation shards" step of
the shards job, then "Resolve shard validation roots" and "Select RuleSpec
validation targets" for each leg, once without split-legs and once with it.
For every jurisdiction of the plan, the union of its chunk legs' validation
targets and companion test files must equal the unsplit leg's lists: no file
dropped, none in two chunks, and each module with its companion test. The
change closure (change-closure-first) and the companion-test workers inside a
chunk leg are checked the same way.

Use it on any rulespec checkout. The checkout's files and branches are not
changed: changed mode works in a temporary detached worktree (removed at the
end) with local commits that are never pushed; those commits stay as
unreferenced objects in the checkout's object store until git prunes them:

    python scripts/split_legs_coverage.py --tree ../rulespec-us \\
        --plan '{"us-co": 3, "us": 3}'

scripts/test_split_legs.py imports the same functions for synthetic trees.
"""
from __future__ import annotations

import argparse
from collections import Counter
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import tempfile

import yaml

ROOT = Path(__file__).resolve().parents[1]
WORKFLOW = ROOT / '.github/workflows/validate-rulespec.yml'
REGION = re.compile(r'(?m)^[ ]*# split-legs-start\n(?:.*\n)*?[ ]*# split-legs-end\n')


def strip_split_legs(text: str) -> str:
    """The workflow without its split-legs blocks (what main holds)."""
    return REGION.sub('', text)


def steps(text: str) -> dict:
    document = yaml.safe_load(text)
    validate = document['jobs']['validate']['steps']
    return {
        'compute': next(s for s in document['jobs']['shards']['steps'] if s.get('id') == 'compute'),
        'resolve': next(s for s in validate if s.get('id') == 'resolve_roots'),
        'targets': next(s for s in validate if s.get('id') == 'validation_targets'),
        'closure': next(s for s in validate if s.get('name') == 'Validate the change closure first'),
        'document': document,
    }


def program(text: str | None = None) -> str:
    return steps(text or WORKFLOW.read_text())['compute']['env']['SPLIT_LEGS_PROGRAM']


def git(root: Path, *args: str) -> str:
    return subprocess.run(['git', *args], cwd=root, check=True, capture_output=True,
                          text=True).stdout.strip()


def shell_source(source: str) -> str:
    """Bash 3 compatibility of the selection harness (the workflow runs Bash 5)."""
    sys.path.insert(0, str(ROOT / 'scripts'))
    import test_validate_rulespec_workflow as harness
    return harness.selector_shell_source(source)


def run_legs(root: Path, *, event: str, base: str, head: str, split_legs: str | None = None,
             changed_legs: str | None = None, import_aware: str | None = None,
             leg_start_order: str | None = None, compute_env: dict | None = None,
             workflow_text: str | None = None, legs: set | None = None,
             stub_changed_legs: str | None = None) -> dict:
    """Run the compute step, then root resolution and target selection per leg.

    Returns the compute outputs with `matrix`, per-leg `targets` (mode, files,
    tests), per-leg `resolve` outputs and `raw` output bytes; or, when the
    compute step fails, `returncode` and `stderr` only. `legs` limits the legs
    whose targets are selected (all by default).
    """
    text = workflow_text if workflow_text is not None else WORKFLOW.read_text()
    found = steps(text)
    compute, resolve, targets = found['compute'], found['resolve'], found['targets']
    with tempfile.TemporaryDirectory(prefix='split-legs-run-') as directory:
        runner_temp = Path(directory)
        env = {
            **os.environ,
            'LC_ALL': 'C',
            'GITHUB_SHA': head,
            'RUNNER_TEMP': str(runner_temp),
            'GITHUB_ENV': str(runner_temp / 'env'),
            'VALIDATE_ROOTS_INPUT': 'auto',
            'GUARD_PROGRAMS_ROOT': 'false',
            'EVENT_NAME': event,
            'PR_BASE_SHA': base,
            'HEAD_SHA': head,
            'DEPENDENCY_PINS_CHANGED': 'false',
            'REPOSITORY': 'TheAxiomFoundation/rulespec-us',
            'PR_HEAD_REPOSITORY': 'TheAxiomFoundation/rulespec-us',
            'DEFAULT_BRANCH': 'main',
            'PR_BASE_REF': 'main',
        }
        for name in ('SPLIT_LEGS', 'SPLIT_LEGS_PROGRAM', 'SPLIT_LEGS_PLAN', 'IMPORT_AWARE_SELECTION',
                     'LEG_START_ORDER', 'CHANGED_LEGS_ON_PULL_REQUEST', 'CALLER_INPUTS_CHANGED'):
            env.pop(name, None)
        if split_legs is not None:
            env['SPLIT_LEGS'] = split_legs
        if 'SPLIT_LEGS_PROGRAM' in compute.get('env', {}):
            env['SPLIT_LEGS_PROGRAM'] = compute['env']['SPLIT_LEGS_PROGRAM']
        if import_aware is not None:
            env['IMPORT_AWARE_SELECTION'] = import_aware
        if leg_start_order is not None:
            env['LEG_START_ORDER'] = leg_start_order
        if changed_legs is not None:
            env['CHANGED_LEGS_ON_PULL_REQUEST'] = changed_legs
        env.update(compute_env or {})
        raw = {}

        def run(source: str, name: str, extra: dict | None = None):
            output = runner_temp / f'{name}-output'
            output.write_bytes(b'')
            result = subprocess.run(
                ['bash', '-c', shell_source(source)], cwd=root,
                env={**env, **(extra or {}), 'GITHUB_OUTPUT': str(output)},
                capture_output=True, text=True, errors='surrogateescape', timeout=600,
            )
            raw[name] = output.read_bytes()
            outputs = dict(line.split('=', 1) for line in output.read_text().splitlines() if '=' in line)
            return result, outputs

        compute_run = compute['run']
        if stub_changed_legs is not None:
            compute_run, replaced = re.subn(
                r'^# changed-legs-program-start\n.*?^# changed-legs-program-end$',
                'print(' + json.dumps(stub_changed_legs) + ')',
                compute_run, flags=re.M | re.S,
            )
            assert replaced == 1, replaced
        result, outputs = run(compute_run, 'compute')
        if result.returncode != 0:
            return {'returncode': result.returncode, 'stderr': result.stderr}
        matrix = json.loads(outputs['matrix'])
        revalidate = outputs.get('revalidate-shards', '[]')
        source = (targets['run']
                  .replace('${{ github.event_name }}', event)
                  .replace('${{ github.event.pull_request.base.sha }}', base))
        assert '${{' not in source
        per_leg, resolved = {}, {}
        for leg in matrix:
            if legs is not None and leg not in legs:
                continue
            extra = {'SHARD': leg, 'VALIDATE_ROOTS_INPUT': outputs['caller-validation-roots']}
            if 'split-legs' in outputs:
                extra['SPLIT_LEGS_PLAN'] = outputs['split-legs']
            step, roots = run(resolve['run'], f'resolve-{leg}', extra)
            assert step.returncode == 0, f'resolve {leg}: {step.stdout}{step.stderr}'
            resolved[leg] = roots
            extra = {
                'PROGRAM_SPEC_ROOT_RE': targets['env']['PROGRAM_SPEC_ROOT_RE'],
                'VALIDATE_ROOTS': roots['roots'],
                'VALIDATE_ROOTS_INPUT': outputs['caller-roots-mode'],
                'VALIDATION_SHARD': leg,
                'REVALIDATE_SHARDS': revalidate,
                'FULL_TARGETS': outputs.get('full-targets', 'false'),
                'DRIFT_TARGETS_VALID': outputs.get('drift-targets-valid', 'false'),
            }
            for key, name in (('SPLIT_LEGS_JURISDICTION', 'split-jurisdiction'),
                              ('SPLIT_LEGS_CHUNK', 'split-chunk'),
                              ('SPLIT_LEGS_CHUNKS', 'split-chunks')):
                if name in roots:
                    extra[key] = roots[name]
            step, selected = run(source, f'targets-{leg}', extra)
            assert step.returncode == 0, f'targets {leg}: {step.stdout}{step.stderr}'
            files = (runner_temp / 'rulespec-files.txt').read_bytes()
            tests = (runner_temp / 'rulespec-test-files.txt').read_bytes()
            raw[f'targets-{leg}/files'], raw[f'targets-{leg}/tests'] = files, tests
            per_leg[leg] = (selected['mode'], files.decode('utf-8', 'surrogateescape').splitlines(),
                            tests.decode('utf-8', 'surrogateescape').splitlines())
        return {**outputs, 'returncode': 0, 'stderr': result.stderr, 'matrix': matrix,
                'targets': per_leg, 'resolve': resolved, 'raw': raw}


def partition_problems(unsplit, shares: dict) -> list[str]:
    """What is wrong with `shares` (chunk -> entries) as a partition of `unsplit`."""
    counts = Counter(entry for share in shares.values() for entry in share)
    problems = [f'in {count} chunks: {entry}' for entry, count in sorted(counts.items()) if count > 1]
    problems += [f'in no chunk: {entry}' for entry in sorted(set(unsplit) - set(counts))]
    problems += [f'not in the unsplit leg: {entry}' for entry in sorted(set(counts) - set(unsplit))]
    return problems


def module_of(path: str) -> str:
    return re.sub(r'\.test\.(ya?ml)$', r'.\1', path)


def pairing_problems(files: dict, tests: dict) -> list[str]:
    """A companion test must fall to the chunk of its module, when both are selected."""
    owner = {path: chunk for chunk, share in files.items() for path in share}
    return [f'test {test} in chunk {chunk}, module in chunk {owner[module_of(test)]}'
            for chunk, share in tests.items() for test in share
            if module_of(test) in owner and owner[module_of(test)] != chunk]


def expanded(matrix, plan: dict) -> list[str]:
    """The legs of `matrix`, each followed by its chunk legs."""
    legs = []
    for leg in matrix:
        legs += [leg, *(f'{leg}.{chunk}' for chunk in range(2, plan.get(leg, 1) + 1))]
    return legs


def chunk_legs(plan: dict, jurisdiction: str) -> dict:
    return {1: jurisdiction, **{chunk: f'{jurisdiction}.{chunk}' for chunk in range(2, plan[jurisdiction] + 1)}}


def coverage_problems(unsplit: dict, split: dict, plan: dict) -> list[str]:
    """Compare per-jurisdiction targets of an unsplit run and a split run."""
    problems = []
    for jurisdiction in plan:
        legs = chunk_legs(plan, jurisdiction)
        if jurisdiction not in unsplit['targets']:
            if any(leg in split['targets'] for leg in legs.values()):
                problems.append(f'{jurisdiction}: chunk legs run but the unsplit leg does not')
            continue
        missing = [leg for leg in legs.values() if leg not in split['targets']]
        if missing:
            problems.append(f'{jurisdiction}: chunk legs missing from the split run: {missing}')
            continue
        mode, files, tests = unsplit['targets'][jurisdiction]
        modes = {split['targets'][leg][0] for leg in legs.values()}
        if modes != {mode}:
            problems.append(f'{jurisdiction}: chunk modes {sorted(modes)} differ from {mode}')
        file_shares = {chunk: split['targets'][leg][1] for chunk, leg in legs.items()}
        test_shares = {chunk: split['targets'][leg][2] for chunk, leg in legs.items()}
        problems += [f'{jurisdiction} files: {p}' for p in partition_problems(files, file_shares)]
        problems += [f'{jurisdiction} tests: {p}' for p in partition_problems(tests, test_shares)]
        problems += [f'{jurisdiction}: {p}' for p in pairing_problems(file_shares, test_shares)]
    # The same legs (leg-start-order may reorder them; the order is checked
    # by the Expansion tests and by prove()'s full-push check).
    if ('matrix' in unsplit and 'matrix' in split
            and sorted(split['matrix']) != sorted(expanded(unsplit['matrix'], plan))):
        problems.append(f'the split matrix {split["matrix"]} is not the unsplit matrix with its chunk legs')
    for leg, value in split['targets'].items():
        jurisdiction, _, chunk = leg.partition('.')
        if chunk and (jurisdiction not in plan or leg not in chunk_legs(plan, jurisdiction).values()):
            problems.append(f'{leg}: a chunk leg outside the plan')
        if jurisdiction not in plan and value != unsplit['targets'].get(leg):
            problems.append(f'{leg}: an unplanned leg selects other targets than without the plan')
    return problems


def run_closure(root: Path, *, base: str, head: str, jurisdiction: str, chunk=None, chunks=None,
                workflow_text: str | None = None) -> list[str]:
    """Run "Validate the change closure first" with a recording validator.

    Returns the repository paths that the step validates early (Bash 4+).
    """
    step = steps(workflow_text or WORKFLOW.read_text())['closure']
    with tempfile.TemporaryDirectory(prefix='split-legs-closure-') as directory:
        temp = Path(directory)
        (temp / 'retired-schema-skip.txt').write_text('')
        supervisor = temp / 'supervisor'
        supervisor.write_text('#!/bin/bash\nwhile [ "$1" != "--" ]; do shift; done; shift; shift; shift\n'
                              'for f in "$@"; do case "$f" in --*) break;; esac; echo "File: $f"; done\n')
        supervisor.chmod(0o755)
        run = (step['run']
               .replace('python -I /opt/axiom-dependency-integrity/check.py verify\n', ':\n')
               .replace('/opt/axiom-verification/axiom-encode-signing-supervisor', str(supervisor))
               .replace('${{ inputs.python-version }}', '3.13')
               .replace('python -I -', sys.executable + ' -I -'))
        assert '${{' not in run
        env = {**os.environ, 'RUNNER_TEMP': str(temp), 'GITHUB_WORKSPACE': str(root),
               'CLOSURE_ROOTS': jurisdiction, 'CLOSURE_ROOTS_MODE': 'auto',
               'CLOSURE_BASE_SHA': base, 'CLOSURE_HEAD_SHA': head, 'VALIDATION_WORKERS': '3',
               'AXIOM_COMPOSE_REF': '', 'AXIOM_DEPENDENCY_ROOT': str(temp),
               'SPLIT_LEGS_PROGRAM': program(workflow_text)}
        for key in ('SPLIT_LEGS_CHUNK', 'SPLIT_LEGS_CHUNKS'):
            env.pop(key, None)
        if chunk is not None:
            env['SPLIT_LEGS_CHUNK'], env['SPLIT_LEGS_CHUNKS'] = str(chunk), str(chunks)
        result = subprocess.run(['bash', '-c', run], cwd=root, env=env, capture_output=True, text=True)
        assert result.returncode == 0, result.stdout + result.stderr
        prefix = f'File: {root}/'
        return sorted(line[len(prefix):] for line in result.stdout.splitlines() if line.startswith(prefix))


def companion_runs(tests: list[str], workers: str) -> list[str]:
    """Every test file that "Execute RuleSpec companion tests" runs (Bash 4+)."""
    sys.path.insert(0, str(ROOT / 'scripts'))
    import test_companion_test_chunks as companion
    if not tests:
        return []
    process, invocations = companion.run_step(tests, workers=workers)
    assert process.returncode == 0, process.stdout + process.stderr
    return companion.executed(invocations)


def bash_major() -> int:
    return int(subprocess.run(['bash', '-c', 'printf %s "${BASH_VERSINFO[0]}"'],
                              capture_output=True, text=True, check=True).stdout)


def touch_modules(root: Path, jurisdictions, every: int) -> None:
    """A changed-mode diff: edit every n-th module, add one module, remove one."""
    for jurisdiction in jurisdictions:
        modules = sorted(path for path in (root / jurisdiction).rglob('*.yaml')
                         if not path.name.endswith('.test.yaml')
                         and path.relative_to(root / jurisdiction).parts[0]
                         in ('statutes', 'regulations', 'policies', 'legislation'))
        for path in modules[::every]:
            with path.open('a', encoding='utf-8') as handle:
                handle.write('# split-legs coverage edit\n')
        if len(modules) < 2:
            raise SystemExit(f'{jurisdiction}: needs two modules for the changed-mode proof')
        removed = modules[1]
        removed.unlink()
        test = removed.with_name(removed.name[:-len('.yaml')] + '.test.yaml')
        if test.exists():
            test.unlink()
        added = modules[0].with_name('split_legs_coverage_added.yaml')
        added.write_text('format: rulespec/v1\nrules: []\n')
        added.with_name('split_legs_coverage_added.test.yaml').write_text('tests: []\n')


def prove(tree: Path, plan: dict, every: int) -> list[str]:
    report, problems = [], []
    text = WORKFLOW.read_text()
    split_value = json.dumps(plan)
    planned = set(plan)
    names = {leg for jurisdiction in plan for leg in chunk_legs(plan, jurisdiction).values()}
    with tempfile.TemporaryDirectory(prefix='split-legs-proof-') as directory:
        work = Path(directory) / 'tree'
        # A detached worktree: commits stay local and the tree is not touched.
        git(tree, 'worktree', 'add', '--detach', '-q', str(work), 'HEAD')
        try:
            base = git(work, 'rev-parse', 'HEAD')
            plain = run_legs(work, event='push', base=base, head=base, legs=set())
            # A control: one leg outside the plan, whose targets must not change.
            control = next((leg for leg in plain['matrix'] if leg not in plan), None)
            if control:
                planned, names = planned | {control}, names | {control}
            # Full-push mode: every target of the jurisdiction.
            unsplit = run_legs(work, event='push', base=base, head=base, legs=planned)
            split = run_legs(work, event='push', base=base, head=base, split_legs=split_value,
                             legs=names)
            problems += [f'full-push: {p}' for p in coverage_problems(unsplit, split, plan)]
            report.append(f'full-push: matrix {len(plain["matrix"])} legs unsplit, '
                          f'{len(split["matrix"])} split; first {split["first"]}')
            for jurisdiction in plan:
                mode, files, tests = unsplit['targets'][jurisdiction]
                sizes = [len(split['targets'][leg][1]) for leg in chunk_legs(plan, jurisdiction).values()]
                report.append(f'full-push {jurisdiction}: {len(files)} modules, {len(tests)} tests; '
                              f'chunks hold {sizes} modules')
                for share_leg in chunk_legs(plan, jurisdiction).values():
                    share_tests = split['targets'][share_leg][2]
                    executed = companion_runs(share_tests, '4')
                    if executed != sorted(share_tests):
                        problems.append(f'companion workers in {share_leg} ran other files than its share')
            # In order: each leg followed by its chunk legs (coverage_problems
            # compares the legs without their order).
            if split['matrix'] != expanded(plain['matrix'], plan):
                problems.append('full-push: the split matrix is not the unsplit matrix with chunk legs, in order')
            # Changed mode: a local commit that edits, adds and removes modules.
            touch_modules(work, plan, every)
            git(work, 'add', '-A')
            git(work, '-c', 'user.email=proof@example.com', '-c', 'user.name=proof',
                '-c', 'commit.gpgsign=false', 'commit', '-qm', 'split-legs coverage change')
            head = git(work, 'rev-parse', 'HEAD')
            for label, extra in (('changed', {}), ('changed-legs', {'changed_legs': 'true'})):
                unsplit = run_legs(work, event='pull_request', base=base, head=head, legs=planned, **extra)
                split = run_legs(work, event='pull_request', base=base, head=head,
                                 split_legs=split_value, legs=names, **extra)
                problems += [f'{label}: {p}' for p in coverage_problems(unsplit, split, plan)]
                if split['matrix'] != expanded(unsplit['matrix'], plan):
                    problems.append(f'{label}: the split matrix is not the unsplit matrix with chunk legs, in order')
                keys = split.get('audit-partition-keys')
                report.append(f'{label}: matrix {split["matrix"]}; audit keys '
                              f'{len(json.loads(keys)) if keys else "= matrix"}')
                for jurisdiction in plan:
                    mode, files, tests = unsplit['targets'][jurisdiction]
                    report.append(f'{label} {jurisdiction}: mode {mode}, {len(files)} modules, {len(tests)} tests')
            # The change closure: the early step's modules, dealt the same way.
            for jurisdiction in plan:
                whole = run_closure(work, base=base, head=head, jurisdiction=jurisdiction)
                shares = {chunk: run_closure(work, base=base, head=head, jurisdiction=jurisdiction,
                                             chunk=chunk, chunks=plan[jurisdiction])
                          for chunk in range(1, plan[jurisdiction] + 1)}
                problems += [f'closure {jurisdiction}: {p}' for p in partition_problems(whole, shares)]
                report.append(f'closure {jurisdiction}: {len(whole)} modules; chunks hold '
                              f'{[len(share) for share in shares.values()]}')
        finally:
            git(tree, 'worktree', 'remove', '--force', str(work))
    print('\n'.join(report))
    return problems


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--tree', type=Path, required=True, help='a rulespec checkout (validate-roots auto)')
    parser.add_argument('--plan', required=True, help='a split-legs value, e.g. {"us-co": 3}')
    parser.add_argument('--every', type=int, default=97, help='changed mode edits every n-th module')
    arguments = parser.parse_args()
    if bash_major() < 4:
        print('split-legs coverage needs Bash 4 or later (the workflow runs Bash 5)', file=sys.stderr)
        return 2
    problems = prove(arguments.tree.resolve(), json.loads(arguments.plan), arguments.every)
    if problems:
        print('COVERAGE FAILED:\n' + '\n'.join(problems[:50]), file=sys.stderr)
        return 1
    print('COVERAGE OK: the chunk legs select exactly the unsplit legs\' targets, each once')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())

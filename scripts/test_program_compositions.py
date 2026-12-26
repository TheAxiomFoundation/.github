"""A changed ProgramSpec brings the composition modules it owns into the run.

The encoder compiles a composition module through the ProgramSpec whose scope
reaches it. A pull request that changes only a file under programs/ named no
module, so its run validated none and the merge queue found the broken
composition later (axiom-encode#3176, rulespec-us#4444). The tests run the
workflow's "Select RuleSpec validation targets" step on real two-commit
repositories, and its "Validate RuleSpec YAML" step with a stand-in validator.
"""
import os
from pathlib import Path
import re
import shlex
import subprocess
import sys
import tempfile
import unittest

import yaml

sys.path.insert(0, str(Path(__file__).resolve().parent))
from test_validate_rulespec_workflow import selector_shell_source  # noqa: E402

WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/validate-rulespec.yml'
STEPS = {step.get('name'): step for step in yaml.safe_load(WORKFLOW.read_text())['jobs']['validate']['steps']}
SELECT = STEPS['Select RuleSpec validation targets']
VALIDATE = STEPS['Validate RuleSpec YAML']


def module(*imports, kind=None):
    document = {'format': 'rulespec/v1', 'imports': list(imports), 'rules': []}
    if kind:
        document['module'] = {'kind': kind}
    return yaml.safe_dump(document, sort_keys=False)


def program(name, **scope):
    return yaml.safe_dump({'program': name, 'scope': scope}, sort_keys=False)


def program_with_label(label):
    return yaml.safe_dump({'program': 'us-ny/snap', 'scope': {label: ['us-ny:policies/benefit']}})


NY, CA, CO = 'us-ny/policies/benefit.yaml', 'us-ca/policies/benefit.yaml', 'us-co/policies/benefit.yaml'
NY_SPEC, CA_SPEC, CO_SPEC = (f'programs/us-{state}/snap/fy-2026.yaml' for state in ('ny', 'ca', 'co'))
TAX_SPEC = 'programs/us-ny/tax/fy-2026.yaml'
LEGS = ('us', 'us-ca', 'us-co', 'us-ny')
FILES = {
    'us/regulations/rate.yaml': module(),
    'us/regulations/bridge.yaml': module('us:regulations/rate#rate', 'us-ca:policies/benefit.yaml#benefit'),
    'us-ny/regulations/rate.yaml': module(),
    'us-ny/regulations/extra.yaml': module(),
    NY: module('us-ny:regulations/rate#rate', kind='composition'),
    NY.replace('.yaml', '.test.yaml'): 'tests: []\n',
    CA: module('us:regulations/rate#rate', kind='composition'),
    CO: module('us:regulations/rate#rate', kind='composition'),
    # The composition is an entry of the scope itself, relative to the state.
    NY_SPEC: program('us-ny/snap', federal=['regulations/rate'], state=['policies/benefit']),
    # It is reached through an import of a scoped federal module.
    CA_SPEC: program('us-ca/snap', federal=['regulations/bridge']),
    # It is named with its jurisdiction and with its suffix.
    CO_SPEC: program('us-co/snap', other=['us-co:policies/benefit.yaml']),
    # It owns no composition module.
    TAX_SPEC: program('us-ny/tax', state=['regulations/rate']),
}


class Repository:
    """Two commits, and the two steps of one validation leg on the second."""

    def __init__(self, changes, base=FILES):
        self.directory = tempfile.TemporaryDirectory(prefix='program-compositions-')
        self.root = Path(self.directory.name) / 'rulespec-us'
        self.temp = Path(self.directory.name) / 'runner-temp'
        self.root.mkdir()
        self.temp.mkdir()
        self.git('init', '-q', '-b', 'main')
        self.base = self.commit(base)
        self.head = self.commit(changes)

    def __enter__(self):
        return self

    def __exit__(self, *error):
        self.directory.cleanup()

    def git(self, *args):
        return subprocess.run(
            ['git', '-c', 'user.email=workflow-test@example.com', '-c', 'user.name=Workflow Test',
             '-c', 'commit.gpgsign=false', *args],
            cwd=self.root, check=True, capture_output=True, text=True,
        ).stdout.strip()

    def commit(self, files):
        for path, content in files.items():
            if content is None:
                (self.root / path).unlink()
            else:
                (self.root / path).parent.mkdir(parents=True, exist_ok=True)
                (self.root / path).write_bytes(content if isinstance(content, bytes) else content.encode())
        self.git('add', '-A')
        self.git('commit', '-q', '--allow-empty', '-m', 'commit')
        return self.git('rev-parse', 'HEAD')

    def run(self, source, env):
        return subprocess.run(
            ['bash', '-c', selector_shell_source(source)], cwd=self.root, capture_output=True, text=True,
            env={**os.environ, 'RUNNER_TEMP': str(self.temp), 'GITHUB_WORKSPACE': str(self.root),
                 'PATH': str(Path(sys.executable).parent) + os.pathsep + os.environ['PATH'], **env},
        )

    def select(self, legs=LEGS, event='pull_request', python=None, roots_input='auto'):
        """The mode, the modules, the companion tests and the log of the selection."""
        source = SELECT['run'].replace('${{ github.event_name }}', event)
        source = source.replace('${{ github.event.pull_request.base.sha }}', self.base)
        assert '${{' not in source
        if python:
            source = source.replace('if python -I - "$program_compositions"', f'if {python} "$program_compositions"')
        result = self.run(source, {
            'GITHUB_SHA': self.head, 'GITHUB_ENV': str(self.temp / 'env'), 'GITHUB_OUTPUT': str(self.temp / 'output'),
            'PROGRAM_SPEC_ROOT_RE': SELECT['env']['PROGRAM_SPEC_ROOT_RE'],
            'VALIDATE_ROOTS': ' '.join(legs), 'VALIDATE_ROOTS_INPUT': roots_input, 'DEPENDENCY_PINS_CHANGED': 'false',
        })
        assert result.returncode == 0, result.stdout + result.stderr
        mode = re.search(r'(?m)^mode=(.*)$', (self.temp / 'output').read_text())[1]
        lists = [(self.temp / name).read_text().split() for name in ('rulespec-files.txt', 'rulespec-test-files.txt')]
        return mode, *map(sorted, lists), result.stdout

    def validate(self):
        """The validation step, with a stand-in for the validator and its engine.

        Like the encoder, it composes a composition module through the
        programs/ file that names it, and fails when that program holds the
        rule `two-years`, which the stand-in engine cannot compile.
        """
        (self.temp / 'retired-schema-skip.txt').write_text('')
        stand_in = self.temp / 'supervisor'
        stand_in.write_text(f'#!{sys.executable}\n' + '''
import pathlib, sys
status = 0
for name in sys.argv[sys.argv.index('validate') + 1:sys.argv.index('--skip-reviewers')]:
    path = pathlib.Path(name)
    print('File:', name)
    if 'kind: composition' in path.read_text():
        state = path.parts[-3]
        for spec in pathlib.Path('programs', state).rglob('*.yaml'):
            if 'two-years' in spec.read_text():
                print(f'rules engine compile failed: {spec}')
                status = 1
sys.exit(status)
''')
        stand_in.chmod(0o755)
        source = VALIDATE['run'].replace('python -I /opt/axiom-dependency-integrity/check.py verify\n', ':\n')
        source = source.replace('/opt/axiom-verification/axiom-encode-signing-supervisor', shlex.quote(str(stand_in)))
        source = source.replace('${{ inputs.python-version }}', '3.13')
        assert '${{' not in source
        return self.run(source, {
            'RULESPEC_FILE_LIST': str(self.temp / 'rulespec-files.txt'), 'VALIDATION_WORKERS': '1',
            'AXIOM_COMPOSE_REF': '', 'AXIOM_DEPENDENCY_ROOT': str(self.temp),
        })


def selected(changes, legs=LEGS, base=FILES):
    with Repository(changes, base) as repository:
        mode, modules, _, log = repository.select(legs)
        assert mode == 'changed', (mode, log)
        return modules


class ChangedProgram(unittest.TestCase):
    def test_known_bad_a_program_change_that_breaks_its_composition_is_red(self):
        broken = program('us-ny/snap', state=['policies/benefit', 'regulations/two-years'])
        with Repository({NY_SPEC: broken}) as repository:
            mode, modules, companions, _ = repository.select()
            self.assertEqual((mode, modules), ('changed', [NY]))
            self.assertEqual(companions, [NY.replace('.yaml', '.test.yaml')])
            result = repository.validate()
            self.assertEqual(result.returncode, 1, result.stdout + result.stderr)
            self.assertIn(f'rules engine compile failed: {NY_SPEC}', result.stdout)

    def test_a_program_change_that_its_composition_survives_is_green(self):
        with Repository({NY_SPEC: FILES[NY_SPEC] + '# edited\n'}) as repository:
            repository.select()
            result = repository.validate()
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn(f'File: {repository.root / NY}', result.stdout)

    def test_the_composition_is_found_through_each_form_of_scope(self):
        for spec, expected in ((NY_SPEC, NY), (CA_SPEC, CA), (CO_SPEC, CO)):
            with self.subTest(spec=spec):
                self.assertEqual(selected({spec: FILES[spec] + '# edited\n'}), [expected])

    def test_only_compositions_join_and_the_log_names_them(self):
        # The scope also reaches us/regulations/rate.yaml and us-ny/regulations/rate.yaml.
        with Repository({NY_SPEC: FILES[NY_SPEC] + '# edited\n'}) as repository:
            _, modules, _, log = repository.select()
        self.assertEqual(modules, [NY])
        self.assertIn(f'before or after the change: 1\n- {NY}\n', log)

    def test_a_program_that_owns_no_composition_adds_nothing(self):
        self.assertEqual(selected({TAX_SPEC: FILES[TAX_SPEC] + '# edited\n'}), [])

    def test_several_programs_add_the_compositions_of_each(self):
        changes = {spec: FILES[spec] + '# edited\n' for spec in (NY_SPEC, CO_SPEC, TAX_SPEC)}
        self.assertEqual(selected(changes), [CO, NY])

    def test_each_leg_takes_only_its_own_modules(self):
        change = {NY_SPEC: FILES[NY_SPEC] + '# edited\n', CA_SPEC: FILES[CA_SPEC] + '# edited\n'}
        self.assertEqual({leg: selected(change, (leg,)) for leg in LEGS},
                         {'us': [], 'us-ca': [CA], 'us-co': [], 'us-ny': [NY]})
        with Repository(change) as repository:
            self.assertEqual(repository.select(('us-ny',), roots_input='explicit')[:2], ('changed', [NY]))


class OldAndNewContent(unittest.TestCase):
    def test_a_deleted_program_selects_what_it_owned(self):
        self.assertEqual(selected({NY_SPEC: None}), [NY])

    def test_a_renamed_program_selects_what_it_owns(self):
        self.assertEqual(selected({NY_SPEC: None, NY_SPEC.replace('2026', '2027'): FILES[NY_SPEC]}), [NY])

    def test_a_program_that_drops_the_composition_still_selects_it(self):
        self.assertEqual(selected({NY_SPEC: program('us-ny/snap', state=['regulations/rate'])}), [NY])

    def test_a_program_that_gains_a_composition_selects_it(self):
        # The composition then has two owners, which the validator refuses.
        self.assertEqual(selected({TAX_SPEC: program('us-ny/tax', state=['policies/benefit'])}), [NY])
        self.assertEqual(selected({'programs/us/new.yaml': program('us/new', state=['regulations/bridge'])}), [CA])

    def test_each_side_is_read_with_its_own_modules(self):
        # The program and the module that led to the composition go together.
        self.assertEqual(
            selected({CA_SPEC: None, 'us/regulations/bridge.yaml': None}), [CA])
        self.assertEqual(
            selected({CA_SPEC: FILES[CA_SPEC], 'us/regulations/bridge.yaml': FILES['us/regulations/bridge.yaml']},
                     base={**{path: text for path, text in FILES.items() if 'bridge' not in path}, CA_SPEC: 'x: 1\n'}),
            [CA, 'us/regulations/bridge.yaml'])

    def test_a_composition_deleted_with_its_program_is_no_target(self):
        self.assertEqual(selected({NY_SPEC: None, NY: None, NY.replace('.yaml', '.test.yaml'): None}), [])


class SameRuleAsTheEncoder(unittest.TestCase):
    def test_what_reaches_nothing_in_the_encoder_reaches_nothing_here(self):
        specs = {
            'excluded': program('us-ny/snap', exclude=['policies/benefit'], include=['policies/benefit'],
                                jurisdictions=['us-ny:policies/benefit']),
            'a-repeated-key': FILES[NY_SPEC] + 'program: us-ny/snap\n',
            'broken-yaml': 'program: [\n',
            'not-utf-8': b'program: us-ny/snap\nscope:\n  us-ny: [policies/benefit]\nx: \xff\n',
            'no-program': yaml.safe_dump({'scope': {'us-ny': ['policies/benefit']}}),
            'a-scope-that-is-a-list': yaml.safe_dump({'program': 'us-ny/snap', 'scope': ['us-ny:policies/benefit']}),
            'a-list': '- us-ny:policies/benefit\n',
            'empty': '',
            'another-content-root': program('us-ny/snap', state=['manual/benefit', '../us-ny/policies/benefit']),
            'a-label-that-is-not-text': program_with_label(5),
            'an-unknown-module': program('us-ny/snap', state=['policies/missing', 7]),
        }
        files = {**FILES, 'us-ny/manual/benefit.yaml': module('us-ny:policies/benefit')}
        with Repository({f'programs/us-ny/{name}.yaml': content for name, content in specs.items()}, files) as repository:
            mode, modules, _, log = repository.select()
        self.assertEqual((mode, modules), ('changed', []), log)
        self.assertIn('Changed ProgramSpecs: 11. ', log)

    def test_only_yaml_files_of_the_top_programs_folder_own_modules(self):
        for path in ('programs/us-ny/snap/more.yml', 'us-ny/programs/more.yaml', 'tools/programs/more.yaml'):
            with self.subTest(path):
                self.assertEqual(selected({path: FILES[NY_SPEC]}), [])

    def test_a_module_name_is_read_as_the_encoder_reads_it(self):
        # The functions of the inline program, without its last part, which runs them.
        text = SELECT['run'].split('# program-compositions-start\n')[1].split('\noutput, base, head, *programs = ')[0]
        functions = {}
        exec(compile(text, 'program-compositions', 'exec'), functions)
        for name, path in {
            'us-ny:policies/step': 'us-ny/policies/step.yaml', 'us-ny:policies/step.yaml#x': 'us-ny/policies/step.yaml',
            ' "us-ny:policies/./step#x y" ': 'us-ny/policies/step.yaml', 'us-ny:policies/step.yml': 'us-ny/policies/step.yml.yaml',
            'us-ny:policies': 'us-ny/policies.yaml', 'us-ny:policies/step/..': None, 'us-ny:policies/step/': None,
            'us-ny: policies/step': None, 'us-ny:/policies/step': None, 'us-ny:policies//step': None,
            'us-ny:policies/x/../step': None, 'us-ny:policies/step#a#b': None, 'US-NY:policies/step': None,
            'us-ny:manual/step': None, 'policies/step': None, '': None,
        }.items():
            with self.subTest(name):
                self.assertEqual(functions['module_path'](name), path)

    def test_imports_that_form_a_circle_end(self):
        files = {**FILES, 'us/regulations/rate.yaml': module('us:regulations/bridge')}
        self.assertEqual(selected({CA_SPEC: files[CA_SPEC] + '# edited\n'}, base=files), [CA])


class EverythingElseAsBefore(unittest.TestCase):
    def test_a_changed_module_selects_itself_and_no_composition(self):
        self.assertEqual(selected({'us-ny/regulations/rate.yaml': module() + '# edited\n'}),
                         ['us-ny/regulations/rate.yaml'])
        self.assertEqual(selected({NY: FILES[NY] + '# edited\n'}), [NY])

    def test_changed_modules_stay_beside_the_compositions(self):
        self.assertEqual(
            selected({NY_SPEC: FILES[NY_SPEC] + '# edited\n', 'us-ny/regulations/extra.yaml': module('us:regulations/rate')}),
            [NY, 'us-ny/regulations/extra.yaml'])

    def test_a_full_run_selects_every_module_once(self):
        with Repository({NY_SPEC: None}) as repository:
            mode, modules, _, _ = repository.select(event='merge_group')
        self.assertEqual(mode, 'full-push')
        self.assertEqual(modules, sorted(path for path in FILES
                                         if not path.startswith('programs/') and '.test.' not in path))

    def test_a_list_that_cannot_be_made_gives_the_full_selection(self):
        with Repository({TAX_SPEC: FILES[TAX_SPEC] + '# edited\n'}) as repository:
            mode, modules, _, log = repository.select(python='false')
        self.assertEqual(mode, 'full-selection-fallback')
        self.assertEqual(modules, sorted(path for path in FILES
                                         if not path.startswith('programs/') and '.test.' not in path))
        self.assertIn('::warning::The composition modules of the changed ProgramSpecs could not be read', log)

    def test_a_run_without_a_changed_program_does_not_make_the_list(self):
        with Repository({'README.md': 'edited\n'}) as repository:
            mode, modules, _, log = repository.select(python='false')
        self.assertEqual((mode, modules), ('changed', []))
        self.assertNotIn('::warning::', log)


if __name__ == '__main__':
    unittest.main()

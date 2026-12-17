"""The leg-start-order input reorders the validation matrix and nothing else."""
import json
import os
from pathlib import Path
import re
import subprocess
import unittest

import yaml

WORKFLOW = Path(__file__).resolve().parents[1] / '.github/workflows/validate-rulespec.yml'
DOCUMENT = yaml.safe_load(WORKFLOW.read_text())
COMPUTE = next(
    step for step in DOCUMENT['jobs']['shards']['steps']
    if step.get('name') == 'Compute validation shards'
)
# The ordering program is the single-quoted Python after the marker comment.
MATCH = re.search(
    r"matrix=\$\(printf '%s\\n' \"\$\{shards\[@\]\}\" \| LEG_START_ORDER=\"\$\{LEG_START_ORDER:-\}\" python3 -I -c '\n(.*?)\n'\)",
    COMPUTE['run'],
    re.S,
)
SHARDS = ['us-ak', 'us-al', 'us-co', 'us-ms', 'us-wy', 'us']


def order(shards, value):
    return subprocess.run(
        ['python3', '-I', '-c', MATCH.group(1)],
        input=''.join(f'{shard}\n' for shard in shards),
        env={**os.environ, 'LEG_START_ORDER': value},
        capture_output=True,
        text=True,
    )


class LegStartOrderTests(unittest.TestCase):
    def test_the_program_is_found_and_the_step_reads_the_input(self):
        self.assertIsNotNone(MATCH)
        self.assertEqual(COMPUTE['env']['LEG_START_ORDER'], '${{ inputs.leg-start-order }}')
        declared = DOCUMENT[True]['workflow_call']['inputs']['leg-start-order']
        self.assertEqual(declared['default'], '')
        self.assertFalse(declared['required'])

    def test_empty_value_keeps_the_order(self):
        result = order(SHARDS, '')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), SHARDS)

    def test_named_legs_start_first_and_the_rest_keep_their_order(self):
        result = order(SHARDS, 'us us-co us-ms')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ['us', 'us-co', 'us-ms', 'us-ak', 'us-al', 'us-wy'])

    def test_the_set_of_legs_never_changes(self):
        for value in ('', 'us', 'us-zz us', 'us-wy us-ak us us-co us-ms us-al', 'us-zz'):
            result = order(SHARDS, value)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(sorted(json.loads(result.stdout)), sorted(SHARDS), value)

    def test_a_name_that_is_not_a_selected_shard_adds_no_leg(self):
        result = order(['us-ak'], 'us us-co')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ['us-ak'])

    def test_an_ignored_name_is_named_in_the_log_and_not_in_the_matrix(self):
        result = order(SHARDS, 'us-c0 us us-zz')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)[0], 'us')
        self.assertEqual(sorted(json.loads(result.stdout)), sorted(SHARDS))
        self.assertIn('not a selected shard, ignored: us-c0 us-zz', result.stderr)
        # Nothing is reported when every name is a selected shard.
        self.assertEqual(order(SHARDS, 'us us-co').stderr, '')

    def test_the_step_runs_with_the_variable_unset(self):
        # A harness runs the step under `set -u` without the input.
        self.assertNotIn('"$LEG_START_ORDER"', COMPUTE['run'])
        env = {k: v for k, v in os.environ.items() if k != 'LEG_START_ORDER'}
        result = subprocess.run(
            ['python3', '-I', '-c', MATCH.group(1)],
            input=''.join(f'{shard}\n' for shard in SHARDS),
            env=env, capture_output=True, text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), SHARDS)

    def test_the_legacy_single_leg_is_unchanged(self):
        result = order(['__all__'], 'us')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), ['__all__'])

    def test_a_repeated_name_is_refused(self):
        result = order(SHARDS, 'us us')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('must not repeat', result.stderr)

    def test_a_value_that_is_not_shard_names_is_refused(self):
        for value in ('us;rm', 'us,us-co', '$(id)', '"us"'):
            result = order(SHARDS, value)
            self.assertNotEqual(result.returncode, 0, value)

    def test_first_shard_and_the_audit_keys_do_not_follow_the_new_order(self):
        run = COMPUTE['run']
        # `first` is written from the unordered shell array, after the matrix.
        self.assertIn('echo "first=${shards[0]}"', run)
        self.assertNotIn('shards=(', run[run.index('LEG_START_ORDER="${LEG_START_ORDER:-}"'):])


if __name__ == '__main__':
    unittest.main()

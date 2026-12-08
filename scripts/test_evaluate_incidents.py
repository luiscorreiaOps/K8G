import copy
import importlib.util
import json
import pathlib
import unittest

spec = importlib.util.spec_from_file_location('evaluation', pathlib.Path(__file__).with_name('evaluate-incidents.py'))
evaluation = importlib.util.module_from_spec(spec)
spec.loader.exec_module(evaluation)

class EvaluationTests(unittest.TestCase):
    def setUp(self):
        self.data = json.loads(evaluation.DATA.read_text())

    def test_sixty_unique_balanced_cases(self):
        evaluation.validate_dataset(self.data)
        self.assertEqual(len(self.data['cases']), 60)
        self.assertEqual(len({c['category'] for c in self.data['cases']}), 12)

    def test_repeated_scenario_not_counted(self):
        data = copy.deepcopy(self.data)
        data['cases'][1]['evidence'] = data['cases'][0]['evidence']
        with self.assertRaises(AssertionError):
            evaluation.validate_dataset(data)

    def test_prompt_does_not_leak_answer_key(self):
        case = copy.deepcopy(self.data['cases'][0])
        case['assessment']['rationale'] = 'SECRET_ORACLE_MARKER'
        text = evaluation.prompt(case, 'assessment')
        self.assertNotIn('SECRET_ORACLE_MARKER', text)
        self.assertNotIn('"expected"', text)
        self.assertLess(text.index('\nA:'), text.index('\nB:'))

    def test_strict_scoring_and_denominator(self):
        self.assertTrue(evaluation.score(' A\n', 'A')['correct'])
        for answer in ('A B', 'A: explanation', '<think>A</think>', '', 'C'):
            self.assertFalse(evaluation.score(answer, 'A')['valid'])
        answer = {**evaluation.score('A', 'A'), 'wall_seconds': .1, 'error': None}
        invalid = {**evaluation.score('', 'B'), 'wall_seconds': 30, 'error': 'TimeoutError'}
        stats = evaluation.summarize([{'category':'test', 'assessment':answer, 'next_step':invalid}])
        self.assertEqual(stats['incidents'], 1)
        self.assertEqual(stats['requests'], 2)
        self.assertEqual(stats['both_correct'], 0)
        self.assertEqual(stats['request_errors'], 1)
        self.assertEqual(stats['invalid_responses'], 1)

if __name__ == '__main__':
    unittest.main()

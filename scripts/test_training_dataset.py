import contextlib
import hashlib
import importlib.util
import io
import json
import pathlib
import sys
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parents[1]
spec = importlib.util.spec_from_file_location('sft_lora', ROOT / 'training' / 'sft_lora.py')
sft_lora = importlib.util.module_from_spec(spec)
spec.loader.exec_module(sft_lora)

PACK = {'version': 'k8g-knowledge/1', 'sha256': 'a' * 64}
PACK_REF = 'k8g-knowledge/1+sha256:' + 'a' * 12


def example(answer='A', task='choose', user='Observed symptom class: pod.crash-loop'):
    return {'messages': [{'role': 'system', 'content': 'You choose.'}, {'role': 'user', 'content': user}, {'role': 'assistant', 'content': answer}],
            'metadata': {'schemaVersion': 'k8g.io/v1alpha1', 'id': hashlib.sha256(user.encode()).hexdigest(), 'task': task, 'source': 'synthetic', 'basis': 'knowledge-pack', 'rule': 'pod.crash-loop', 'labels': ['A', 'B'], 'expected': answer, 'knowledgePack': PACK_REF}}


def write_dataset(directory, train, validation):
    directory = pathlib.Path(directory)
    files = {}
    for name, rows in (('train.jsonl', train), ('validation.jsonl', validation)):
        raw = ''.join(json.dumps(r) + '\n' for r in rows).encode()
        (directory / name).write_bytes(raw)
        files[name] = {'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw), 'examples': len(rows)}
    manifest = {'schemaVersion': 'k8g.io/v1alpha1', 'kind': 'AIDatasetManifest', 'format': 'openai-chat-jsonl', 'knowledgePack': PACK, 'files': files}
    (directory / 'manifest.json').write_text(json.dumps(manifest))
    return manifest


class TrainingDatasetTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.dir = pathlib.Path(self.tmp.name)
        self.manifest = write_dataset(self.dir, [example('A', user='u1'), example('ABSTAIN', user='u2')], [example('B', user='u3')])

    def tearDown(self):
        self.tmp.cleanup()

    def test_valid_dataset_is_read_and_metadata_stripped(self):
        manifest = sft_lora.load_manifest(self.dir)
        train = sft_lora.read_examples(self.dir, manifest, 'train.jsonl')
        rows = sft_lora.to_prompt_completion(train)
        self.assertEqual(len(rows), 2)
        self.assertEqual([m['role'] for m in rows[0]['prompt']], ['system', 'user'])
        self.assertEqual(rows[1]['completion'], [{'role': 'assistant', 'content': 'ABSTAIN'}])
        self.assertNotIn('metadata', json.dumps(rows))

    def test_refuses_without_manifest(self):
        (self.dir / 'manifest.json').unlink()
        with self.assertRaises(sft_lora.DatasetError):
            sft_lora.load_manifest(self.dir)

    def test_tampered_file_is_rejected(self):
        with open(self.dir / 'train.jsonl', 'a') as f:
            f.write(json.dumps(example('B', user='injected')) + '\n')
        with self.assertRaises(sft_lora.DatasetError):
            sft_lora.read_examples(self.dir, self.manifest, 'train.jsonl')

    def test_malformed_examples_are_rejected(self):
        wrong_roles = example()
        wrong_roles['messages'][0]['role'] = 'user'
        other_pack = example()
        other_pack['metadata']['knowledgePack'] = 'k8g-knowledge/2+sha256:' + 'b' * 12
        mismatch = example('A')
        mismatch['metadata']['expected'] = 'B'
        extra = example()
        extra['notes'] = 'x'
        for bad in (wrong_roles, other_pack, mismatch, extra):
            with tempfile.TemporaryDirectory() as d:
                manifest = write_dataset(d, [bad], [])
                with self.assertRaises(sft_lora.DatasetError):
                    sft_lora.read_examples(d, manifest, 'train.jsonl')

    def test_wrongly_typed_examples_are_rejected_not_crashed(self):
        # Hash-valid lines of the wrong shape must raise DatasetError (exit
        # 2), never a TypeError or AttributeError traceback.
        for bad in ({'messages': 'x', 'metadata': {}},
                    {'messages': ['x', 'y', 'z'], 'metadata': {}},
                    {'messages': example()['messages'], 'metadata': 'x'},
                    {'messages': example()['messages'], 'metadata': []},
                    ['messages', 'metadata'],
                    'x',
                    None):
            with tempfile.TemporaryDirectory() as d:
                manifest = write_dataset(d, [bad], [])
                with self.assertRaises(sft_lora.DatasetError, msg=repr(bad)):
                    sft_lora.read_examples(d, manifest, 'train.jsonl')
                with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                    self.assertEqual(sft_lora.main(['--dataset', d, '--dry-run']), 2, repr(bad))

    def test_deeply_nested_line_is_rejected_not_crashed(self):
        raw = ('[' * 20000 + ']' * 20000 + '\n').encode()
        (self.dir / 'train.jsonl').write_bytes(raw)
        self.manifest['files']['train.jsonl'] = {'sha256': hashlib.sha256(raw).hexdigest(), 'bytes': len(raw), 'examples': 1}
        (self.dir / 'manifest.json').write_text(json.dumps(self.manifest))
        with self.assertRaises(sft_lora.DatasetError):
            sft_lora.read_examples(self.dir, self.manifest, 'train.jsonl')

    def test_wrongly_typed_manifests_are_rejected_not_crashed(self):
        variants = [[], 'x', 7, None]
        for key, value in (('knowledgePack', []), ('knowledgePack', 'k8g-knowledge/1'), ('knowledgePack', {'version': 1, 'sha256': 'a' * 64}),
                           ('knowledgePack', {'version': 'k8g-knowledge/1', 'sha256': ['a'] * 64}), ('files', []), ('files', 'x'),
                           ('files', {'train.jsonl': 'x', 'validation.jsonl': {}}),
                           ('files', {'train.jsonl': {'sha256': 'a' * 64, 'examples': '2'}, 'validation.jsonl': {'sha256': 'a' * 64, 'examples': 1}}),
                           ('files', {'train.jsonl': {'sha256': 'a' * 64, 'examples': True}, 'validation.jsonl': {'sha256': 'a' * 64, 'examples': 1}})):
            variants.append(dict(self.manifest, **{key: value}))
        for manifest in variants:
            (self.dir / 'manifest.json').write_text(json.dumps(manifest))
            with self.assertRaises(sft_lora.DatasetError, msg=repr(manifest)):
                sft_lora.load_manifest(self.dir)
            with contextlib.redirect_stderr(io.StringIO()), contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(sft_lora.main(['--dataset', str(self.dir), '--dry-run']), 2, repr(manifest))
        (self.dir / 'manifest.json').write_text('{"a": ' * 5000)
        with self.assertRaises(sft_lora.DatasetError):
            sft_lora.load_manifest(self.dir)

    def test_config_must_be_a_mapping(self):
        path = self.dir / 'config.json'
        for value in (['base_model'], 'base_model', 3):
            path.write_text(json.dumps(value))
            with self.assertRaises(sft_lora.DatasetError):
                sft_lora.load_config(path)

    def test_count_mismatch_is_rejected(self):
        self.manifest['files']['validation.jsonl']['examples'] = 5
        with self.assertRaises(sft_lora.DatasetError):
            sft_lora.read_examples(self.dir, self.manifest, 'validation.jsonl')

    def test_dry_run_needs_no_ml_packages_and_prints_no_content(self):
        out = io.StringIO()
        with contextlib.redirect_stdout(out):
            code = sft_lora.main(['--dataset', str(self.dir), '--dry-run'])
        self.assertEqual(code, 0)
        self.assertNotIn('torch', sys.modules)
        self.assertNotIn('u1', out.getvalue())
        self.assertEqual(json.loads(out.getvalue())['dataset']['train'], 2)

    def test_missing_manifest_exits_without_training(self):
        (self.dir / 'manifest.json').unlink()
        with contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(sft_lora.main(['--dataset', str(self.dir), '--output', str(self.dir / 'adapter')]), 2)
        self.assertFalse((self.dir / 'adapter').exists())

    def test_config_requires_base_model_and_known_keys(self):
        path = self.dir / 'config.json'
        path.write_text(json.dumps({'qlora': False}))
        with self.assertRaises(sft_lora.DatasetError):
            sft_lora.load_config(path)
        path.write_text(json.dumps({'base_model': 'm', 'learning_rat': 1}))
        with self.assertRaises(sft_lora.DatasetError):
            sft_lora.load_config(path)
        path.write_text(json.dumps({'base_model': 'm', 'lora_r': 8}))
        self.assertEqual(sft_lora.load_config(path)['lora_r'], 8)

    def test_example_config_keys_are_known(self):
        text = (ROOT / 'training' / 'config.example.yaml').read_text()
        keys = {line.split(':', 1)[0] for line in text.splitlines() if line and not line.startswith(('#', ' '))}
        self.assertTrue(keys)
        self.assertLessEqual(keys, set(sft_lora.DEFAULT_CONFIG))

    def test_repository_golden_example_passes_line_validation(self):
        line = (ROOT / 'testdata' / 'ai-dataset-examples.jsonl').read_text().splitlines()[0]
        ex = json.loads(line)
        sft_lora.validate_example(ex, ex['metadata']['knowledgePack'], 'golden')


if __name__ == '__main__':
    unittest.main()

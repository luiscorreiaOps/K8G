#!/usr/bin/env python3
"""LoRA / QLoRA supervised fine-tuning on a dataset exported by
'k8g ai dataset export'.

The dataset directory must contain manifest.json, train.jsonl and
validation.jsonl. The manifest is verified (schema version, knowledge pack,
file hashes, example counts) before anything is trained, and each line is
checked for the three-message shape. Example content is never printed.

Validation needs only the standard library; training imports torch,
transformers, peft and trl lazily (see requirements.txt). The output is a
LoRA adapter plus adapter-manifest.json recording what it was trained on.
"""
import argparse
import hashlib
import json
import os
import pathlib
import platform
import sys

SCHEMA_VERSION = 'k8g.io/v1alpha1'
DATA_FILES = ('train.jsonl', 'validation.jsonl')
ROLES = ('system', 'user', 'assistant')
MAX_LINE_BYTES = 64 << 10
MAX_FILE_BYTES = 256 << 20

DEFAULT_CONFIG = {
    'base_model': None,
    'local_files_only': True,
    'qlora': True,
    'lora_r': 16,
    'lora_alpha': 32,
    'lora_dropout': 0.05,
    'target_modules': 'all-linear',
    'learning_rate': 2e-4,
    'num_train_epochs': 2,
    'per_device_train_batch_size': 8,
    'gradient_accumulation_steps': 2,
    'max_length': 2048,
    'seed': 42,
    'bf16': True,
    'logging_steps': 20,
    # Recompute activations in the backward pass: about 20% slower, much
    # less memory, so 3B-8B QLoRA fits a 16 GB GPU.
    'gradient_checkpointing': True,
}


class DatasetError(Exception):
    """The dataset directory is missing, inconsistent or malformed."""


def load_manifest(dataset_dir):
    path = pathlib.Path(dataset_dir) / 'manifest.json'
    if not path.is_file():
        raise DatasetError('manifest.json not found: export the dataset with "k8g ai dataset export"; refusing to train')
    manifest = parse_json(path.read_text(encoding='utf-8'), 'manifest.json')
    # A manifest can be valid JSON of the wrong shape: every field is
    # type-checked so malformed input fails with DatasetError, not a
    # traceback.
    if not isinstance(manifest, dict):
        raise DatasetError('manifest.json is not a JSON object')
    if manifest.get('schemaVersion') != SCHEMA_VERSION or manifest.get('kind') != 'AIDatasetManifest':
        raise DatasetError('manifest.json is not a K8G AI dataset manifest of a supported version')
    if manifest.get('format') != 'openai-chat-jsonl':
        raise DatasetError('unsupported dataset format')
    pack = manifest.get('knowledgePack')
    if not isinstance(pack, dict) or not isinstance(pack.get('version'), str) or not isinstance(pack.get('sha256'), str):
        raise DatasetError('manifest does not name a knowledge pack')
    if not pack['version'].startswith('k8g-knowledge/') or len(pack['sha256']) != 64:
        raise DatasetError('manifest does not name a knowledge pack')
    files = manifest.get('files')
    if not isinstance(files, dict):
        raise DatasetError('manifest does not list its data files')
    for name in DATA_FILES:
        info = files.get(name)
        if not isinstance(info, dict) or not isinstance(info.get('sha256'), str) or not is_count(info.get('examples')):
            raise DatasetError(f'manifest entry for {name} needs a sha256 string and an example count')
    return manifest


def parse_json(text, where):
    """json.loads that reports any malformed input, including nesting too
    deep for the parser, as a DatasetError."""
    try:
        return json.loads(text)
    except (ValueError, RecursionError) as err:
        raise DatasetError(f'{where}: not valid JSON ({type(err).__name__})') from None


def is_count(value):
    """True for a non-negative integer (JSON booleans are not counts)."""
    return isinstance(value, int) and not isinstance(value, bool) and value >= 0


def read_examples(dataset_dir, manifest, name):
    """Verify one data file against the manifest and return its examples."""
    files = manifest.get('files')
    info = files.get(name) if isinstance(files, dict) else None
    if not isinstance(info, dict):
        raise DatasetError(f'manifest does not list {name}')
    path = pathlib.Path(dataset_dir) / name
    if path.stat().st_size > MAX_FILE_BYTES:
        raise DatasetError(f'{name} exceeds the size limit')
    raw = path.read_bytes()
    if hashlib.sha256(raw).hexdigest() != info.get('sha256'):
        raise DatasetError(f'{name} does not match the sha256 recorded in manifest.json')
    pack_ref_prefix = manifest['knowledgePack']['version'] + '+sha256:' + manifest['knowledgePack']['sha256'][:12]
    examples = []
    for number, line in enumerate(raw.decode('utf-8').splitlines(), 1):
        if not line.strip():
            continue
        if len(line.encode('utf-8')) > MAX_LINE_BYTES:
            raise DatasetError(f'{name}:{number}: line exceeds {MAX_LINE_BYTES} bytes')
        example = parse_json(line, f'{name}:{number}')
        validate_example(example, pack_ref_prefix, f'{name}:{number}')
        examples.append(example)
    if len(examples) != info.get('examples'):
        raise DatasetError(f'{name} holds {len(examples)} examples, manifest.json says {info.get("examples")}')
    return examples


def validate_example(example, pack_ref, where):
    if not isinstance(example, dict) or set(example) != {'messages', 'metadata'}:
        raise DatasetError(f'{where}: expected an object with exactly "messages" and "metadata"')
    messages = example['messages']
    if not isinstance(messages, list) or not all(isinstance(m, dict) for m in messages):
        raise DatasetError(f'{where}: messages must be a list of objects')
    if [m.get('role') for m in messages] != list(ROLES):
        raise DatasetError(f'{where}: messages must be system, user, assistant')
    if any(not isinstance(m.get('content'), str) or not m['content'] for m in messages):
        raise DatasetError(f'{where}: empty message content')
    metadata = example['metadata']
    if not isinstance(metadata, dict):
        raise DatasetError(f'{where}: metadata must be an object')
    if metadata.get('knowledgePack') != pack_ref:
        raise DatasetError(f'{where}: example was built with a different knowledge pack than the manifest names')
    if metadata.get('task') not in ('choose', 'explain'):
        raise DatasetError(f'{where}: unknown task')
    if messages[2]['content'] != metadata.get('expected'):
        raise DatasetError(f'{where}: assistant message differs from metadata.expected')


def to_prompt_completion(examples):
    """Drop metadata and split each conversation into the prompt
    (system and user) and the completion (assistant), so the loss covers
    only the answer."""
    return [{'prompt': ex['messages'][:2], 'completion': ex['messages'][2:]} for ex in examples]


def load_config(path):
    config = dict(DEFAULT_CONFIG)
    if path:
        text = pathlib.Path(path).read_text(encoding='utf-8')
        if str(path).endswith('.json'):
            loaded = parse_json(text, 'config')
        else:
            try:
                import yaml  # Only needed for YAML configs.
            except ImportError:
                raise DatasetError('YAML configs need PyYAML (see requirements.txt); or use a .json config') from None
            loaded = yaml.safe_load(text)
        if loaded is not None and not isinstance(loaded, dict):
            raise DatasetError('config must be a mapping of settings')
        unknown = set(loaded or {}) - set(DEFAULT_CONFIG)
        if unknown:
            raise DatasetError(f'unknown config keys: {", ".join(sorted(unknown))}')
        config.update(loaded or {})
    if not config['base_model']:
        raise DatasetError('config must set base_model (a local path or a model ID already in the local cache)')
    return config


def summarize(manifest, train, validation):
    tasks = {}
    for ex in train + validation:
        tasks[ex['metadata']['task']] = tasks.get(ex['metadata']['task'], 0) + 1
    return {'knowledgePack': manifest['knowledgePack']['version'], 'train': len(train), 'validation': len(validation), 'byTask': tasks}


def train(config, manifest, train_rows, validation_rows, output_dir):
    # Heavy imports stay here so validation works without ML packages.
    import torch
    from datasets import Dataset
    from peft import LoraConfig, prepare_model_for_kbit_training
    from transformers import AutoModelForCausalLM, AutoTokenizer, BitsAndBytesConfig, set_seed
    from trl import SFTConfig, SFTTrainer

    set_seed(config['seed'])
    # use_kernels=False: transformers 5 otherwise downloads and runs compiled
    # kernels from the Hugging Face Hub, which breaks offline training and is
    # remote code this kit never runs (it never sets trust_remote_code either).
    load_args = {'local_files_only': config['local_files_only']}
    tokenizer = AutoTokenizer.from_pretrained(config['base_model'], **load_args)
    if tokenizer.pad_token is None:
        tokenizer.pad_token = tokenizer.eos_token
    # Half precision needs an accelerator: on a CPU, fp16 is emulated and
    # several times slower than float32, so a CPU run trains in float32.
    accelerated = torch.cuda.is_available()
    if config['qlora'] and not accelerated:
        raise SystemExit('qlora requires a CUDA GPU; set qlora: false to train on CPU')
    use_bf16 = accelerated and config['bf16']
    if use_bf16 and not torch.cuda.is_bf16_supported(including_emulation=False):
        # Turing and older GPUs (T4, V100, RTX 20xx) have no bfloat16.
        print(f'warning: {torch.cuda.get_device_name(0)} does not support bf16; training in fp16 instead', file=sys.stderr)
        use_bf16 = False
    if accelerated:
        dtype = torch.bfloat16 if use_bf16 else torch.float16
    else:
        dtype = torch.float32
    if config['qlora']:
        quant = BitsAndBytesConfig(load_in_4bit=True, bnb_4bit_quant_type='nf4', bnb_4bit_use_double_quant=True, bnb_4bit_compute_dtype=dtype)
        model = AutoModelForCausalLM.from_pretrained(config['base_model'], quantization_config=quant, dtype=dtype, use_kernels=False, **load_args)
        model = prepare_model_for_kbit_training(model)
    else:
        model = AutoModelForCausalLM.from_pretrained(config['base_model'], dtype=dtype, use_kernels=False, **load_args)
    peft_config = LoraConfig(r=config['lora_r'], lora_alpha=config['lora_alpha'], lora_dropout=config['lora_dropout'], target_modules=config['target_modules'], task_type='CAUSAL_LM')
    args = SFTConfig(
        output_dir=str(output_dir),
        num_train_epochs=config['num_train_epochs'],
        per_device_train_batch_size=config['per_device_train_batch_size'],
        gradient_accumulation_steps=config['gradient_accumulation_steps'],
        learning_rate=config['learning_rate'],
        max_length=config['max_length'],
        bf16=use_bf16,
        fp16=accelerated and not use_bf16,
        # transformers 5.27 renamed gradient_checkpointing to activation_checkpointing.
        activation_checkpointing=config['gradient_checkpointing'],
        logging_steps=config['logging_steps'],
        eval_strategy='epoch' if validation_rows else 'no',
        save_strategy='no',
        report_to=[],
        seed=config['seed'],
    )
    trainer = SFTTrainer(
        model=model,
        args=args,
        train_dataset=Dataset.from_list(train_rows),
        eval_dataset=Dataset.from_list(validation_rows) if validation_rows else None,
        processing_class=tokenizer,
        peft_config=peft_config,
    )
    trainer.train()
    trainer.save_model(str(output_dir))
    metrics = trainer.evaluate() if validation_rows else {}
    return {k: v for k, v in metrics.items() if isinstance(v, (int, float))}


def write_adapter_manifest(output_dir, config, manifest, metrics):
    record = {
        'schemaVersion': SCHEMA_VERSION,
        'kind': 'AIAdapterManifest',
        'baseModel': config['base_model'] if not os.path.isabs(str(config['base_model'])) else pathlib.Path(config['base_model']).name,
        'knowledgePack': manifest['knowledgePack'],
        'dataset': {name: manifest['files'][name]['sha256'] for name in DATA_FILES},
        'config': {k: v for k, v in config.items() if k != 'base_model'},
        'metrics': metrics,
        'python': platform.python_version(),
    }
    path = pathlib.Path(output_dir) / 'adapter-manifest.json'
    path.write_text(json.dumps(record, indent=2, sort_keys=True) + '\n', encoding='utf-8')
    return path


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument('--dataset', required=True, help='directory written by "k8g ai dataset export"')
    parser.add_argument('--config', help='YAML or JSON training config (see config.example.yaml)')
    parser.add_argument('--output', help='adapter output directory (must not exist)')
    parser.add_argument('--dry-run', action='store_true', help='verify the dataset and config, then stop without importing ML packages')
    args = parser.parse_args(argv)
    os.environ.setdefault('HF_HUB_DISABLE_TELEMETRY', '1')
    try:
        manifest = load_manifest(args.dataset)
        train_examples = read_examples(args.dataset, manifest, 'train.jsonl')
        validation_examples = read_examples(args.dataset, manifest, 'validation.jsonl')
        config = load_config(args.config) if (args.config or not args.dry_run) else dict(DEFAULT_CONFIG)
    except (DatasetError, OSError, ValueError) as err:
        print(f'error: {err}', file=sys.stderr)
        return 2
    print(json.dumps({'dataset': summarize(manifest, train_examples, validation_examples)}, sort_keys=True))
    if args.dry_run:
        return 0
    if not args.output:
        print('error: --output is required to train', file=sys.stderr)
        return 2
    output = pathlib.Path(args.output)
    if output.exists():
        print('error: --output already exists; choose a new directory', file=sys.stderr)
        return 2
    output.mkdir(parents=True, mode=0o700)
    metrics = train(config, manifest, to_prompt_completion(train_examples), to_prompt_completion(validation_examples), output)
    path = write_adapter_manifest(output, config, manifest, metrics)
    print(json.dumps({'adapter': str(output.name), 'manifest': path.name, 'metrics': metrics}, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())

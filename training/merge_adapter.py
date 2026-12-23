#!/usr/bin/env python3
"""Merge a LoRA adapter written by sft_lora.py into its base model and save
a standalone Hugging Face model directory (safetensors).

Use it for runtimes that serve one merged model. Ollama does not load LoRA
adapters: convert the merged directory to GGUF with llama.cpp's
convert_hf_to_gguf.py and point the Modelfile's FROM at the .gguf file
(see training/README.md, "Serve it"). vLLM serves the merged directory as
is.
"""

import argparse
import json
import os
import pathlib
import shutil
import sys


def model_name(ref):
    """The last path component of a model directory or Hub ID, which is
    what sft_lora.py records for an absolute base_model path."""
    return pathlib.PurePath(str(ref).rstrip('/')).name


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--base', required=True, help='base model directory or ID in the local Hugging Face cache (the one the adapter was trained on)')
    parser.add_argument('--adapter', required=True, help='adapter directory written by sft_lora.py')
    parser.add_argument('--output', required=True, help='new directory for the merged model; must not exist')
    parser.add_argument('--allow-download', action='store_true', help='let transformers download the base model when it is not cached')
    args = parser.parse_args(argv)

    adapter = pathlib.Path(args.adapter)
    output = pathlib.Path(args.output)
    manifest_path = adapter / 'adapter-manifest.json'
    if not manifest_path.is_file():
        print(f'error: {manifest_path} not found: merge only adapters written by sft_lora.py', file=sys.stderr)
        return 2
    if output.exists():
        print(f'error: {output} already exists; refusing to overwrite it', file=sys.stderr)
        return 2
    try:
        manifest = json.loads(manifest_path.read_text(encoding='utf-8'))
    except (OSError, ValueError) as err:
        print(f'error: cannot read {manifest_path}: {err}', file=sys.stderr)
        return 2
    trained_on = manifest.get('baseModel') if isinstance(manifest, dict) else None
    # sft_lora.py records a relative path or Hub ID as given and an absolute
    # path by its last component, so the same base can be named from
    # another directory: compare model names, not paths.
    if not isinstance(trained_on, str) or model_name(trained_on) != model_name(args.base):
        print(f'error: the adapter was trained on {trained_on!r}, not {args.base!r}', file=sys.stderr)
        return 2

    import torch  # noqa: F401  (peft and transformers need it loaded first)
    from peft import PeftModel
    from transformers import AutoModelForCausalLM, AutoTokenizer

    local_only = not args.allow_download
    # The base model's own precision (bf16 for current Qwen and Llama
    # checkpoints): fp16 can overflow bf16 weights, and float32 doubles the
    # memory and the output size for no gain in the converted file.
    model = AutoModelForCausalLM.from_pretrained(args.base, dtype='auto', use_kernels=False, local_files_only=local_only)
    model = PeftModel.from_pretrained(model, str(adapter), local_files_only=local_only)
    merged = model.merge_and_unload()
    # Write next to the output and rename at the end, so a failed run never
    # leaves a partial directory that the next run refuses to overwrite.
    partial = output.with_name(f'.{output.name}.partial-{os.getpid()}')
    try:
        merged.save_pretrained(str(partial), safe_serialization=True)
        AutoTokenizer.from_pretrained(str(adapter), local_files_only=True).save_pretrained(str(partial))
        shutil.copyfile(manifest_path, partial / 'adapter-manifest.json')
        partial.rename(output)
    except BaseException:
        shutil.rmtree(partial, ignore_errors=True)
        raise
    dtype = str(next(merged.parameters()).dtype).removeprefix('torch.')
    print(json.dumps({'merged': str(output), 'baseModel': trained_on, 'dtype': dtype, 'knowledgePack': manifest.get('knowledgePack')}))
    return 0


if __name__ == '__main__':
    sys.exit(main())

# Fine-tuning an open-weight model for K8G

Optional. K8G works with any OpenAI-compatible model without training: the
knowledge pack in `internal/knowledge` puts the domain notes in every prompt.
Fine-tuning adapts one open-weight model you serve locally so it follows
those notes and the answer format more reliably. Read
[docs/ai/model-foundation.md](../docs/ai/model-foundation.md) first.

Nothing here is part of the Go build, and nothing leaves your machine: the
dataset is exported locally, the trainer loads the base model from local
files (`local_files_only: true`) with Hugging Face telemetry disabled, and
the evaluation talks to a loopback endpoint.

## 1. Export the dataset

```sh
k8g ai dataset export --out ./k8g-dataset \
  --scenarios testdata/scenarios.json \
  --db ./incidents.db
```

`--db` is the incidents database written by `k8g investigate --db`; omit it
if you have none. The directory receives `train.jsonl`, `validation.jsonl`
and `manifest.json` (schemas in `schemas/ai-dataset-*.v1alpha1.json`).

## 2. Verify it without ML packages

```sh
python3 training/sft_lora.py --dataset ./k8g-dataset --dry-run
```

The script refuses to run without `manifest.json`, checks every file hash and
example count against it, and prints counts only, never example content. A
manifest, example line or config of the wrong shape (for example `messages`
that is not a list of objects, or a manifest that is not an object) is
reported as an error with exit code 2, without a traceback, even when its
hash matches the manifest.

## 3. Train a LoRA adapter

Use a dedicated virtual environment. The example config trains
Qwen2.5-1.5B-Instruct with plain LoRA, which fits a 16 GB GPU (T4). QLoRA
(`qlora: true`, CUDA only) fits a 3B-4B model on 16 GB and a 7B-8B model on
24 GB. `gradient_checkpointing: true`, the default, keeps activation memory
low. On a GPU, trl compiles a Triton kernel at the first step, so a C
compiler must be installed (`gcc`; `python:*-slim` images lack it). bf16
needs an Ampere or newer GPU: on a T4 or V100 the trainer warns and uses
fp16. Models load with `use_kernels=False`, so transformers never downloads
compiled kernels from the Hugging Face Hub at train time.

Without a CUDA GPU the trainer uses float32 LoRA (half precision is
emulated on CPUs and much slower) and refuses `qlora: true`; a CPU run is
practical for small models and for checking the pipeline, not for 4B+
models. For a CPU-only machine, install torch from
`https://download.pytorch.org/whl/cpu` first and skip bitsandbytes.

```sh
python3 -m venv .venv-train && . .venv-train/bin/activate
pip install -r training/requirements.txt
cp training/config.example.yaml training/config.yaml   # set base_model
python3 training/sft_lora.py --dataset ./k8g-dataset \
  --config training/config.yaml --output ./adapters/k8g-qwen-1.5b
```

The loss covers only the assistant answer. The output directory holds the
adapter and `adapter-manifest.json` (base model, knowledge pack, dataset
hashes, config, validation metrics).

## 4. Serve it

The gate compares the tuned model with its base model, so serve both.

Quickest, straight from the training output, with one loopback server for
each (greedy, one request at a time; for evaluation, not production):

```sh
python3 training/serve_adapter.py --base ./models/Qwen2.5-1.5B-Instruct \
  --name base --port 18101 &
python3 training/serve_adapter.py --base ./models/Qwen2.5-1.5B-Instruct \
  --adapter ./adapters/k8g-qwen-1.5b --name k8g --port 18102 &
k8g ai eval --dataset ./k8g-dataset/validation.jsonl \
  --model-endpoint http://127.0.0.1:18102 --model k8g \
  --baseline-endpoint http://127.0.0.1:18101 --baseline-model base
```

vLLM:

```sh
vllm serve ./models/Qwen2.5-1.5B-Instruct --host 127.0.0.1 --port 8000 \
  --enable-lora --lora-modules k8g-qwen-1.5b=./adapters/k8g-qwen-1.5b \
  --max-lora-rank 16
```

The base model is then requested as `./models/Qwen2.5-1.5B-Instruct` and the
adapter as `k8g-qwen-1.5b`, both on the same server.

Ollama (0.40 and later) does not load LoRA adapters, and its safetensors
importer accepts only some architectures (Qwen2 is refused). Merge the
adapter, convert it to GGUF with llama.cpp, and import the GGUF:

```sh
python3 training/merge_adapter.py --base ./models/Qwen2.5-1.5B-Instruct \
  --adapter ./adapters/k8g-qwen-1.5b --output ./models/k8g-qwen-1.5b-merged
git clone --depth 1 https://github.com/ggml-org/llama.cpp
pip install -e llama.cpp/gguf-py sentencepiece
python3 llama.cpp/convert_hf_to_gguf.py ./models/k8g-qwen-1.5b-merged \
  --outtype q8_0 --outfile ./models/k8g-qwen-1.5b-q8_0.gguf
cp training/Modelfile.example Modelfile   # FROM ./models/k8g-qwen-1.5b-q8_0.gguf
ollama create k8g-qwen-1.5b -f Modelfile
```

`merge_adapter.py` checks that the adapter was trained on the base model
given, refuses to overwrite its output, and copies `adapter-manifest.json`
next to the merged weights. Quantize with llama.cpp: `--outtype q8_0` as
above, or `--outtype f16` followed by `llama-quantize ... Q4_K_M` for a
smaller file. Ollama's own `--quantize` does not accept llama.cpp types such
as `q4_K_M`. Quantization changes behavior: gate the file you will deploy.

llama.cpp alone: serve the same GGUF with
`llama-server -m ./models/k8g-qwen-1.5b-q8_0.gguf --host 127.0.0.1 --port 8088`,
or keep the base GGUF and load the adapter converted with
`convert_lora_to_gguf.py` through `--lora`.

Validated on an NVIDIA T4 (16 GB) with Ollama 0.40: a LoRA-tuned
Qwen2.5-1.5B-Instruct answered every Choose example of rules held out of
training, against 57% for the base model.

## 5. Gate it

Gate the model you will deploy against its base model. For the Ollama
import above, both run on the same Ollama server:

```sh
ollama pull qwen2.5:1.5b
k8g ai eval --dataset ./k8g-dataset/validation.jsonl \
  --model-endpoint http://127.0.0.1:11434 --model k8g-qwen-1.5b \
  --baseline-model qwen2.5:1.5b --min-improvement 0.02
```

For vLLM, use `--model-endpoint http://127.0.0.1:8000 --model k8g-qwen-1.5b
--baseline-model ./models/Qwen2.5-1.5B-Instruct`. Each model first gets one
unscored warm-up request; raise `--timeout` (default 15 s, at most 2 min)
if a cold model is slow to answer.

The validation file holds out whole rules (see `settings.split` in the
manifest), so the gate measures how the model handles rules it never saw in
training, using only the pack's notes in the prompt.

Exit code 7 means the tuned model did not beat the base model by the
required margin, produced more invalid answers, or the evaluation was
incomplete: do not deploy it. Exit 0 with a `PASS` gate means it may replace
the base model:

```sh
k8g investigate deployment/checkout --llm choice \
  --model-endpoint http://127.0.0.1:11434 --model k8g-qwen-1.5b
```

## When to retrain

The dataset, the evaluation and the inference prompts are tied to one
knowledge pack version. When K8G ships a new pack, `k8g ai eval` rejects
the old dataset: export again, retrain, and gate again. Datasets, adapters
and model weights stay out of Git (see `.gitignore` here).

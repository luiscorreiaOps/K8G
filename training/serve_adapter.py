#!/usr/bin/env python3
"""Serve a base model, optionally with a LoRA adapter, on loopback through a
minimal OpenAI-compatible /v1/chat/completions endpoint.

It exists so `k8g ai eval` can compare an adapter with its base model before
the adapter is merged or converted for a production runtime (Ollama, vLLM,
llama.cpp). Decoding is greedy and requests are served one at a time. It is
an evaluation tool, not a production server: it binds 127.0.0.1 only.
"""

import argparse
import json
import sys
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

MAX_BODY_BYTES = 1 << 20
MAX_NEW_TOKENS = 512


def load(base, adapter, local_files_only):
    import torch
    from transformers import AutoModelForCausalLM, AutoTokenizer

    accelerated = torch.cuda.is_available()
    if accelerated:
        dtype = torch.bfloat16 if torch.cuda.is_bf16_supported(including_emulation=False) else torch.float16
    else:
        dtype = torch.float32
    tokenizer = AutoTokenizer.from_pretrained(adapter or base, local_files_only=local_files_only)
    model = AutoModelForCausalLM.from_pretrained(base, dtype=dtype, use_kernels=False, local_files_only=local_files_only)
    if adapter:
        from peft import PeftModel

        model = PeftModel.from_pretrained(model, adapter, local_files_only=local_files_only)
    if accelerated:
        model = model.to('cuda')
    model.eval()
    return torch, tokenizer, model


def make_handler(name, torch, tokenizer, model):
    lock = threading.Lock()
    eos = model.generation_config.eos_token_id if model.generation_config.eos_token_id is not None else tokenizer.eos_token_id
    eos_ids = set(eos if isinstance(eos, (list, tuple)) else [eos])

    def complete(messages, max_tokens):
        prompt = tokenizer.apply_chat_template(messages, add_generation_prompt=True, return_tensors='pt', return_dict=True)
        prompt = {k: v.to(model.device) for k, v in prompt.items()}
        with lock, torch.inference_mode():
            output = model.generate(**prompt, max_new_tokens=max_tokens, do_sample=False, pad_token_id=tokenizer.pad_token_id or tokenizer.eos_token_id)
        new = output[0][prompt['input_ids'].shape[1]:]
        # Generation stops at the end-of-sequence token or at max_tokens;
        # only the latter is a cut answer.
        finished = len(new) > 0 and int(new[-1]) in eos_ids
        return tokenizer.decode(new, skip_special_tokens=True).strip(), prompt['input_ids'].shape[1], len(new), 'stop' if finished or len(new) < max_tokens else 'length'


    class Handler(BaseHTTPRequestHandler):
        def log_message(self, *_):
            pass

        def reply(self, status, body):
            data = json.dumps(body).encode()
            self.send_response(status)
            self.send_header('Content-Type', 'application/json')
            self.send_header('Content-Length', str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_POST(self):
            if self.path.rstrip('/') != '/v1/chat/completions':
                return self.reply(404, {'error': {'message': 'not found'}})
            # application/json only: a browser page cannot send it to this
            # loopback port without a CORS preflight, which is never granted.
            if self.headers.get_content_type() != 'application/json':
                return self.reply(415, {'error': {'message': 'Content-Type must be application/json'}})
            try:
                length = int(self.headers.get('Content-Length') or 0)
            except ValueError:
                return self.reply(400, {'error': {'message': 'invalid Content-Length'}})
            if length <= 0 or length > MAX_BODY_BYTES:
                return self.reply(413, {'error': {'message': f'request body missing or larger than {MAX_BODY_BYTES} bytes'}})
            try:
                request = json.loads(self.rfile.read(length))
                messages = request['messages']
                if not isinstance(messages, list) or not messages or not all(isinstance(m, dict) and m.get('role') in ('system', 'user', 'assistant') and isinstance(m.get('content'), str) for m in messages):
                    raise ValueError('messages must be a non-empty list of {role: system|user|assistant, content}')
                max_tokens = max(1, min(int(request.get('max_tokens') or request.get('max_completion_tokens') or 16), MAX_NEW_TOKENS))
            except (ValueError, KeyError, TypeError) as err:
                return self.reply(400, {'error': {'message': f'invalid request: {err}'}})
            try:
                text, prompt_tokens, completion_tokens, finish_reason = complete(messages, max_tokens)
            except Exception as err:  # a template or generation error must still answer in JSON
                print(f'generation failed: {type(err).__name__}', file=sys.stderr, flush=True)
                return self.reply(500, {'error': {'message': f'generation failed: {type(err).__name__}'}})
            self.reply(200, {
                'object': 'chat.completion',
                'model': name,
                'choices': [{'index': 0, 'message': {'role': 'assistant', 'content': text}, 'finish_reason': finish_reason}],
                'usage': {'prompt_tokens': prompt_tokens, 'completion_tokens': completion_tokens},
            })

    return Handler


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.split('\n\n')[0])
    parser.add_argument('--base', required=True, help='base model directory or ID in the local Hugging Face cache')
    parser.add_argument('--adapter', help='LoRA adapter directory written by sft_lora.py')
    parser.add_argument('--name', default='k8g-adapter', help='model name reported in responses')
    parser.add_argument('--port', type=int, default=18100, help='loopback port (default 18100)')
    parser.add_argument('--allow-download', action='store_true', help='let transformers download the base model when it is not cached')
    args = parser.parse_args(argv)
    if not 1024 <= args.port <= 65535:
        parser.error('--port must be between 1024 and 65535')
    torch, tokenizer, model = load(args.base, args.adapter, not args.allow_download)
    server = ThreadingHTTPServer(('127.0.0.1', args.port), make_handler(args.name, torch, tokenizer, model))
    print(f'serving {args.name} on http://127.0.0.1:{args.port}/v1/chat/completions', file=sys.stderr, flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == '__main__':
    sys.exit(main())

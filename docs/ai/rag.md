# Retrieval for the advisory model (`internal/rag`)

K8G can add reference material to the prompt of the optional local model:
passages from an operator-selected Markdown runbook collection and short
records of similar past incidents. Retrieval is advisory context only. It
never changes findings, severity, hypotheses or remediation decisions, and
everything retrieved is framed in the prompt as untrusted reference data.

Two retrieval modes exist:

| Mode | Unit | Ranking | When |
|------|------|---------|------|
| `lexical` | whole document | term frequency (title weighted) | default |
| `hybrid` | heading-aware chunk | BM25, fused with embedding similarity and entity links by Reciprocal Rank Fusion | `docs search --mode hybrid`, `docs eval`, and `investigate` with `--embedding-model` |

Hybrid mode without an embedding endpoint is BM25 plus entity links. Hybrid
retrieval is opt-in.

## Why hybrid retrieval

Runbooks mix exact identifiers (`pod.oom-killed`, `CrashLoopBackOff`,
`kube-system`) with prose, and operators query in more than one language.
Lexical ranking is precise on identifiers and fails on paraphrase and
translation; embedding similarity handles paraphrase and translation and is
weak on rare identifiers and numbers. Fusing both covers each one's failure
mode.

Reciprocal Rank Fusion combines ranked lists using ranks only:

```text
score(d) = sum over lists L containing d of 1 / (60 + rank_L(d))
```

BM25 scores and cosine similarities live on unrelated scales; RRF needs no
calibration between them, no training data and no per-collection tuning. The
lists are BM25 (top 100), cosine similarity (top 100, when the query has a
vector) and, during `investigate`, documents whose entity links name the
investigated resource (every chunk of the n-th linked document takes rank n).

## Components

**Chunker.** Markdown is split at ATX headings (`#` to `######`) into
sections; headings inside fenced code blocks are ignored. Paragraphs and
fenced blocks are packed greedily into chunks of up to 1200 bytes (target
1000). A fenced block stays whole up to 4000 bytes, and is split by lines
only beyond that. Consecutive prose chunks of one section share up to 120
bytes of overlap. A chunk ID is `sha256(document content hash ":" ordinal)`,
so unchanged documents keep their chunk IDs across reindexes. Each chunk
keeps its heading path, cited as `path#Heading > Sub`. The text that is
indexed and embedded is the document title, the heading path and the chunk.

**Tokenizer.** Lowercases and folds Latin diacritics (`memória` and
`memoria` match), including decomposed (NFD) accents, where a letter is
followed by a combining mark: marks are part of the word and are dropped
when folding. It drops small English and Portuguese stopword lists and
strips a plural `s` from longer words. Kubernetes identifiers are kept whole
and also split: `pod.oom-killed` yields `pod.oom-killed`, `pod`, `oom`,
`killed`; `CrashLoopBackOff` yields the whole word and `crash`, `loop`,
`back`, `off`. Slashes separate tokens.

**BM25.** Okapi BM25 with `k1 = 1.2`, `b = 0.75`, built in memory per query
process from the stored chunks. At the corpus bound this takes milliseconds,
and no second copy of the text or an index file is persisted.

**Vector search.** Exact cosine similarity over L2-normalized float32
vectors. The collection is bounded (500 documents, 10 MiB, 20,000 chunks), so
a brute-force scan costs a few milliseconds; an approximate index would add a
dependency, build time and recall loss without a measurable benefit at this
size.

**Diversity.** After fusion, at most N chunks per document are returned
(`--max-per-document`, default 2; one in `investigate`), so a long document
cannot fill every slot.

**Explainability.** Every hybrid hit carries its fused score, BM25 rank and
score, vector rank and cosine, and entity-link rank (`docs search --mode
hybrid -o json`, or `-o table`).

## Data flow

```text
docs index --path DIR --db FILE [--embedding-endpoint URL --embedding-model M]
  -> runbookdocs.Load (bounded, regular .md files only, no symlinks, owner and mode checked)
  -> runbook_documents (unchanged) + rag_chunks (heading-aware chunks)
  -> for each chunk without a vector for M computed from its current text:
       /v1/embeddings in batches -> rag_embeddings (float32 LE BLOB)
  -> vectors of other models, and of removed chunks, are deleted

investigate KIND/NAME --db FILE --runbooks-path DIR --llm choice
            --embedding-endpoint URL --embedding-model M
  -> chunks + vectors of M; if none: lexical path
  -> one embedding request: query + up to 32 past-incident records
  -> hybrid runbook search (best chunk per document, up to 5)
  -> similar past incidents (up to 3)
  -> appended to the prompt within the existing byte budgets
```

`docs reindex-webhook-serve` refreshes documents and chunks without an
embedding endpoint: unchanged chunks keep their vectors, changed chunks have
none until the next `docs index --embedding-model`. Chunks without a vector
still take part through BM25.

## Similar past incidents

Records are rebuilt from the `incidents`, `remediations` and
`investigation_history` tables on every `investigate` run and contain only
the resource identity (Kind, namespace, name), rule IDs, severity, lifecycle,
occurrence count, last-seen date, the operation and status of its four most
recent remediations (counted per incident, so one incident with many
attempts does not hide the others) and the runbook IDs earlier
investigations used. Evidence references, timelines,
labels, annotations, plan and result payloads and correlation text are not
read into a record. Only incidents of the same cluster and namespace scope
are considered (the 500 most recently seen), and the current incident is
excluded because `priorKnowledge` already reports it.

Incident records are not stored in the retrieval tables and their vectors
are not cached: per run, the 16 best BM25 matches and the most recent
records, 32 in total, are embedded in the same request as the query. When
the embedding endpoint fails, the records are ranked by BM25 alone.

The incidents offered to the model are also in the investigate output, as
`investigation.similarIncidents`.

### Operator notes

A similar incident, and the `priorKnowledge` incident, carry an
`operatorNote` when an operator labelled it `actionable` with
`k8g incidents feedback --note` and nobody labelled it `noise` since: the
newest such note, its actor and when it was recorded, with
`"unverified": true`. K8G does not check the note against evidence. It is
re-sanitized when read (whitespace collapsed, secret shapes redacted,
control characters removed, at most 280 characters) and is never part of
the retrieval text, so it does not change which incidents match.

- The investigate text output prints each note on its own line, as
  `Operator note on ... (unverified; <actor>, <time>): <text>`.
- In the advisor prompt the note stays inside the historical-context JSON
  block, which the prompt labels untrusted reference data, with its text,
  the day it was recorded and the unverified mark, but no actor. For a
  hosted model the egress guard treats it like the rest of the block:
  registered names are pseudonymized, DLP applies and a denied namespace
  refuses the request.

## Agents: the `search_runbooks` tool

`k8g mcp`, `k8g mcp serve-http` and `k8g a2a-serve` expose the same
retrieval to agents as the `search_runbooks` tool (an A2A skill of the same
name). The operator fixes the collection and the embedding model at
startup; a call cannot choose a path, database or endpoint:

```sh
k8g docs index --path ./runbooks --db k8g.db \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model nomic-embed-text
k8g mcp --incidents-db k8g.db --runbooks-path ./runbooks \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model nomic-embed-text
```

```json
{"name": "search_runbooks", "arguments": {"query": "container OOMKilled after deploy", "k": 3, "target": "Deployment/payments/api"}}
```

| Argument | Rules |
|----------|-------|
| `query` | required, 1-512 bytes of printable text |
| `k` | 1-10 passages, default 5 |
| `target` | optional `Kind/namespace/name` or `Kind/name`, Kind one of the entity-link Kinds (case-insensitive), DNS-1123 segments |

The response is compact for small models: at most `k` passages of 300 runes,
at most two per document, and at most three similar incidents.

```json
{"mode": "hybrid", "embeddingModel": "nomic-embed-text",
 "passages": [{"path": "oom-killed.md", "heading": "Container OOMKilled > Symptoms",
   "snippet": "The container terminated with reason OOMKilled ...", "score": 0.0328, "signals": ["bm25", "vector", "entity"]}],
 "similarIncidents": [{"resource": "Deployment/payments/api", "severity": "critical", "lifecycle": "resolved", "rules": ["pod.oom-killed"], "remediations": ["bump-memory-request:verified"],
   "operatorNote": {"text": "Raised the memory request to 512Mi", "actor": "oncall", "recordedAt": "2026-11-02T14:30:00Z", "unverified": true}}]}
```

- `mode` is `hybrid` only when embedding similarity took part. Otherwise it
  is `lexical` (BM25 plus entity links) and `fallback` says why: no
  embedding model on the server, no vectors for that model, the endpoint
  failed, or the egress policy denies the namespace.
- Similar incidents need `target`. They come from this server's own cluster
  and namespace, taken from a snapshot of its configured scope; a target in
  another namespace of a namespace-scoped server gets none, and `note` says
  so. A collection failure still returns the passages.
- A hosted embedding provider needs the same consent as the CLI
  (`--embedding-allow-external`) and every request passes the same egress
  guard: names are pseudonymized, DLP applies, `--model-egress-dry-run` and
  `--model-egress-audit` work, and nothing about a denied namespace is
  embedded. The tool only reads the database, and at most two searches run
  at once per process.
- `--runbooks-path` requires `--incidents-db`; `--embedding-*` requires
  `--runbooks-path`. Without `--runbooks-path` the tool returns an error.

## Storage

Migration 13 of the incidents database adds:

| Table | Key | Content |
|-------|-----|---------|
| `rag_chunks` | `(collection_id, document_id, ordinal)` | chunk ID, heading path, text, content hash |
| `rag_embeddings` | `(collection_id, chunk_id, model)` | content hash, dimensions, little-endian float32 vector |

In `rag_embeddings`, `model` is the model name followed by `@` and a 12-hex
digest of the provider, the endpoint (scheme, host and path; never user
info, query or credentials) and the API version, so two servers that use
the same model name never share vectors. `content_hash` (in both tables) is the
SHA-256 of the exact text indexed and embedded: title, heading path and
chunk. An embedding is reused only when both match, so renaming a document
whose title falls back to its file name, or a heading change, re-embeds its
chunks. A collection holds vectors of one model: indexing with another model
or endpoint, or with a model that returns a different number of
dimensions, re-embeds the collection and deletes the old vectors. Vectors
are limited to 8192 dimensions and 256 MiB per collection (chunks x
dimensions x 4 bytes).

## Security boundaries

- The runbook directory is trusted configuration, like a local rules file:
  `--path` and `--runbooks-path` must not be symbolic links, and the
  directory, its subdirectories and its Markdown files must be owned by you
  or root and not writable by group or others. `docs index`, `docs search`,
  `docs find-entity`, `docs eval`, the reindex webhook, `investigate`, `mcp`,
  `mcp serve-http` and `a2a-serve` refuse one that is not, naming the path
  and the fix (`chmod go-w <path>`), so another account cannot plant text a
  model or MCP client is shown. Symbolic links inside are not followed.
- The embedding client applies the model endpoint policy unchanged: a
  literal loopback plain-HTTP origin by default, or, with
  `--embedding-allow-nonloopback`, HTTPS to an exact `host:port` from
  `--embedding-allowed-host` with an optional private CA
  (`--embedding-tls-trust-file`). No proxy, no redirects, a request timeout
  of at most 2 min (`--embedding-timeout`), and error messages without the
  endpoint or response body.
  A non-loopback embedding endpoint goes through the model egress guard and
  policy like a hosted provider (see
  [providers.md](providers.md#data-protection)).
- Requests are bounded: at most 64 inputs per request, 8192 characters per
  input, and a response cap sized for the batch (inputs x 8192 dimensions).
  A response with a wrong count, duplicate or out-of-range indexes,
  inconsistent dimensions, non-finite or all-zero vectors is rejected as a
  whole.
- Embedding inputs are runbook text the operator chose to index, the query
  (resource Kind, analyzer IDs, severities) and the identifier-only incident
  records above. No evidence payload is sent to the embedding endpoint.
- Retrieved passages are reduced to single-line text with control and format
  characters removed, recognized secret shapes redacted
  (`evidence.RedactLine`) and a length of 400 runes. They are appended inside
  the JSON block labeled as untrusted reference data and share the existing
  2048-byte context and 4000-byte prompt budgets.
- The model's answer is still parsed as exactly one of the offered labels or
  `ABSTAIN`; retrieved text cannot add options or commands.

A runbook author can still write misleading guidance; retrieval does not
make a runbook trustworthy. Index only collections whose authors you trust
as much as the runbooks themselves.

## Running with Ollama

```sh
ollama pull nomic-embed-text      # English, 768 dimensions
ollama pull bge-m3                # multilingual (EN/PT-BR), 1024 dimensions

k8g docs index --path ./runbooks --db incidents.db \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3

k8g docs search --path ./runbooks --db incidents.db --mode hybrid \
  --query "memória insuficiente no contêiner" \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3 -o table

k8g investigate deployment/api -n payments --llm choice \
  --model-endpoint http://127.0.0.1:8088 --model qwen3 \
  --db incidents.db --runbooks-path ./runbooks \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3
```

llama.cpp (`llama-server --embeddings`), vLLM serving an embedding model and
LM Studio serve the same `/v1/embeddings` shape. Use the same provider,
endpoint and model name for indexing and querying; a collection indexed with
one has no vectors for another, and `investigate` then uses the lexical path
and logs a warning.

## Evaluation

`k8g docs eval` scores three rankings of documents on a labeled query file:
`lexical` (whole-document term frequency), `bm25` (the hybrid pipeline
without vectors) and `hybrid` (with vectors, when an embedding endpoint is
given and the collection has vectors for its model).

```json
{"queries": [{"query": "pod reiniciando sem parar", "relevant": ["crash-loop.md"]}]}
```

```sh
k8g docs eval --path ./runbooks --db incidents.db --queries queries.json --k 5 \
  --embedding-endpoint http://127.0.0.1:11434 --embedding-model bge-m3
```

Metrics use binary relevance on document paths: recall@k (share of relevant
documents in the top k), MRR (mean of 1 / rank of the first relevant
document) and nDCG@k (DCG with gain `1 / log2(rank + 1)`, divided by the
ideal DCG). `-o json` adds the first relevant rank per query and mode.

`testdata/rag-eval` holds eleven short runbooks and fifteen labeled queries
in English and Portuguese. Tests run it with a deterministic concept
embedder (`internal/rag/ragtest`) and require hybrid to score at least as
well as both lexical rankings. That embedder is a test stand-in, not a
quality claim for any real model; measure a real model on your own
collection with `docs eval` before relying on it.

## Limits

- One embedding model per collection; switching models or endpoints
  re-embeds everything.
- The tokenizer folds Latin diacritics only and stems nothing beyond a plural
  `s`; languages other than English and Portuguese get lexical matching on
  exact word forms.
- Similar-incident retrieval sees only incidents persisted with `incidents
  --db` or `watch --db` in the same cluster and namespace scope.
- Query-time embedding adds one request (10 s timeout) to `investigate`;
  indexing makes one request per batch (30 s timeout each).
  `--embedding-timeout` changes both.
- Retrieval quality depends on the runbooks and the embedding model; `docs
  eval` is the way to check it.

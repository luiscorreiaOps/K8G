# gRPC analyzer: Python sidecar

Flags Deployments without an `owner` label. It declares the label key in
Describe, so K8G reports whether the key is present without sending label
values. The server listens on the Unix socket named by `ANALYZER_SOCKET`.

Build from the repository root, so the image generates its stubs from
`proto/k8g/analyzer/v1alpha1/analyzer.proto` (pinned `grpcio-tools`):

```bash
docker build -f examples/analyzers/python-grpc/Dockerfile -t owner-label-analyzer .
```

Run it next to the scan Job with the chart:

```yaml
externalAnalyzers:
  analyzers:
    - name: owner-label
      image: registry.example.com/owner-label-analyzer@sha256:<digest>
```

Or locally, with the stubs generated into `gen/`:

```bash
python3 -m grpc_tools.protoc -I proto --python_out=gen --grpc_python_out=gen \
  proto/k8g/analyzer/v1alpha1/analyzer.proto
touch gen/k8g/__init__.py gen/k8g/analyzer/__init__.py gen/k8g/analyzer/v1alpha1/__init__.py
PYTHONPATH=gen ANALYZER_SOCKET=/tmp/owner.sock python3 examples/analyzers/python-grpc/server.py &
k8g replay --file testdata/replay.json --external-analyzer owner-label=unix:///tmp/owner.sock
```

The image runs as UID 65532, like K8G, so both can use the socket in the
shared emptyDir. See [docs/external-analyzers.md](../../../docs/external-analyzers.md).

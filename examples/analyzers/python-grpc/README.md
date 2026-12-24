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

In the chart the analyzer runs as its own UID in K8G's group (65532), in an
emptyDir only it and K8G mount; the server makes its socket 0660 so K8G can
connect, and K8G checks that the socket's owner and the serving process are
that UID. See [docs/external-analyzers.md](../../../docs/external-analyzers.md).

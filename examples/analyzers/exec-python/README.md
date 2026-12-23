# Exec analyzer: Python standard library

Flags running Pods that use their namespace's `default` ServiceAccount, for a
team rule of one ServiceAccount per workload. Uses only the Python standard
library: it reads the request JSON from stdin and writes the response JSON to
stdout.

```bash
install -d -m 0755 /opt/k8g/analyzers
install -m 0755 analyzer.py /opt/k8g/analyzers/default-sa.py
k8g scan --external-analyzer-exec default-sa=/opt/k8g/analyzers/default-sa.py
```

Findings appear as `ext.default-sa.pod-default-serviceaccount` with severity
info. See [docs/external-analyzers.md](../../../docs/external-analyzers.md).

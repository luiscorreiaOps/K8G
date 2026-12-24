# Exec analyzer: bash and jq

Flags LoadBalancer Services that expose ports other than 80 and 443, which a
cloud load balancer may publish outside the cluster. Needs `bash` and `jq`.

```bash
install -d -m 0755 /opt/k8g/analyzers
install -m 0755 analyzer.sh /opt/k8g/analyzers/lb-ports.sh
k8g scan --external-analyzer-exec lb-ports=/opt/k8g/analyzers/lb-ports.sh
```

Findings appear as `ext.lb-ports.loadbalancer-unexpected-port`. K8G refuses a
program, its directory or any directory above it that is owned by someone
other than you or root, or group- or world-writable (a sticky directory such
as `/tmp` excepted above the program's own), and runs the file it checked.
See [docs/external-analyzers.md](../../../docs/external-analyzers.md).

Try it offline: `./analyzer.sh analyze < request.json`, where `request.json` is
an `AnalyzeRequest` in protobuf JSON.

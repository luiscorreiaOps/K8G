# Contributing

Read [docs/architecture.md](docs/architecture.md) before contributing, and check
[ROADMAP.md](ROADMAP.md) for planned work. Keep code, public documentation, CLI
messages and identifiers in English. Comments describe behavior and rationale,
not how an issue was discovered.

Run `make check race`, `make security` and `make helm-check`. Changes to
collection, evidence, namespace boundaries or model parsing need positive and
negative tests. Run `make e2e` only with the dedicated kind lab kubeconfig.
Keep live credentials, evidence exports, model weights and downloaded binaries
out of Git.

Long-running code logs through `internal/logx`: report every limit that refuses
work and every timeout as a warning (`WarnEvery` for anything a client can
repeat), and never log tokens, secret-bearing URLs or request bodies.

`make check` also scans tracked and untracked repository files for personal
home-directory paths. Keep generated benchmark commands and device logs
portable by storing repository-relative paths and redacting machine paths.

Never claim a simulated test proves actual Kubernetes RBAC or runtime
enforcement. Regenerate the replay fixture with
`go test ./internal/analyzers -update` only after reviewing changes.

Contributions arrive as pull requests; releases and image publishing are done
by the maintainer. Contributions are licensed under Apache 2.0 (see
[LICENSE](LICENSE)).

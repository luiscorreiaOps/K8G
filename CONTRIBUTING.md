# Contributing

Read [docs/architecture.md](docs/architecture.md) before contributing. Keep
code, public documentation, CLI messages and identifiers in English.

Run `make check race` and `make helm-check`. Changes to collection, evidence,
namespace boundaries or model parsing need positive and negative tests. Run
`make e2e` only with the dedicated kind lab kubeconfig. Keep live credentials,
evidence exports, model weights and downloaded binaries out of Git.

`make check` also scans tracked and untracked repository files for personal
home-directory paths. Keep generated benchmark commands and device logs
portable by storing repository-relative paths and redacting machine paths.

Never claim a simulated test proves actual Kubernetes RBAC or runtime
enforcement. Regenerate the replay fixture with
`go test ./internal/analyzers -update` only after reviewing changes.

No pushes, releases, image publishing or cluster changes outside the local lab
without the maintainer's explicit authorization. Licensed under Apache 2.0
(see [LICENSE](LICENSE)).

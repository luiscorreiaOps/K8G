GO ?= go
HELM ?= helm
KIND ?= kind
# Optional kind node image for lab-up (e.g. kindest/node:v1.36.4@sha256:...);
# empty keeps the kind release default.
KIND_NODE_IMAGE ?=
IMAGE ?= k8g:dev
IMAGE_GOARCH ?= $(shell $(GO) env GOARCH)
KUBECONFIG ?= $(CURDIR)/.cache/lab/kubeconfig
export KUBECONFIG
# Builds and tests run the binary; keep the first-run welcome for real use.
export K8G_NO_WELCOME = 1

.PHONY: build image-binary test race vet fmt fmt-check check smoke helm-check image lab-up lab-apply e2e lab-down lint sbom checksums
build:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/k8g ./cmd/k8g
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/k8g-operator ./cmd/k8g-operator
fmt:
	gofmt -w cmd internal tests
fmt-check:
	@test -z "$$(gofmt -l cmd internal tests)" || (gofmt -l cmd internal tests; exit 1)
test:
	$(GO) test ./...
race:
	$(GO) test -race ./...
vet:
	$(GO) vet ./...
lint:
	$(GO) run honnef.co/go/tools/cmd/staticcheck@2026.2.1 ./...
# G304 (file path from a variable) is excluded: such paths come from flags,
# config or chart mounts, which the threat model trusts. Paths from untrusted
# content (cloned repositories, runbook trees) use os.Root. Other accepted
# findings carry a #nosec comment with the reason.
GOSEC_VERSION ?= v2.31.0
.PHONY: security
security:
	$(GO) run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet -exclude-generated -exclude=G304 ./...
.PHONY: privacy-check
check: fmt-check vet lint test test-evaluation privacy-check build smoke
privacy-check:
	python3 scripts/check-repo-privacy.py
smoke: build
	./bin/k8g version
	./bin/k8g --help >/dev/null
	./bin/k8g replay --file testdata/replay.json --llm off -o json >/dev/null
helm-check:
	$(HELM) lint --strict charts/k8g
	$(HELM) template k8g charts/k8g -n demo > /tmp/k8g-chart-job.yaml
	$(HELM) template k8g charts/k8g -n demo --set schedule='*/5 * * * *' > /tmp/k8g-chart-cron.yaml
	$(HELM) template k8g-api charts/k8g -n demo --set mode=api --set api.existingSecret=k8g-api-token > /tmp/k8g-chart-api.yaml
	$(HELM) template k8g-metrics charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=k8g-metrics-token > /tmp/k8g-chart-metrics.yaml
	$(HELM) template k8g-a2a charts/k8g -n demo --set mode=a2a --set a2a.existingSecret=k8g-a2a-token --set a2a.publicURL=http://k8g-a2a.demo.svc:8097/a2a > /tmp/k8g-chart-a2a.yaml
	$(HELM) template k8g-a2a-tls charts/k8g -n demo --set mode=a2a --set a2a.existingSecret=k8g-a2a-token --set a2a.publicURL=https://k8g-a2a.demo.svc:8097/a2a --set a2a.tls.enabled=true > /tmp/k8g-chart-a2a-tls.yaml
	$(HELM) template k8g-metrics-tls charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=k8g-metrics-token --set metrics.tls.enabled=true > /tmp/k8g-chart-metrics-tls.yaml
	$(HELM) template k8g-netpol charts/k8g -n demo --set networkPolicy.enabled=true > /tmp/k8g-chart-netpol.yaml
	$(HELM) template k8g-nodeinsight charts/k8g -n demo --set nodeInsight.enabled=true > /tmp/k8g-chart-nodeinsight.yaml
	$(HELM) template k8g-storageinsight charts/k8g -n demo --set storageInsight.enabled=true > /tmp/k8g-chart-storageinsight.yaml
	$(HELM) template k8g-rbacinsight charts/k8g -n demo --set rbacInsight.enabled=true > /tmp/k8g-chart-rbacinsight.yaml
	! grep -q -- '--require-complete' /tmp/k8g-chart-job.yaml
	$(HELM) template k8g-op-remote charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s --set operator.remediation.remoteEndpoint=api.example.com | grep -q -- '--remediation-remote-endpoint=api.example.com'
	$(HELM) template k8g-sm charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=tok --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true --set 'metrics.serviceMonitor.secretReaders[0].name=alloy' --set 'metrics.serviceMonitor.secretReaders[0].namespace=observability' | grep -q 'name: k8g-sm-k8g-metrics-token-reader'
	! $(HELM) template k8g-sm charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=tok --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true | grep -q 'metrics-token-reader'
	$(HELM) template k8g-cil charts/k8g -n demo --set ciliumPolicies.enabled=true | grep -q -- '--include-cilium-policies'
	$(HELM) template k8g-cil charts/k8g -n demo --set ciliumPolicies.enabled=true | grep -q 'resources: \[ciliumclusterwidenetworkpolicies\]'
	$(HELM) template k8g-cal charts/k8g -n demo --set calicoPolicies.enabled=true | grep -q -- '--include-calico-policies'
	$(HELM) template k8g-cal charts/k8g -n demo --set calicoPolicies.enabled=true | grep -q 'resources: \[globalnetworkpolicies, tiers\]'
	$(HELM) template k8g-ant charts/k8g -n demo --set antreaPolicies.enabled=true | grep -q -- '--include-antrea-policies'
	$(HELM) template k8g-ant charts/k8g -n demo --set antreaPolicies.enabled=true | grep -q 'resources: \[clusternetworkpolicies, tiers\]'
	$(HELM) template k8g-cni charts/k8g -n demo --set networkPolicyInsight.enabled=true | grep -q 'resourceNames: \[aws-node, kindnet, calico-node'
	! $(HELM) template k8g-cni charts/k8g -n demo | grep -q -- 'cni-reader\|include-cilium-policies\|include-calico-policies\|include-antrea-policies\|projectcalico\|antrea.io'
	$(HELM) template k8g-op-signer charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s --set operator.remediation.signerConfigFile=signer.json | grep -q -- '--remediation-signer-config=/etc/k8g-remediation/signer.json'
	! $(HELM) template k8g-op-signer charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s --set operator.remediation.signerConfigFile=signer.json | grep -q -- '--remediation-key'
	$(HELM) template k8g-op-mc-signer charts/k8g -n demo --set operator.enabled=true --set operator.clusters[0].name=a --set operator.clusters[0].inCluster=true --set operator.clusters[0].remediation.existingSecret=s --set operator.clusters[0].remediation.policyFile=policy.json --set operator.clusters[0].remediation.signerConfigFile=signer.json --set operator.clusters[0].remediation.executorKubeconfigFile=e --set operator.clusters[0].remediation.verifierKubeconfigFile=v --set operator.clusters[0].remediation.context=c --set operator.clusters[0].remediation.statePVC.existingClaim= --set operator.clusters[0].remediation.statePVC.mountPath= | grep -q '"signerConfigPath":"/etc/k8g-clusters/a/remediation/signer.json"'
	! $(HELM) template k8g-op-mc-nokey charts/k8g -n demo --set operator.enabled=true --set operator.clusters[0].name=a --set operator.clusters[0].inCluster=true --set operator.clusters[0].remediation.existingSecret=s --set operator.clusters[0].remediation.policyFile=policy.json --set operator.clusters[0].remediation.executorKubeconfigFile=e --set operator.clusters[0].remediation.verifierKubeconfigFile=v --set operator.clusters[0].remediation.context=c --set operator.clusters[0].remediation.statePVC.existingClaim= --set operator.clusters[0].remediation.statePVC.mountPath= >/dev/null 2>&1
	! $(HELM) template k8g-op-remote-bad charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s --set operator.remediation.remoteEndpoint=https://x/y >/dev/null 2>&1
	$(HELM) template k8g-api-probes charts/k8g -n demo --set mode=api --set api.existingSecret=s --set api.probes.lokiEndpoint=http://loki.observability.svc:3100 --set api.probes.tempoEndpoint=http://tempo.observability.svc:3200 | grep -q -- '--tempo-endpoint=http://tempo.observability.svc:3200'
	$(HELM) template k8g-cpr charts/k8g -n demo --set clusterPolicyReports.enabled=true | grep -q -- '--include-cluster-policy-reports'
	$(HELM) template k8g-cpr charts/k8g -n demo --set clusterPolicyReports.enabled=true | grep -q 'resources: \[clusterpolicyreports\]'
	$(HELM) template k8g-prom charts/k8g -n demo --set prometheusProbe.endpoint=http://mimir-gateway.observability.svc/prometheus | grep -q -- '--prometheus-endpoint=http://mimir-gateway.observability.svc/prometheus'
	! $(HELM) template k8g-prom-bad charts/k8g -n demo --set prometheusProbe.endpoint=ftp://x >/dev/null 2>&1
	$(HELM) template k8g-full charts/k8g -n demo --set nodeInsight.enabled=true --set storageInsight.enabled=true --set rbacInsight.enabled=true | grep -q -- '--require-complete'
	$(HELM) template k8g-certmanager charts/k8g -n demo --set certManager.enabled=true > /tmp/k8g-chart-certmanager.yaml
	$(HELM) template k8g-policyreports charts/k8g -n demo --set policyReports.enabled=true > /tmp/k8g-chart-policyreports.yaml
	$(HELM) template k8g-trivyreports charts/k8g -n demo --set trivyReports.enabled=true > /tmp/k8g-chart-trivyreports.yaml
	$(HELM) template k8g-gatewayapi charts/k8g -n demo --set gatewayAPI.enabled=true > /tmp/k8g-chart-gatewayapi.yaml
	$(HELM) template k8g-vpa charts/k8g -n demo --set vpa.enabled=true > /tmp/k8g-chart-vpa.yaml
	$(HELM) template k8g-gatekeeper charts/k8g -n demo --set gatekeeperConstraints.enabled=true > /tmp/k8g-chart-gatekeeper.yaml
	$(HELM) template k8g-guardian charts/k8g -n demo --set guardianWebhook.enabled=true > /tmp/k8g-chart-guardianwebhook.yaml
	$(HELM) template k8g-guardian-crd charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.policyCRD.enabled=true --set guardianWebhook.policyCRD.namespace=demo --set guardianWebhook.policyCRD.name=default > /tmp/k8g-chart-guardianwebhook-crd.yaml
	$(HELM) template k8g-dashboard charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=k8g-metrics-token --set metrics.grafanaDashboard.enabled=true | grep -q 'grafana_dashboard: "1"'
	! $(HELM) template k8g-dashboard-off charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=k8g-metrics-token | grep -q 'grafana_dashboard'
	$(HELM) template k8g-guardian-cm charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.certManager.enabled=true --api-versions cert-manager.io/v1/Certificate | grep -q 'cert-manager.io/inject-ca-from: demo/'
	! $(HELM) template k8g-guardian-cm charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.certManager.enabled=true --api-versions cert-manager.io/v1/Certificate | grep -q 'caBundle:'
	! $(HELM) template k8g-guardian-cm-absent charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.certManager.enabled=true >/dev/null 2>&1
	$(HELM) template k8g-op-probes charts/k8g -n demo --set operator.enabled=true --set operator.probes.lokiEndpoint=http://loki.observability.svc:3100 | grep -q -- '--loki-endpoint=http://loki.observability.svc:3100'
	$(HELM) template k8g-op-audit charts/k8g -n demo --set operator.enabled=true --set operator.auditSink.url=https://audit.example.com/k8g --set operator.auditSink.existingSecret=audit | grep -q -- '--remediation-audit-sink-url=https://audit.example.com/k8g'
	! $(HELM) template k8g-op-audit-http charts/k8g -n demo --set operator.enabled=true --set operator.auditSink.url=http://audit.example.com/k8g --set operator.auditSink.existingSecret=audit >/dev/null 2>&1
	$(HELM) template k8g-op-mc-audit charts/k8g -n demo --set operator.enabled=true --set operator.clusters[0].name=a --set operator.clusters[0].inCluster=true --set operator.auditSink.url=https://audit.example.com/k8g --set operator.auditSink.existingSecret=audit | grep -q -- '--remediation-audit-sink-url=https://audit.example.com/k8g'
	test "$$($(HELM) template k8g-place charts/k8g -n demo --set operator.enabled=true --set guardianWebhook.enabled=true --set nodeSelector.role=infra --set 'tolerations[0].key=dedicated' --set 'tolerations[0].operator=Exists' | grep -c 'key: dedicated')" = 3
	$(HELM) template k8g-op-rbac charts/k8g -n demo --set operator.enabled=true | grep -A1 'resources: \[investigations\]' | grep -q 'verbs: \[create, update\]'
	$(HELM) template k8g-op-crd charts/k8g -n demo --include-crds --set operator.enabled=true | grep -A12 '^ *operation:$$' | grep -q -- '- raise-hpa-max'
	$(HELM) template k8g-op-crd charts/k8g -n demo --include-crds --set operator.enabled=true | grep -A12 '^ *operation:$$' | grep -q -- '- bump-memory-request'
	$(HELM) template k8g-op-hpa charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s | grep -A1 'resources: \[horizontalpodautoscalers\]' | grep -q 'verbs: \[get, list\]'
	! $(HELM) template k8g-op-hpa charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s | grep -A1 'horizontalpodautoscalers' | grep -q 'patch\|update'
	$(HELM) template k8g-op-kuma charts/k8g -n demo --set operator.enabled=true --set guardianWebhook.enabled=true | grep -c 'kuma.io/sidecar-injection: disabled' | grep -qx 3
	$(HELM) template k8g-sm-tls charts/k8g -n demo --api-versions monitoring.coreos.com/v1 --set mode=metrics --set metrics.existingSecret=s --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true --set metrics.tls.enabled=true --set metrics.listenAddress=0.0.0.0 | grep -q 'scheme: https'
	$(HELM) template k8g-sm-tls charts/k8g -n demo --api-versions monitoring.coreos.com/v1 --set mode=metrics --set metrics.existingSecret=s --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true --set metrics.tls.enabled=true --set metrics.listenAddress=0.0.0.0 --set 'metrics.serviceMonitor.secretReaders[0].name=alloy' --set 'metrics.serviceMonitor.secretReaders[0].namespace=o' | grep -A2 'resources: \[configmaps\]' | grep -q 'k8g-sm-tls-k8g-metrics-ca'
	! $(HELM) template k8g-sm-tls charts/k8g -n demo --api-versions monitoring.coreos.com/v1 --set mode=metrics --set metrics.existingSecret=s --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true --set metrics.tls.enabled=true --set metrics.listenAddress=0.0.0.0 --set 'metrics.serviceMonitor.secretReaders[0].name=alloy' --set 'metrics.serviceMonitor.secretReaders[0].namespace=o' | grep -q 'metrics-tls"\]'
	$(HELM) template k8g-logs charts/k8g -n demo --set log.level=debug --set log.format=json | grep -A1 'K8G_LOG_FORMAT' | grep -q '"json"'
	test "$$($(HELM) template k8g-env charts/k8g -n demo --set mode=api --set api.existingSecret=s | grep -c '^ *env:$$')" = 1
	$(HELM) template k8g-env charts/k8g -n demo --set mode=api --set api.existingSecret=s | grep -A6 '^ *env:$$' | grep -q K8G_STATE_DIR
	$(HELM) template k8g-env charts/k8g -n demo --set operator.enabled=true | grep -A8 'name: K8G_STATE_DIR' | grep -q K8G_LOG_LEVEL
image-binary:
	mkdir -p bin/image
	CGO_ENABLED=0 GOOS=linux GOARCH=$(IMAGE_GOARCH) $(GO) build -trimpath -o bin/image/k8g ./cmd/k8g
	CGO_ENABLED=0 GOOS=linux GOARCH=$(IMAGE_GOARCH) $(GO) build -trimpath -o bin/image/k8g-operator ./cmd/k8g-operator
image: build image-binary
	docker build -t $(IMAGE) .
sbom:
	mkdir -p .cache/sbom
	$(GO) run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.9.0 mod -json -output .cache/sbom/k8g.cdx.json .
# Release archives for every supported OS/arch, per-arch image build contexts
# and checksums under .cache/dist (local only; see scripts/dist.sh).
.PHONY: dist chart-package
VERSION ?=
dist: sbom
	VERSION="$(VERSION)" GO="$(GO)" ./scripts/dist.sh
# Packages the chart stamped with VERSION and CHART_IMAGE.
CHART_IMAGE ?= ghcr.io/luiscorreiaops/k8g
chart-package:
	HELM="$(HELM)" ./scripts/package-chart.sh "$(or $(VERSION),0.0.0-dev)" "$(CHART_IMAGE)"
checksums: build sbom
	mkdir -p .cache/release
	sha256sum bin/k8g bin/k8g-operator .cache/sbom/k8g.cdx.json > .cache/release/checksums.txt
	@echo "Wrote .cache/release/checksums.txt:"
	@cat .cache/release/checksums.txt
.PHONY: release-snapshot
GORELEASER_VERSION ?= v2.20.5
release-snapshot:
	$(GO) run github.com/goreleaser/goreleaser/v2@$(GORELEASER_VERSION) release --snapshot --clean
lab-up:
	mkdir -p .cache/lab
	$(KIND) create cluster --name k8g-lab --kubeconfig "$(KUBECONFIG)" --wait 120s$(if $(KIND_NODE_IMAGE), --image "$(KIND_NODE_IMAGE)")
lab-apply:
	./scripts/lab-apply.sh
e2e: build
	./scripts/e2e.sh
lab-down:
	$(KIND) delete cluster --name k8g-lab

.PHONY: contracts
PYTHON ?= python3
contracts: build
	$(PYTHON) scripts/validate-contracts.py

.PHONY: test-evaluation schema-compat
test-evaluation: schema-compat
	python3 -m unittest discover -s scripts -p 'test_*.py'
	python3 scripts/sync-derived-schemas.py --check
# Compares schemas/ with the latest v* tag (docs/adr/0002-schema-stability.md);
# SCHEMA_BASE=<ref> compares with another ref.
schema-compat:
	python3 scripts/check-schema-compat.py$(if $(SCHEMA_BASE), --base "$(SCHEMA_BASE)")

GO ?= go
HELM ?= helm
KIND ?= kind
IMAGE ?= k8g:dev
IMAGE_GOARCH ?= $(shell $(GO) env GOARCH)
KUBECONFIG ?= $(CURDIR)/.cache/lab/kubeconfig
export KUBECONFIG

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
	$(HELM) template k8g-certmanager charts/k8g -n demo --set certManager.enabled=true > /tmp/k8g-chart-certmanager.yaml
	$(HELM) template k8g-policyreports charts/k8g -n demo --set policyReports.enabled=true > /tmp/k8g-chart-policyreports.yaml
	$(HELM) template k8g-trivyreports charts/k8g -n demo --set trivyReports.enabled=true > /tmp/k8g-chart-trivyreports.yaml
	$(HELM) template k8g-gatewayapi charts/k8g -n demo --set gatewayAPI.enabled=true > /tmp/k8g-chart-gatewayapi.yaml
	$(HELM) template k8g-vpa charts/k8g -n demo --set vpa.enabled=true > /tmp/k8g-chart-vpa.yaml
	$(HELM) template k8g-gatekeeper charts/k8g -n demo --set gatekeeperConstraints.enabled=true > /tmp/k8g-chart-gatekeeper.yaml
	$(HELM) template k8g-guardian charts/k8g -n demo --set guardianWebhook.enabled=true > /tmp/k8g-chart-guardianwebhook.yaml
	$(HELM) template k8g-guardian-crd charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.policyCRD.enabled=true --set guardianWebhook.policyCRD.namespace=demo --set guardianWebhook.policyCRD.name=default > /tmp/k8g-chart-guardianwebhook-crd.yaml
image-binary:
	mkdir -p bin/image
	CGO_ENABLED=0 GOOS=linux GOARCH=$(IMAGE_GOARCH) $(GO) build -trimpath -o bin/image/k8g ./cmd/k8g
	CGO_ENABLED=0 GOOS=linux GOARCH=$(IMAGE_GOARCH) $(GO) build -trimpath -o bin/image/k8g-operator ./cmd/k8g-operator
image: build image-binary
	docker build -t $(IMAGE) .
sbom:
	mkdir -p .cache/sbom
	$(GO) run github.com/CycloneDX/cyclonedx-gomod/cmd/cyclonedx-gomod@v1.9.0 mod -json -output .cache/sbom/k8g.cdx.json .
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
	$(KIND) create cluster --name k8g-lab --kubeconfig "$(KUBECONFIG)" --wait 120s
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

.PHONY: test-evaluation
test-evaluation:
	python3 -m unittest discover -s scripts -p test_evaluate_incidents.py
	python3 scripts/sync-derived-schemas.py --check

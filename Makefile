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
export K8G_NO_WELCOME = 1

.PHONY: build image-binary test race vet fmt fmt-check check smoke helm-check image lab-up lab-apply e2e lab-down lint sbom checksums
build:
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/k8g ./cmd/k8g
	CGO_ENABLED=0 $(GO) build -trimpath -o bin/k8g-operator ./cmd/k8g-operator
fmt:
	gofmt -w cmd internal tests skills
fmt-check:
	@test -z "$$(gofmt -l cmd internal tests skills)" || (gofmt -l cmd internal tests skills; exit 1)
test:
	$(GO) test ./...
race:
	$(GO) test -race ./...
vet:
	$(GO) vet ./...
STATICCHECK_VERSION ?= 2026.2.2
lint:
	$(GO) run honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION) ./...
# G304 (file path from a variable) is excluded: such paths come from flags,
# config or chart mounts, which the threat model trusts. Paths from untrusted
# content (cloned repositories, runbook trees) use os.Root. Other accepted
# findings carry a #nosec comment with the reason.
GOSEC_VERSION ?= v2.31.0
.PHONY: security
security:
	$(GO) run github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION) -quiet -exclude-generated -exclude=G304 ./...
# analysis-tools builds the pinned staticcheck and gosec ahead of lint and
# security, from the same versions, so a module proxy or build failure shows
# as its own step instead of as a finding. lint and security reuse the build
# cache it fills.
.PHONY: analysis-tools
analysis-tools:
	GOBIN=$(CURDIR)/.cache/analysis-tools $(GO) install honnef.co/go/tools/cmd/staticcheck@$(STATICCHECK_VERSION)
	GOBIN=$(CURDIR)/.cache/analysis-tools $(GO) install github.com/securego/gosec/v2/cmd/gosec@$(GOSEC_VERSION)
.PHONY: privacy-check llms-check
check: fmt-check vet lint test test-evaluation privacy-check llms-check build smoke
# ci and ci-fast run what the CI workflow runs, with the command list read
# out of .github/workflows/ci.yaml at run time so the two cannot drift.
# ci-fast is the jobs that need no cluster; ci adds the end-to-end jobs and
# needs the kind lab up and KUBECONFIG set. Neither replaces a green CI run:
# a local pass is a local pass.
.PHONY: ci ci-fast hooks
ci-fast:
	$(PYTHON) scripts/ci-local.py --group fast
ci:
	$(PYTHON) scripts/ci-local.py --group all
# hooks installs the pre-push gate in .githooks (git does not version hooks).
hooks:
	git config core.hooksPath .githooks
	@echo "pre-push gate installed; 'git config --unset core.hooksPath' removes it"
privacy-check:
	python3 scripts/check-repo-privacy.py
llms-check:
	python3 scripts/check-llms-txt.py
smoke: build
	./bin/k8g version
	./bin/k8g --help >/dev/null
	./bin/k8g replay --file testdata/replay.json --llm off -o json >/dev/null
# Persistent remediation state, required whenever remediation is enabled.
OP_REM_STATE = --set operator.remediation.statePVC.existingClaim=st --set operator.remediation.statePVC.mountPath=/var/lib/k8g-remediation
# One external analyzer sidecar for the chart checks.
EXT_ANALYZER = --set-json 'externalAnalyzers.analyzers=[{"name":"owner-label","image":"registry.example.com/owner-label@sha256:0000000000000000000000000000000000000000000000000000000000000000"}]'
LEARNED := --set learned.enabled=true --set learned.existingClaim=packs
# The learned sidecar and two external analyzer sidecars, for the socket
# isolation checks. SIDECAR prints one container's block of the rendered
# file, a mktemp file named by the recipe's shell variable f.
SIDECARS := $(LEARNED) --set-json 'externalAnalyzers.analyzers=[{"name":"a","image":"x"},{"name":"b","image":"y"}]'
SIDECAR = awk '/^ *- name: $(1)$$/{p=1} p{print} p&&/^ *resources:/{exit}' "$$f"
LEARNED_BUILD := --set prometheusProbe.endpoint=http://prometheus:9090 --set learned.build.schedule='0 3 * * 0' --set learned.build.timezone=America/Sao_Paulo --set-json 'learned.build.series=["restarts=sum(increase(kube_pod_container_status_restarts_total[1h]))"]'
helm-check:
	$(HELM) lint --strict charts/k8g
	$(HELM) template k8g charts/k8g -n demo > /tmp/k8g-chart-job.yaml
	$(HELM) template k8g charts/k8g -n demo --set schedule='*/5 * * * *' > /tmp/k8g-chart-cron.yaml
	$(HELM) template k8g-api charts/k8g -n demo --set mode=api --set api.existingSecret=k8g-api-token > /tmp/k8g-chart-api.yaml
	$(HELM) template k8g-metrics charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=k8g-metrics-token > /tmp/k8g-chart-metrics.yaml
	$(HELM) template k8g-a2a charts/k8g -n demo --set mode=a2a --set a2a.existingSecret=k8g-a2a-token --set a2a.publicURL=http://k8g-a2a.demo.svc:8097/a2a > /tmp/k8g-chart-a2a.yaml
	$(HELM) template k8g-a2a-tls charts/k8g -n demo --set mode=a2a --set a2a.existingSecret=k8g-a2a-token --set a2a.publicURL=https://k8g-a2a.demo.svc:8097/a2a --set a2a.tls.enabled=true > /tmp/k8g-chart-a2a-tls.yaml
	$(HELM) template k8g-metrics-tls charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=k8g-metrics-token --set metrics.tls.enabled=true > /tmp/k8g-chart-metrics-tls.yaml
	$(HELM) template k8g-otlp charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=k8g-otlp-token --set otlpReceive.incidentsPVC.existingClaim=k8g-incidents > /tmp/k8g-chart-otlp.yaml
	grep -q -- '--incidents-db=/var/lib/k8g-incidents/incidents.db' /tmp/k8g-chart-otlp.yaml
	grep -q 'claimName: "k8g-incidents"' /tmp/k8g-chart-otlp.yaml
	grep -q 'type: Recreate' /tmp/k8g-chart-otlp.yaml
	$(HELM) template k8g-np-from charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=s --set metrics.service.enabled=true --set metrics.listenAddress=0.0.0.0 --set metrics.tls.enabled=true --set networkPolicy.enabled=true --set-json 'networkPolicy.ingressFrom=[{"namespaceSelector":{"matchLabels":{"kubernetes.io/metadata.name":"monitoring"}}}]' | grep -q 'kubernetes.io/metadata.name: monitoring'
	$(HELM) template k8g-op-recreate charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) | grep -q 'type: Recreate'
	! $(HELM) template k8g-op-rolling charts/k8g -n demo --set operator.enabled=true | grep -q 'type: Recreate'
	$(HELM) template k8g-op-ns charts/k8g -n demo --set operator.enabled=true --set operator.namespace=shop > /tmp/k8g-chart-op-ns.yaml
	grep -B1 -A3 'name: k8g-op-ns-k8g-operator-collect' /tmp/k8g-chart-op-ns.yaml | grep -q 'namespace: shop'
	! awk '/^kind: ClusterRole$$/,/^---/' /tmp/k8g-chart-op-ns.yaml | grep -q 'pods'
	$(HELM) template k8g-op-all charts/k8g -n demo --set operator.enabled=true | awk '/^kind: ClusterRole$$/,/^---/' | grep -q 'pods'
# The kubelet gives a state volume the Pod's fsGroup with group rw; the
# operator accepts that only for the group the chart declares.
	$(HELM) template k8g-op-recreate charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) | grep -q -- '--remediation-state-group-id=65532'
	! $(HELM) template k8g-op-rolling charts/k8g -n demo --set operator.enabled=true | grep -q -- '--remediation-state-group-id'
# The receiver speaks plain HTTP, so a routable listen address must say so.
	! $(HELM) template k8g-otlp charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s --set otlpReceive.incidentsPVC.existingClaim=c --set otlpReceive.listenAddress=0.0.0.0 >/dev/null 2>&1
	$(HELM) template k8g-otlp charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s --set otlpReceive.incidentsPVC.existingClaim=c --set otlpReceive.listenAddress=0.0.0.0 --set otlpReceive.allowPlaintextListen=true --set otlpReceive.service.enabled=true | grep -q 'allow-nonloopback-bind'
# A receiver with nothing watching it synchronously must persist what it finds.
	! $(HELM) template k8g-otlp charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s >/dev/null 2>&1
	$(HELM) template k8g-otlp-tls charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s --set otlpReceive.incidentsPVC.existingClaim=c --set otlpReceive.listenAddress=0.0.0.0 --set otlpReceive.tls.enabled=true > /tmp/k8g-chart-otlp-tls.yaml
	grep -q -- '--tls-cert-file=/etc/k8g-otlp-tls/tls.crt' /tmp/k8g-chart-otlp-tls.yaml
	grep -q -- '--tls-trust-file=/etc/k8g-otlp-tls/ca.crt' /tmp/k8g-chart-otlp-tls.yaml
	! grep -q -- '--allow-plaintext-listen' /tmp/k8g-chart-otlp-tls.yaml
	! $(HELM) template k8g-otlp-tls charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s --set otlpReceive.incidentsPVC.existingClaim=c --set otlpReceive.listenAddress=0.0.0.0 --set otlpReceive.tls.enabled=true --set otlpReceive.allowPlaintextListen=true >/dev/null 2>&1
	! $(HELM) template k8g-otlp-ip charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s --set otlpReceive.incidentsPVC.existingClaim=c --set otlpReceive.listenAddress=10.0.0.5 --set otlpReceive.allowPlaintextListen=true >/dev/null 2>&1
	! $(HELM) template k8g-metrics-ip charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=s --set metrics.listenAddress=10.0.0.5 --set metrics.tls.enabled=true >/dev/null 2>&1
	! $(HELM) template k8g-a2a-ip charts/k8g -n demo --set mode=a2a --set a2a.existingSecret=s --set a2a.publicURL=https://a.demo.svc/a2a --set a2a.listenAddress=10.0.0.5 --set a2a.tls.enabled=true >/dev/null 2>&1
# A routable receiver behind a NetworkPolicy must still be reachable on its
# port, and ServiceAccount tokens need the TokenReview grant to be verified.
	$(HELM) template k8g-otlp charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s --set otlpReceive.incidentsPVC.existingClaim=c --set otlpReceive.listenAddress=0.0.0.0 --set otlpReceive.allowPlaintextListen=true --set otlpReceive.service.enabled=true --set networkPolicy.enabled=true > /tmp/k8g-chart-otlp-netpol.yaml
	grep -A3 '^  ingress:' /tmp/k8g-chart-otlp-netpol.yaml | grep -q 'port: 8098'
	$(HELM) template k8g-otlp charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s --set otlpReceive.incidentsPVC.existingClaim=c --set otlpReceive.serviceAccountAuth=true | grep -q 'resources: \[tokenreviews\]'
	! $(HELM) template k8g-otlp charts/k8g -n demo --set mode=otlp-receive --set otlpReceive.existingSecret=s --set otlpReceive.incidentsPVC.existingClaim=c | grep -q tokenreviews
	$(HELM) template k8g-netpol charts/k8g -n demo --set networkPolicy.enabled=true > /tmp/k8g-chart-netpol.yaml
	$(HELM) template k8g-nodeinsight charts/k8g -n demo --set nodeInsight.enabled=true > /tmp/k8g-chart-nodeinsight.yaml
	$(HELM) template k8g-storageinsight charts/k8g -n demo --set storageInsight.enabled=true > /tmp/k8g-chart-storageinsight.yaml
	$(HELM) template k8g-rbacinsight charts/k8g -n demo --set rbacInsight.enabled=true > /tmp/k8g-chart-rbacinsight.yaml
	! grep -q -- '--require-complete' /tmp/k8g-chart-job.yaml
	$(HELM) template k8g-op-remote charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) --set operator.remediation.remoteEndpoint=api.example.com --set operator.auditSink.url=https://audit.example.com/k8g --set operator.auditSink.existingSecret=as | grep -q -- '--remediation-remote-endpoint=api.example.com'
	# A remote endpoint needs an audit sink unless it is declared off.
	! $(HELM) template k8g-op-remote-nosink charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) --set operator.remediation.remoteEndpoint=api.example.com >/dev/null 2>&1
	$(HELM) template k8g-op-remote-sinkoff charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) --set operator.remediation.remoteEndpoint=api.example.com --set operator.auditSink.required=off | grep -q -- '--remediation-require-audit-sink=off'
	! $(HELM) template k8g-op-sink-on charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) --set operator.auditSink.required=on >/dev/null 2>&1
	$(HELM) template k8g-op-guard-on charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) --set operator.clusterGuard.required=on | grep -q -- '--remediation-require-cluster-guard=on'
	! $(HELM) template k8g-op-guard-default charts/k8g -n demo --set operator.enabled=true | grep -q -- '--remediation-require-cluster-guard'
	! $(HELM) template k8g-op-guard-bad charts/k8g -n demo --set operator.enabled=true --set operator.clusterGuard.required=maybe >/dev/null 2>&1
	$(HELM) template k8g-sm charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=tok --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true --set 'metrics.serviceMonitor.secretReaders[0].name=alloy' --set 'metrics.serviceMonitor.secretReaders[0].namespace=observability' | grep -q 'name: k8g-sm-k8g-metrics-token-reader'
	! $(HELM) template k8g-sm charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=tok --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true | grep -q 'metrics-token-reader'
	$(HELM) template k8g-cil charts/k8g -n demo --set ciliumPolicies.enabled=true | grep -q -- '--include-cilium-policies'
	$(HELM) template k8g-cil charts/k8g -n demo --set ciliumPolicies.enabled=true | grep -q 'resources: \[ciliumclusterwidenetworkpolicies\]'
	$(HELM) template k8g-cal charts/k8g -n demo --set calicoPolicies.enabled=true | grep -q -- '--include-calico-policies'
	$(HELM) template k8g-cal charts/k8g -n demo --set calicoPolicies.enabled=true | grep -q 'resources: \[globalnetworkpolicies, tiers\]'
	$(HELM) template k8g-ant charts/k8g -n demo --set antreaPolicies.enabled=true | grep -q -- '--include-antrea-policies'
	$(HELM) template k8g-ant charts/k8g -n demo --set antreaPolicies.enabled=true | grep -q 'resources: \[clusternetworkpolicies, tiers\]'
	$(HELM) template k8g-cni charts/k8g -n demo --set networkPolicyInsight.enabled=true | grep -q 'resourceNames: \[aws-node, kindnet, calico-node'
	$(HELM) template k8g-cni charts/k8g -n demo --set networkPolicyInsight.enabled=true | grep -q 'resourceNames: \[calico-node\]'
	! $(HELM) template k8g-cni charts/k8g -n demo | grep -q -- 'cni-reader\|include-cilium-policies\|include-calico-policies\|include-antrea-policies\|projectcalico\|antrea.io'
	$(HELM) template k8g-op-signer charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) --set operator.remediation.signerConfigFile=signer.json | grep -q -- '--remediation-signer-config=/etc/k8g-remediation/signer.json'
	! $(HELM) template k8g-op-signer charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) --set operator.remediation.signerConfigFile=signer.json | grep -q -- '--remediation-key'
	$(HELM) template k8g-op-mc-signer charts/k8g -n demo --set operator.enabled=true --set operator.clusters[0].name=a --set operator.clusters[0].inCluster=true --set operator.clusters[0].remediation.existingSecret=s --set operator.clusters[0].remediation.policyFile=policy.json --set operator.clusters[0].remediation.signerConfigFile=signer.json --set operator.clusters[0].remediation.executorKubeconfigFile=e --set operator.clusters[0].remediation.verifierKubeconfigFile=v --set operator.clusters[0].remediation.context=c --set operator.clusters[0].remediation.statePVC.existingClaim=st --set operator.clusters[0].remediation.statePVC.mountPath=/var/lib/k8g-remediation | grep -q '"signerConfigPath":"/etc/k8g-clusters/a/remediation/signer.json"'
	! $(HELM) template k8g-op-mc-nokey charts/k8g -n demo --set operator.enabled=true --set operator.clusters[0].name=a --set operator.clusters[0].inCluster=true --set operator.clusters[0].remediation.existingSecret=s --set operator.clusters[0].remediation.policyFile=policy.json --set operator.clusters[0].remediation.executorKubeconfigFile=e --set operator.clusters[0].remediation.verifierKubeconfigFile=v --set operator.clusters[0].remediation.context=c --set operator.clusters[0].remediation.statePVC.existingClaim=st --set operator.clusters[0].remediation.statePVC.mountPath=/var/lib/k8g-remediation >/dev/null 2>&1
	! $(HELM) template k8g-op-remote-bad charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) --set operator.remediation.remoteEndpoint=https://x/y >/dev/null 2>&1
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
	$(HELM) template k8g-api-ph charts/k8g -n demo --set mode=api --set api.existingSecret=s --set api.probes.lokiEndpoint=http://loki.observability.svc:3100 --set-json 'api.probes.headers.loki={"X-Scope-OrgID":"team-a"}' | grep -q -- '"--loki-header=X-Scope-OrgID: team-a"'
	$(HELM) template k8g-api-ph charts/k8g -n demo --set mode=api --set api.existingSecret=s --set api.probes.lokiEndpoint=http://loki.observability.svc:3100 --set api.probes.headersSecret.existingSecret=ph --set api.probes.headersSecret.lokiKey=loki | grep -q -- '--loki-header-file=/etc/k8g-probe-headers/loki'
	$(HELM) template k8g-api-ph charts/k8g -n demo --set mode=api --set api.existingSecret=s --set api.probes.lokiEndpoint=http://loki.observability.svc:3100 --set api.probes.headersSecret.existingSecret=ph --set api.probes.headersSecret.lokiKey=loki | grep -A1 'secretName: "ph"' | grep -q 'defaultMode: 288'
	$(HELM) template k8g-op-ph charts/k8g -n demo --set operator.enabled=true --set operator.probes.tempoEndpoint=http://tempo.observability.svc:3200 --set operator.probes.headersSecret.existingSecret=ph --set operator.probes.headersSecret.tempoKey=tempo | grep -q -- '--tempo-header-file=/etc/k8g-probe-headers/tempo'
	$(HELM) template k8g-scan-ph charts/k8g -n demo --set prometheusProbe.endpoint=http://mimir-gateway.observability.svc/prometheus --set prometheusProbe.headersSecret.existingSecret=ph --set prometheusProbe.headersSecret.key=auth | grep -q -- '--prometheus-header-file=/etc/k8g-probe-headers/prometheus'
	$(HELM) template k8g-scan-ph charts/k8g -n demo --set prometheusProbe.endpoint=http://mimir-gateway.observability.svc/prometheus --set prometheusProbe.headersSecret.existingSecret=ph --set prometheusProbe.headersSecret.key=auth | grep -q 'fsGroup: 65532'
	! $(HELM) template k8g-scan-ph charts/k8g -n demo --set prometheusProbe.endpoint=http://mimir-gateway.observability.svc/prometheus | grep -q 'fsGroup\|probe-headers'
# A Secret without the world-read bit is readable by the non-root UID only
# through the Pod's fsGroup; check every render, plus one with the webhook
# and a remote operator cluster.
	$(HELM) template k8g charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.replicas=2 --set operator.enabled=true --set 'operator.clusters[0].name=a' --set 'operator.clusters[0].inCluster=true' --set 'operator.clusters[1].name=b' --set 'operator.clusters[1].kubeconfigSecret=b-kc' > /tmp/k8g-chart-secret-access.yaml
	python3 scripts/check-chart-secret-access.py /tmp/k8g-chart-*.yaml
# Enforcement that fails open says so (NOTES renders only against a
# cluster, so the condition is checked in the template).
	grep -q 'if and (eq .Values.guardianWebhook.mode "enforce") (eq .Values.guardianWebhook.failurePolicy "Ignore")' charts/k8g/templates/NOTES.txt
	! $(HELM) template k8g-api-ph-auth charts/k8g -n demo --set mode=api --set api.existingSecret=s --set api.probes.lokiEndpoint=http://loki.observability.svc:3100 --set-json 'api.probes.headers.loki={"Authorization":"Bearer x"}' >/dev/null 2>&1
	! $(HELM) template k8g-op-ph-noendpoint charts/k8g -n demo --set operator.enabled=true --set-json 'operator.probes.headers.tempo={"X-Scope-OrgID":"team-a"}' >/dev/null 2>&1
	! $(HELM) template k8g-op-ph-nosecret charts/k8g -n demo --set operator.enabled=true --set operator.probes.tempoEndpoint=http://tempo.observability.svc:3200 --set operator.probes.headersSecret.tempoKey=tempo >/dev/null 2>&1
	! $(HELM) template k8g-scan-ph-crlf charts/k8g -n demo --set prometheusProbe.endpoint=http://p --set-json 'prometheusProbe.headers={"X-Scope-OrgID":"a\r\nX: b"}' >/dev/null 2>&1
	$(HELM) template k8g-op-audit charts/k8g -n demo --set operator.enabled=true --set operator.auditSink.url=https://audit.example.com/k8g --set operator.auditSink.existingSecret=audit | grep -q -- '--remediation-audit-sink-url=https://audit.example.com/k8g'
	! $(HELM) template k8g-op-audit-http charts/k8g -n demo --set operator.enabled=true --set operator.auditSink.url=http://audit.example.com/k8g --set operator.auditSink.existingSecret=audit >/dev/null 2>&1
	$(HELM) template k8g-op-mc-audit charts/k8g -n demo --set operator.enabled=true --set operator.clusters[0].name=a --set operator.clusters[0].inCluster=true --set operator.auditSink.url=https://audit.example.com/k8g --set operator.auditSink.existingSecret=audit | grep -q -- '--remediation-audit-sink-url=https://audit.example.com/k8g'
	test "$$($(HELM) template k8g-place charts/k8g -n demo --set operator.enabled=true --set guardianWebhook.enabled=true --set nodeSelector.role=infra --set 'tolerations[0].key=dedicated' --set 'tolerations[0].operator=Exists' | grep -c 'key: dedicated')" = 3
	$(HELM) template k8g-op-rbac charts/k8g -n demo --set operator.enabled=true | grep -A1 'resources: \[investigations\]' | grep -q 'verbs: \[create, update\]'
	$(HELM) template k8g-op-crd charts/k8g -n demo --include-crds --set operator.enabled=true | grep -A12 '^ *operation:$$' | grep -q -- '- raise-hpa-max'
	$(HELM) template k8g-op-crd charts/k8g -n demo --include-crds --set operator.enabled=true | grep -A12 '^ *operation:$$' | grep -q -- '- bump-memory-request'
	$(HELM) template k8g-op-hpa charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) | grep -A1 'resources: \[horizontalpodautoscalers\]' | grep -q 'verbs: \[get, list\]'
	! $(HELM) template k8g-op-hpa charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s $(OP_REM_STATE) | grep -A1 'horizontalpodautoscalers' | grep -q 'patch\|update'
	$(HELM) template k8g-op-kuma charts/k8g -n demo --set operator.enabled=true --set guardianWebhook.enabled=true | grep -c 'kuma.io/sidecar-injection: disabled' | grep -qx 3
	$(HELM) template k8g-sm-tls charts/k8g -n demo --api-versions monitoring.coreos.com/v1 --set mode=metrics --set metrics.existingSecret=s --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true --set metrics.tls.enabled=true --set metrics.listenAddress=0.0.0.0 | grep -q 'scheme: https'
	$(HELM) template k8g-sm-tls charts/k8g -n demo --api-versions monitoring.coreos.com/v1 --set mode=metrics --set metrics.existingSecret=s --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true --set metrics.tls.enabled=true --set metrics.listenAddress=0.0.0.0 --set 'metrics.serviceMonitor.secretReaders[0].name=alloy' --set 'metrics.serviceMonitor.secretReaders[0].namespace=o' | grep -A2 'resources: \[configmaps\]' | grep -q 'k8g-sm-tls-k8g-metrics-ca'
	! $(HELM) template k8g-sm-tls charts/k8g -n demo --api-versions monitoring.coreos.com/v1 --set mode=metrics --set metrics.existingSecret=s --set metrics.service.enabled=true --set metrics.serviceMonitor.enabled=true --set metrics.tls.enabled=true --set metrics.listenAddress=0.0.0.0 --set 'metrics.serviceMonitor.secretReaders[0].name=alloy' --set 'metrics.serviceMonitor.secretReaders[0].namespace=o' | grep -q 'metrics-tls"\]'
	! $(HELM) template k8g-plain charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=s --set metrics.listenAddress=0.0.0.0 >/dev/null 2>&1
	$(HELM) template k8g-plain charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=s --set metrics.listenAddress=0.0.0.0 --set metrics.allowPlaintextListen=true | grep -q -- '--allow-plaintext-listen=true'
	! $(HELM) template k8g-plain charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=s --set metrics.listenAddress=0.0.0.0 --set metrics.tls.enabled=true --set metrics.allowPlaintextListen=true >/dev/null 2>&1
	! $(HELM) template k8g-plain charts/k8g -n demo --set mode=metrics --set metrics.existingSecret=s --set metrics.listenAddress=0.0.0.0 --set metrics.tls.enabled=true | grep -q -- '--allow-plaintext-listen'
	! $(HELM) template k8g-plain charts/k8g -n demo --set mode=a2a --set a2a.existingSecret=s --set a2a.publicURL=http://k8g-a2a.demo.svc:8097/a2a --set a2a.listenAddress=0.0.0.0 >/dev/null 2>&1
	$(HELM) template k8g-plain charts/k8g -n demo --set mode=a2a --set a2a.existingSecret=s --set a2a.publicURL=http://k8g-a2a.demo.svc:8097/a2a --set a2a.listenAddress=0.0.0.0 --set a2a.allowPlaintextListen=true | grep -q -- '--allow-plaintext-listen=true'
	! $(HELM) template k8g-api-ph-key charts/k8g -n demo --set mode=api --set api.existingSecret=s --set api.probes.lokiEndpoint=http://loki.observability.svc:3100 --set-json 'api.probes.headers.loki={"X-API-Key":"x"}' >/dev/null 2>&1
	$(HELM) template k8g-logs charts/k8g -n demo --set log.level=debug --set log.format=json | grep -A1 'K8G_LOG_FORMAT' | grep -q '"json"'
	test "$$($(HELM) template k8g-env charts/k8g -n demo --set mode=api --set api.existingSecret=s | grep -c '^ *env:$$')" = 1
	$(HELM) template k8g-env charts/k8g -n demo --set mode=api --set api.existingSecret=s | grep -A6 '^ *env:$$' | grep -q K8G_STATE_DIR
	$(HELM) template k8g-env charts/k8g -n demo --set operator.enabled=true | grep -A8 'name: K8G_STATE_DIR' | grep -q K8G_LOG_LEVEL
	! $(HELM) template k8g-op-nostate charts/k8g -n demo --set operator.enabled=true --set operator.remediation.enabled=true --set operator.remediation.existingSecret=s >/dev/null 2>&1
	! $(HELM) template k8g-op-mc-nostate charts/k8g -n demo --set operator.enabled=true --set operator.clusters[0].name=a --set operator.clusters[0].inCluster=true --set operator.clusters[0].remediation.existingSecret=s --set operator.clusters[0].remediation.policyFile=policy.json --set operator.clusters[0].remediation.keyFile=k --set operator.clusters[0].remediation.executorKubeconfigFile=e --set operator.clusters[0].remediation.verifierKubeconfigFile=v --set operator.clusters[0].remediation.context=c >/dev/null 2>&1
	$(HELM) template k8g-op-res charts/k8g -n demo --set operator.enabled=true --set operator.resources.limits.memory=1Gi | grep -q 'memory: 1Gi'
	$(HELM) template k8g-guardian-res charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.resources.limits.memory=128Mi | grep -q 'memory: 128Mi'
	! $(HELM) template k8g-guardian-1 charts/k8g -n demo --set guardianWebhook.enabled=true | grep -q 'kind: PodDisruptionBudget'
	$(HELM) template k8g-guardian-ha charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.replicas=2 --set guardianWebhook.failurePolicy=Fail | grep -A4 'kind: PodDisruptionBudget' | grep -q 'minAvailable: 1'
	$(HELM) template k8g-guardian-mif charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.maxInFlight=16 | grep -q -- '--max-in-flight=16'
	$(HELM) template k8g-guardian-mif charts/k8g -n demo --set guardianWebhook.enabled=true | grep -A3 'name: GOMEMLIMIT' | grep -q 'resource: limits.memory'
	! $(HELM) template k8g-guardian-mif charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.maxInFlight=0 >/dev/null 2>&1
	test "$$($(HELM) template k8g-netpol-all charts/k8g -n demo --set networkPolicy.enabled=true --set operator.enabled=true --set guardianWebhook.enabled=true | grep -c '^kind: NetworkPolicy$$')" = 3
	$(HELM) template k8g-netpol-all charts/k8g -n demo --set networkPolicy.enabled=true --set guardianWebhook.enabled=true | grep -A20 'name: k8g-netpol-all-k8g-guardian-webhook$$' | grep -qx '  egress: \[\]'
	$(HELM) template k8g-netpol-all charts/k8g -n demo --set networkPolicy.enabled=true --set guardianWebhook.enabled=true --set 'networkPolicy.guardianWebhookFrom[0].ipBlock.cidr=10.0.0.0/16' | grep -A3 '^      from:$$' | grep -q 'cidr: 10.0.0.0/16'
	$(HELM) template k8g-netpol-all charts/k8g -n demo --set networkPolicy.enabled=true --set operator.enabled=true | grep -A14 'name: k8g-netpol-all-k8g-operator$$' | grep -q 'port: 8081'
	! $(HELM) template k8g-netpol-off charts/k8g -n demo --set operator.enabled=true --set guardianWebhook.enabled=true | grep -q 'kind: NetworkPolicy'
	$(HELM) template k8g-op-ha charts/k8g -n demo --set operator.enabled=true --set operator.replicas=2 | grep -A4 'kind: PodDisruptionBudget' | grep -q 'name: k8g-op-ha-k8g-operator'
	! $(HELM) template k8g-op-1 charts/k8g -n demo --set operator.enabled=true | grep -q 'kind: PodDisruptionBudget'
	! $(HELM) template k8g-op-ha charts/k8g -n demo --set operator.enabled=true --set operator.replicas=2 --set operator.podDisruptionBudget.minAvailable=2 >/dev/null 2>&1
	! $(HELM) template k8g-guardian-fail1 charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.failurePolicy=Fail >/dev/null 2>&1
	$(HELM) template k8g-guardian-safe charts/k8g -n demo --set guardianWebhook.enabled=true | grep -A1 '^  # enforce | shadow | disabled' | grep -q 'mode: shadow'
	$(HELM) template k8g-guardian-safe charts/k8g -n demo --set guardianWebhook.enabled=true --set 'guardianWebhook.excludeNamespaces[0]=kube-system' | grep -A6 'namespaceSelector:' | tr -d ' ' | grep -qx -- '-demo'
	$(HELM) template k8g-guardian-safe charts/k8g -n demo --set guardianWebhook.enabled=true --set 'guardianWebhook.excludeNamespaces[0]=kube-system' | grep -A7 'namespaceSelector:' | grep -q -- '- kube-system'
	! $(HELM) template k8g-guardian-wild charts/k8g -n demo --set guardianWebhook.enabled=true --set-json 'guardianWebhook.rules=[{"apiGroups":[""],"apiVersions":["v1"],"operations":["DELETE"],"resources":["*"]}]' >/dev/null 2>&1
	! $(HELM) template k8g-guardian-wild charts/k8g -n demo --set guardianWebhook.enabled=true --set-json 'guardianWebhook.rules=[{"apiGroups":["*"],"apiVersions":["v1"],"operations":["DELETE"],"resources":["deployments"]}]' >/dev/null 2>&1
	! $(HELM) template k8g-guardian-pdb-bad charts/k8g -n demo --set guardianWebhook.enabled=true --set guardianWebhook.replicas=2 --set guardianWebhook.podDisruptionBudget.minAvailable=2 >/dev/null 2>&1
	$(HELM) template k8g-netpol charts/k8g -n demo --set networkPolicy.enabled=true | grep -A1 '^  egress:$$' | grep -q -- '- {}'
	$(HELM) template k8g-netpol-egress charts/k8g -n demo --set networkPolicy.enabled=true --set 'networkPolicy.egress[0].ports[0].port=443' | grep -A2 '^  egress:$$' | grep -q 'port: 443'
	! $(HELM) template k8g-netpol-deny charts/k8g -n demo --set networkPolicy.enabled=true --set-json 'networkPolicy.egress=[]' >/dev/null 2>&1
	$(HELM) template k8g-digest charts/k8g -n demo --set image.digest=sha256:0000000000000000000000000000000000000000000000000000000000000000 | grep -q 'image: "k8g@sha256:0000000000000000000000000000000000000000000000000000000000000000"'
	$(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) | grep -q -- '--external-analyzer=owner-label=unix:///var/run/k8g-analyzers/owner-label/owner-label.sock'
	$(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) | grep -q -- '--external-analyzer-uid=owner-label=65540'
	! $(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) | grep -q -- '--external-analyzer-max-severity'
	$(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) --set externalAnalyzers.maxSeverity=critical | grep -q -- '--external-analyzer-max-severity=critical$$'
	! $(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) --set externalAnalyzers.maxSeverity=page >/dev/null 2>&1
	f=$$(mktemp) && trap 'rm -f "$$f"' EXIT && \
	$(HELM) template k8g-side charts/k8g -n demo $(SIDECARS) > "$$f" && \
	! grep -q 'name: external-analyzers$$' "$$f" && \
	for v in learned-socket analyzer-socket-a analyzer-socket-b; do test "$$(grep -c "name: $$v$$" "$$f")" = 3 && grep -A1 "^ *- name: $$v$$" "$$f" | grep -q 'emptyDir:' || exit 1; done && \
	$(call SIDECAR,analyzer-a) | grep -q 'name: analyzer-socket-a$$' && \
	$(call SIDECAR,analyzer-a) | grep -q 'runAsUser: 65540$$' && \
	! $(call SIDECAR,analyzer-a) | grep -q 'analyzer-socket-b\|learned-socket' && \
	$(call SIDECAR,analyzer-b) | grep -q 'name: analyzer-socket-b$$' && \
	$(call SIDECAR,analyzer-b) | grep -q 'runAsUser: 65541$$' && \
	! $(call SIDECAR,analyzer-b) | grep -q 'analyzer-socket-a\|learned-socket' && \
	$(call SIDECAR,learned) | grep -q 'name: learned-socket$$' && \
	$(call SIDECAR,learned) | grep -q 'runAsUser: 65532$$' && \
	! $(call SIDECAR,learned) | grep -q 'analyzer-socket-' && \
	$(call SIDECAR,scanner) | grep -q -- '--external-analyzer-uid=learned=65532$$' && \
	$(call SIDECAR,scanner) | grep -q -- '--external-analyzer-uid=a=65540$$' && \
	$(call SIDECAR,scanner) | grep -q -- '--external-analyzer-uid=b=65541$$' && \
	$(call SIDECAR,scanner) | grep -q -- '--external-analyzer=learned=unix:///var/run/k8g-analyzers/learned/socket/learned.sock$$' && \
	test "$$($(call SIDECAR,scanner) | grep -c 'name: learned-socket$$\|name: analyzer-socket-[ab]$$')" = 3
	$(HELM) template k8g-side charts/k8g -n demo $(LEARNED) --set-json 'externalAnalyzers.analyzers=[{"name":"a","image":"x","runAsUser":70001}]' | grep -q -- '--external-analyzer-uid=a=70001$$'
	! $(HELM) template k8g-side-dupuid charts/k8g -n demo --set-json 'externalAnalyzers.analyzers=[{"name":"a","image":"x"},{"name":"b","image":"y","runAsUser":65540}]' >/dev/null 2>&1
	! $(HELM) template k8g-side-scanneruid charts/k8g -n demo --set-json 'externalAnalyzers.analyzers=[{"name":"a","image":"x","runAsUser":65532}]' >/dev/null 2>&1
	! $(HELM) template k8g-side-learneduid charts/k8g -n demo $(LEARNED) --set learned.runAsUser=65533 >/dev/null 2>&1
	! $(HELM) template k8g-side-learnedname charts/k8g -n demo --set-json 'externalAnalyzers.analyzers=[{"name":"learned","image":"x"}]' >/dev/null 2>&1
	$(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) --set schedule='*/5 * * * *' | grep -A4 'name: analyzer-owner-label' | grep -q 'restartPolicy: Always'
	test "$$($(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) | grep -c 'automountServiceAccountToken: false')" = 2
	test "$$($(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) | grep -c 'name: kube-api-access')" = 2
	$(HELM) template k8g-ext charts/k8g -n demo $(EXT_ANALYZER) | grep -B3 'mountPath: /var/run/secrets/kubernetes.io/serviceaccount' | grep -q 'mountPath: /var/run/k8g-analyzers'
	! $(HELM) template k8g-ext-off charts/k8g -n demo | grep -q 'external-analyzer\|initContainers'
	! $(HELM) template k8g-ext-dup charts/k8g -n demo --set-json 'externalAnalyzers.analyzers=[{"name":"a","image":"x"},{"name":"a","image":"y"}]' >/dev/null 2>&1
	! $(HELM) template k8g-ext-bad charts/k8g -n demo --set-json 'externalAnalyzers.analyzers=[{"name":"A_b","image":"x"}]' >/dev/null 2>&1
	! $(HELM) template k8g-ext-timeout charts/k8g -n demo $(EXT_ANALYZER) --set externalAnalyzers.timeout=5m >/dev/null 2>&1
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) | grep -q -- '--external-analyzer=learned=unix:///var/run/k8g-analyzers/learned/socket/learned.sock'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) | grep -A3 'name: learned-packs' | grep -q 'readOnly: true'
	test "$$($(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) | grep -c 'mountPath: /var/lib/k8g-learned')" = 1
	test "$$($(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) | grep -c 'name: kube-api-access')" = 2
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) --set-json 'learned.disable=["routine:restarts"]' | grep -q -- '--disable=routine:restarts'
	! $(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) | grep -q 'kind: CronJob'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) | grep -q 'fsGroupChangePolicy: OnRootMismatch'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) | grep -q -- '- build$$'
	! $(HELM) template k8g-learned-noclaim charts/k8g -n demo --set learned.enabled=true >/dev/null 2>&1
	! $(HELM) template k8g-learned-noprom charts/k8g -n demo $(LEARNED) --set learned.build.schedule='0 3 * * 0' --set-json 'learned.build.series=["a=up"]' >/dev/null 2>&1
	! $(HELM) template k8g-learned-dup charts/k8g -n demo $(LEARNED) --set-json 'externalAnalyzers.analyzers=[{"name":"learned","image":"x"}]' >/dev/null 2>&1
	! $(HELM) template k8g-learned-bad charts/k8g -n demo $(LEARNED) --set-json 'learned.disable=["../x"]' >/dev/null 2>&1
	! $(HELM) template k8g-off charts/k8g -n demo --set learned.existingClaim=c | grep -q 'learned'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) | grep -q -- '--trust=off'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) | grep -q -- '--sign-key=off'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) --set learned.verify.mode=required --set-json 'learned.verify.publicKeys=["-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAg814geoh/iiOds0R7u8iuGpx6Bzxfo1QaNFB3UdPYas=\n-----END PUBLIC KEY-----"]' | grep -q -- '--trust=/etc/k8g-learned-trust/key-0.pub'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set learned.signing.mode=on --set learned.signing.existingSecret=k | grep -q -- '--sign-key=/etc/k8g-learned-key/learn.key'
	! $(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set learned.signing.mode=on --set learned.signing.existingSecret=k | grep -B2 -A8 'name: scanner' | grep -q 'learned-key'
	! $(HELM) template k8g-learned-nokeys charts/k8g -n demo $(LEARNED) --set learned.verify.mode=required >/dev/null 2>&1
	! $(HELM) template k8g-learned-keysoff charts/k8g -n demo $(LEARNED) --set-json 'learned.verify.publicKeys=["-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAg814geoh/iiOds0R7u8iuGpx6Bzxfo1QaNFB3UdPYas=\n-----END PUBLIC KEY-----"]' >/dev/null 2>&1
	! $(HELM) template k8g-learned-nosecret charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set learned.signing.mode=on >/dev/null 2>&1
	! $(HELM) template k8g-learned-secretoff charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set learned.signing.existingSecret=k >/dev/null 2>&1
	! $(HELM) template k8g-learned-badmode charts/k8g -n demo $(LEARNED) --set learned.verify.mode=maybe >/dev/null 2>&1
	! $(HELM) template k8g-learned-secretoff-nobuild charts/k8g -n demo $(LEARNED) --set learned.signing.existingSecret=k >/dev/null 2>&1
	! $(HELM) template k8g-learned-on-nobuild charts/k8g -n demo $(LEARNED) --set learned.signing.mode=on --set learned.signing.existingSecret=k >/dev/null 2>&1
	! $(HELM) template k8g-learned-notz charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set learned.build.timezone= >/dev/null 2>&1
	! $(HELM) template k8g-learned-localtz charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set learned.build.timezone=Local >/dev/null 2>&1
	! $(HELM) template k8g-learned-dupseries charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set-json 'learned.build.series=["a=up","a=down"]' >/dev/null 2>&1
	! $(HELM) template k8g-learned-badname charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set-json 'learned.build.series=["restarts-=up"]' >/dev/null 2>&1
	! $(HELM) template k8g-learned-explains charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set-json 'learned.build.explains=["other=pod.crash-loop"]' >/dev/null 2>&1
	! $(HELM) template k8g-learned-badkey charts/k8g -n demo $(LEARNED) --set learned.verify.mode=required --set-json 'learned.verify.publicKeys=["-----BEGIN PUBLIC KEY-----garbage"]' >/dev/null 2>&1
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) | grep -q -- '--timezone=America/Sao_Paulo'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) | grep -A30 'name: k8g-learned-k8g-learn$$' | grep -q 'automountServiceAccountToken: false'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set learned.signing.mode=on --set learned.signing.existingSecret=k | grep -q 'defaultMode: 288'
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) --set learned.verify.mode=required --set-json 'learned.verify.publicKeys=["-----BEGIN PUBLIC KEY-----\nMCowBQYDK2VwAyEAg814geoh/iiOds0R7u8iuGpx6Bzxfo1QaNFB3UdPYas=\n-----END PUBLIC KEY-----"]' | grep -q 'key-0.pub: '
	$(HELM) template k8g-learned charts/k8g -n demo $(LEARNED) $(LEARNED_BUILD) --set suspend=true | grep -A3 'name: k8g-learned-k8g-learn$$' | grep -q 'suspend: true'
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
# lab-up reuses an existing k8g-lab instead of failing on it. On a CI
# runner no cluster exists and this creates one; locally the e2e jobs run
# one after another on the same machine, and the second would otherwise die
# on "node(s) already exist". Use lab-down first for a clean lab.
lab-up:
	mkdir -p .cache/lab
	@if $(KIND) get clusters 2>/dev/null | grep -qx k8g-lab; then \
		echo "kind cluster k8g-lab already exists; reusing it (make lab-down recreates it)"; \
		$(KIND) export kubeconfig --name k8g-lab --kubeconfig "$(KUBECONFIG)"; \
	else \
		$(KIND) create cluster --name k8g-lab --kubeconfig "$(KUBECONFIG)" --wait 120s$(if $(KIND_NODE_IMAGE), --image "$(KIND_NODE_IMAGE)"); \
	fi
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

# Protobuf code for the external analyzer protocol (proto/). The tools run
# at pinned versions from the Go module proxy, so these targets need network
# access and are not part of `make check`; CI runs proto-check.
.PHONY: proto proto-check
BUF_VERSION ?= v1.76.0
PROTOC_GEN_GO_VERSION ?= v1.36.12
PROTOC_GEN_GO_GRPC_VERSION ?= v1.6.2
PROTO_BIN = $(CURDIR)/.cache/proto-bin
proto:
	GOBIN=$(PROTO_BIN) $(GO) install google.golang.org/protobuf/cmd/protoc-gen-go@$(PROTOC_GEN_GO_VERSION)
	GOBIN=$(PROTO_BIN) $(GO) install google.golang.org/grpc/cmd/protoc-gen-go-grpc@$(PROTOC_GEN_GO_GRPC_VERSION)
	cd proto && $(GO) run github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION) lint
	cd proto && PATH="$(PROTO_BIN):$$PATH" $(GO) run github.com/bufbuild/buf/cmd/buf@$(BUF_VERSION) generate
# Fails when the committed generated code differs from what `make proto`
# produces, including files it would add.
proto-check: proto
	git diff --exit-code -- internal/extanalyzer/analyzerpb
	git status --porcelain -- internal/extanalyzer/analyzerpb | (! grep -q .)

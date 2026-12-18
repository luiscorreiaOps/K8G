{{- define "k8g.name" -}}
{{- printf "%s-k8g" .Release.Name | trunc 52 | trimSuffix "-" -}}
{{- end -}}
{{/*
K8G never needs a service mesh data-plane proxy for its own outbound calls
(client-go talks to the Kubernetes API server directly). A one-shot Job must
never participate in a mesh that injects a sidecar which never exits on its
own (the classic "sidecar never exits, Job hangs forever" problem), so the
scan Job/CronJob's opt-out below is unconditional, not driven by Values.
Long-running Deployments (mode=api/metrics/a2a) can instead be configured via
.Values.meshInjection, since an operator may deliberately want the mesh's
sidecar present there -- for Istio and Linkerd this is what lets a
Service/ServiceMonitor reach a Pod that only ever binds its own loopback
address (confirmed for real: Linkerd's current native-sidecar inbound proxy
does transparently reach a 127.0.0.1-only listener). For Kuma specifically,
also validated for real, this reachability claim does NOT currently hold --
a Kuma-meshed metrics/api/a2a Pod likely still needs
0.0.0.0-listening to actually be reached through its sidecar, which conflicts
with this project's loopback-only-by-default design.

Kuma also requires `kuma.io/sidecar-injection` as a Pod LABEL, not just an
annotation (unlike Istio/Linkerd, which only ever look at annotations) --
confirmed for real: Kuma >= 2.11 only reads this key as a label, and the
annotation form here was previously silently ineffective against any
reasonably current Kuma install. See k8g.meshLabels/
k8g.meshOptOutLabelsForced below for the label-form equivalent, wired in
alongside these annotations everywhere they're used.

One further real limitation discovered, that no label or annotation on this
chart's own Pods can fix: if the target namespace itself carries
`kuma.io/sidecar-injection: enabled` as a namespace-wide LABEL, Kuma's own
precedence rules make a namespace-level "enabled" win over ANY pod-level
"disabled" -- there is no pod-level override that can force an opt-out in
that specific configuration. An operator running Kuma with namespace-wide
injection enabled for the target namespace MUST deploy this chart's
mode=scan Job/CronJob into a separate namespace without that namespace-wide
label, or this project's "the scan Job never participates in a mesh"
guarantee cannot hold. Documented, not silently worked around.
*/}}
{{- define "k8g.meshOptOutAnnotationsForced" -}}
sidecar.istio.io/inject: "false"
linkerd.io/inject: disabled
{{- end -}}
{{- define "k8g.meshOptOutAnnotations" -}}
{{- if eq .Values.meshInjection "disabled" }}
{{- include "k8g.meshOptOutAnnotationsForced" . }}
{{- else if eq .Values.meshInjection "enabled" }}
sidecar.istio.io/inject: "true"
linkerd.io/inject: enabled
{{- end -}}
{{- end -}}
{{- define "k8g.meshOptOutLabelsForced" -}}
kuma.io/sidecar-injection: disabled
{{- end -}}
{{- define "k8g.meshLabels" -}}
{{- if eq .Values.meshInjection "disabled" }}
{{- include "k8g.meshOptOutLabelsForced" . }}
{{- else if eq .Values.meshInjection "enabled" }}
kuma.io/sidecar-injection: enabled
{{- end -}}
{{- end -}}
{{/*
Guardian webhook Service/cert naming, shared between the cert Secret and
the ValidatingWebhookConfiguration's clientConfig so they always agree.
*/}}
{{- define "k8g.guardianWebhookServiceName" -}}
{{- printf "%s-guardian-webhook" (include "k8g.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "k8g.operatorName" -}}
{{- printf "%s-operator" (include "k8g.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Self-signed CA/leaf certificate for the Guardian webhook Service, using
Helm's own built-in genCA/genSignedCert (Sprig) rather than this project's
own `k8g guardian-webhook generate-cert` CLI command (which exists for the
examples/lab/ raw-manifest path, set up out-of-band by
scripts/lab-guardian-webhook-setup.py) -- Helm cannot run an external
binary during templating, so a chart-native equivalent is needed here.
`lookup` reuses an already-deployed cert across `helm upgrade` (so the
webhook Pod and the ValidatingWebhookConfiguration's caBundle never
silently disagree on an upgrade that doesn't touch the cert at all) --
`lookup` only works against a live cluster (`helm install`/`upgrade`), not
`helm template`, which is a well-known, widely-accepted Helm limitation for
this exact self-signed-webhook-cert pattern (shared by many popular charts
that need one): a bare `helm template` render regenerates a fresh cert
every time, which is fine for linting/dry-run but never actually deployed.
Returns a dict with caCrt/tlsCrt/tlsKey, all base64-ready for a Secret's
`data`.
*/}}
{{- define "k8g.guardianWebhookCert" -}}
{{- $svcName := include "k8g.guardianWebhookServiceName" . -}}
{{- $secretName := printf "%s-certs" $svcName -}}
{{- $cn := printf "%s.%s.svc" $svcName .Release.Namespace -}}
{{- $altNames := list $cn (printf "%s.%s.svc.cluster.local" $svcName .Release.Namespace) -}}
{{- $existing := lookup "v1" "Secret" .Release.Namespace $secretName -}}
{{- if and $existing $existing.data (index $existing.data "ca.crt") (index $existing.data "tls.crt") (index $existing.data "tls.key") -}}
caCrt: {{ index $existing.data "ca.crt" | quote }}
tlsCrt: {{ index $existing.data "tls.crt" | quote }}
tlsKey: {{ index $existing.data "tls.key" | quote }}
{{- else -}}
{{- $ca := genCA (printf "%s-ca" $svcName) 3650 -}}
{{- $cert := genSignedCert $cn nil $altNames 3650 $ca -}}
caCrt: {{ $ca.Cert | b64enc | quote }}
tlsCrt: {{ $cert.Cert | b64enc | quote }}
tlsKey: {{ $cert.Key | b64enc | quote }}
{{- end -}}
{{- end -}}

{{/*
General-purpose version of k8g.guardianWebhookCert for any OTHER mode's
own Service (A2A, metrics) that opts into terminating TLS directly
instead of relying on a mesh sidecar's own mTLS -- same genCA/
genSignedCert-plus-lookup pattern, parametrized by service name instead
of hardcoded to the Guardian webhook's. Call as
`include "k8g.serviceCert" (dict "root" . "serviceName" $svcName)`.
*/}}
{{- define "k8g.serviceCert" -}}
{{- $svcName := .serviceName -}}
{{- $root := .root -}}
{{- $secretName := printf "%s-tls" $svcName -}}
{{- $cn := printf "%s.%s.svc" $svcName $root.Release.Namespace -}}
{{- $altNames := list $cn (printf "%s.%s.svc.cluster.local" $svcName $root.Release.Namespace) -}}
{{- $existing := lookup "v1" "Secret" $root.Release.Namespace $secretName -}}
{{- if and $existing $existing.data (index $existing.data "ca.crt") (index $existing.data "tls.crt") (index $existing.data "tls.key") -}}
caCrt: {{ index $existing.data "ca.crt" | quote }}
tlsCrt: {{ index $existing.data "tls.crt" | quote }}
tlsKey: {{ index $existing.data "tls.key" | quote }}
{{- else -}}
{{- $ca := genCA (printf "%s-ca" $svcName) 3650 -}}
{{- $cert := genSignedCert $cn nil $altNames 3650 $ca -}}
caCrt: {{ $ca.Cert | b64enc | quote }}
tlsCrt: {{ $cert.Cert | b64enc | quote }}
tlsKey: {{ $cert.Key | b64enc | quote }}
{{- end -}}
{{- end -}}

{{- define "k8g.pod" -}}
metadata:
  labels:
    app.kubernetes.io/name: k8g
    app.kubernetes.io/instance: {{ .Release.Name }}
    {{- include "k8g.meshOptOutLabelsForced" . | nindent 4 }}
  annotations:
    {{- include "k8g.meshOptOutAnnotationsForced" . | nindent 4 }}
spec:
  restartPolicy: Never
  serviceAccountName: {{ include "k8g.name" . }}
  automountServiceAccountToken: true
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    seccompProfile:
      type: RuntimeDefault
  containers:
    - name: scanner
      image: {{ if .Values.image.digest }}{{ printf "%s@%s" .Values.image.repository .Values.image.digest | quote }}{{ else }}{{ printf "%s:%s" .Values.image.repository .Values.image.tag | quote }}{{ end }}
      imagePullPolicy: {{ .Values.image.pullPolicy }}
      args:
        - scan
        - --in-cluster
        - --namespace={{ .Release.Namespace }}
        - --llm=off
        - --output=json
        - --timeout={{ .Values.timeout }}
        - --page-size={{ .Values.pageSize }}
        - --max-objects={{ .Values.maxObjects }}
        {{- if .Values.certManager.enabled }}
        - --include-cert-manager
        {{- end }}
        {{- if .Values.policyReports.enabled }}
        - --include-policy-reports
        {{- end }}
        {{- if .Values.trivyReports.enabled }}
        - --include-trivy-reports
        {{- end }}
        {{- if .Values.gatewayAPI.enabled }}
        - --include-gateway-api
        {{- end }}
        {{- if .Values.vpa.enabled }}
        - --include-vpa
        {{- end }}
        {{- if .Values.kumaMeshInsight.enabled }}
        - --include-kuma-mesh
        {{- end }}
        {{- if .Values.gatekeeperConstraints.enabled }}
        - --include-gatekeeper-constraints
        {{- end }}
        {{- if .Values.fluxcd.enabled }}
        - --include-fluxcd
        {{- end }}
        {{- if .Values.schedulingSimulation.enabled }}
        - --include-scheduling-simulation
        {{- end }}
        - --require-complete
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      resources:
        {{- toYaml .Values.resources | nindent 8 }}
{{- end -}}

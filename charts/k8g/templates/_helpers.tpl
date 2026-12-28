{{- define "k8g.name" -}}
{{- printf "%s-k8g" .Release.Name | trunc 52 | trimSuffix "-" -}}
{{- end -}}
{{/*
Service mesh opt-out. K8G talks to the API server directly and never needs a
sidecar, and a sidecar that never exits would keep the scan Job from
completing, so the *Forced variants are applied unconditionally there and
on the Guardian webhook and operator Pods. The api/metrics/a2a Deployments
follow .Values.meshInjection. Kuma 2.11+ reads
kuma.io/sidecar-injection only as a Pod label, hence the separate label
helpers. A namespace labelled kuma.io/sidecar-injection: enabled overrides
the Pod label; see "Service meshes" in charts/k8g/README.md.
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
Guardian webhook Service name, shared by the certificate and the webhook
clientConfig.
*/}}
{{- define "k8g.guardianWebhookServiceName" -}}
{{- printf "%s-guardian-webhook" (include "k8g.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "k8g.operatorName" -}}
{{- printf "%s-operator" (include "k8g.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{/*
Self-signed CA and serving certificate for the Guardian webhook Service
(Sprig genCA/genSignedCert, valid 10 years). An existing Secret is reused via
lookup so upgrades keep the pod certificate and caBundle in sync; lookup is
empty under `helm template`, which generates a new pair on every render.
Returns caCrt/tlsCrt/tlsKey, base64-encoded for a Secret's data.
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
Same as k8g.guardianWebhookCert for the TLS Secret of another Service
(metrics, A2A). Call as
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

{{/*
Pod placement shared by every Pod template: nodeSelector, tolerations and
affinity from values. Empty values render nothing.
*/}}
{{- define "k8g.scheduling" -}}
{{- with .Values.nodeSelector }}
nodeSelector:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.tolerations }}
tolerations:
  {{- toYaml . | nindent 2 }}
{{- end }}
{{- with .Values.affinity }}
affinity:
  {{- toYaml . | nindent 2 }}
{{- end }}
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
  {{- with (include "k8g.scheduling" .) }}{{ . | trim | nindent 2 }}{{ end }}
  {{- $ext := .Values.externalAnalyzers.analyzers }}
  {{- $learned := .Values.learned.enabled }}
  {{- $side := or $ext $learned }}
  {{- $pp := .Values.prometheusProbe }}
  {{- $probes := dict "prometheusEndpoint" $pp.endpoint "headers" (dict "prometheus" $pp.headers) "headersSecret" (dict "existingSecret" $pp.headersSecret.existingSecret "prometheusKey" $pp.headersSecret.key) }}
  {{- $headerVolume := include "k8g.probeHeaderVolume" $probes }}
  {{- /* With external analyzers or learned packs, the token is mounted
         into the scanner only (k8g.externalAnalyzerVolumes), never into a
         sidecar. */}}
  automountServiceAccountToken: {{ not $side }}
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    {{- if $headerVolume }}
    # Secret volume files are owned by root; the group makes the 0440
    # header file readable.
    fsGroup: 65532
    {{- if $learned }}
    fsGroupChangePolicy: OnRootMismatch
    {{- end }}
    {{- end }}
    seccompProfile:
      type: RuntimeDefault
  {{- if $side }}
  {{- include "k8g.checkSidecarUIDs" . }}
  initContainers:
    {{- if $ext }}
    {{- include "k8g.externalAnalyzerSidecars" . | trim | nindent 4 }}
    {{- end }}
    {{- if $learned }}
    {{- include "k8g.learnedSidecar" . | trim | nindent 4 }}
    {{- end }}
  {{- end }}
  {{- if or $side $headerVolume }}
  volumes:
    {{- if $side }}
    {{- include "k8g.externalAnalyzerVolumes" . | nindent 4 }}
    {{- end }}
    {{- if $learned }}
    - name: learned-packs
      persistentVolumeClaim:
        claimName: {{ required "learned.existingClaim is required when learned.enabled is true" .Values.learned.existingClaim | quote }}
        readOnly: true
    {{- if eq .Values.learned.verify.mode "required" }}
    {{- if not .Values.learned.verify.publicKeys }}
    {{- fail "learned.verify.mode required needs learned.verify.publicKeys" }}
    {{- end }}
    - name: learned-trust
      configMap:
        name: {{ include "k8g.name" . }}-learned-trust
    {{- else if .Values.learned.verify.publicKeys }}
    {{- fail "learned.verify.publicKeys is set but learned.verify.mode is off: declare required, or remove the keys" }}
    {{- end }}
    {{- end }}
    {{- with $headerVolume }}{{ . | trim | nindent 4 }}{{ end }}
  {{- end }}
  containers:
    - name: scanner
      image: {{ include "k8g.image" . }}
      imagePullPolicy: {{ .Values.image.pullPolicy }}
      env:
      {{- include "k8g.logEnv" . | nindent 8 }}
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
        {{- if .Values.clusterPolicyReports.enabled }}
        - --include-cluster-policy-reports
        {{- end }}
        {{- if .Values.ciliumPolicies.enabled }}
        - --include-cilium-policies
        {{- end }}
        {{- if .Values.calicoPolicies.enabled }}
        - --include-calico-policies
        {{- end }}
        {{- if .Values.antreaPolicies.enabled }}
        - --include-antrea-policies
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
        {{- with .Values.prometheusProbe.endpoint }}
        - --prometheus-endpoint={{ . }}
        - --prometheus-saturation-threshold={{ $.Values.prometheusProbe.saturationThreshold }}
        {{- end }}
        {{- with (include "k8g.probeHeaderArgs" $probes) }}{{ . | trim | nindent 8 }}{{ end }}
        {{- /* Cluster-scoped reads are always attempted; require complete
               coverage only when all three grants exist. */}}
        {{- if and .Values.nodeInsight.enabled .Values.storageInsight.enabled .Values.rbacInsight.enabled }}
        - --require-complete
        {{- end }}
        {{- if $learned }}
        - --external-analyzer=learned=unix://{{ include "k8g.learnedSocket" . }}
        - --external-analyzer-uid=learned=65532
        {{- end }}
        {{- if $side }}
        {{- range $i, $a := $ext }}
        - --external-analyzer={{ $a.name }}=unix://{{ include "k8g.analyzerSocket" (dict "root" $ "name" $a.name) }}
        - --external-analyzer-uid={{ $a.name }}={{ include "k8g.analyzerUID" (dict "i" $i "a" $a) }}
        {{- end }}
        - --external-analyzer-timeout={{ $.Values.externalAnalyzers.timeout }}
        - --external-analyzer-max-findings={{ $.Values.externalAnalyzers.maxFindings }}
        {{- with $.Values.externalAnalyzers.maxSeverity }}
        - --external-analyzer-max-severity={{ . }}
        {{- end }}
        - --external-analyzer-concurrency={{ $.Values.externalAnalyzers.concurrency }}
        {{- end }}
      {{- if or $side $headerVolume }}
      volumeMounts:
        {{- if $side }}
        {{- /* One socket emptyDir per sidecar, each shared with that
               sidecar only. */}}
        {{- if $learned }}
        - name: learned-socket
          mountPath: {{ include "k8g.learnedSocketVolumeDir" . }}
        {{- end }}
        {{- range $ext }}
        - name: analyzer-socket-{{ .name }}
          mountPath: {{ include "k8g.externalAnalyzerSocketDir" $ }}/{{ .name }}
        {{- end }}
        - name: kube-api-access
          mountPath: /var/run/secrets/kubernetes.io/serviceaccount
          readOnly: true
        {{- end }}
        {{- with (include "k8g.probeHeaderMount" $probes) }}{{ . | trim | nindent 8 }}{{ end }}
      {{- end }}
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      resources:
        {{- toYaml .Values.resources | nindent 8 }}
{{- end -}}

{{- define "k8g.externalAnalyzerSocketDir" -}}/var/run/k8g-analyzers{{- end -}}
{{/*
The learned sidecar's socket emptyDir is mounted at learnedSocketVolumeDir;
`k8g learn serve` creates the socket's own directory (0750) inside it,
because the emptyDir root is world-writable.
*/}}
{{- define "k8g.learnedSocketVolumeDir" -}}{{ include "k8g.externalAnalyzerSocketDir" . }}/learned{{- end -}}
{{- define "k8g.learnedSocket" -}}{{ include "k8g.learnedSocketVolumeDir" . }}/socket/learned.sock{{- end -}}
{{/* Socket of external analyzer .name, in its own emptyDir. */}}
{{- define "k8g.analyzerSocket" -}}{{ include "k8g.externalAnalyzerSocketDir" .root }}/{{ .name }}/{{ .name }}.sock{{- end -}}
{{/* UID of external analyzer .a at index .i: runAsUser or 65540 + index. */}}
{{- define "k8g.analyzerUID" -}}{{ int64 (.a.runAsUser | default (add 65540 .i)) }}{{- end -}}
{{/*
Every external analyzer sidecar runs as a UID of its own, never 65532
(the UID of K8G's own containers: the scanner, the learned sidecar and the
learn build CronJob, which writes the packs the learned sidecar must own),
so no sidecar can replace another's socket or pass for another: the
scanner declares each UID with --external-analyzer-uid and checks it on
every connection.
*/}}
{{- define "k8g.checkSidecarUIDs" -}}
{{- $seen := dict }}
{{- range $i, $a := .Values.externalAnalyzers.analyzers }}
{{- if eq $a.name "learned" }}
{{- fail "externalAnalyzers.analyzers: the name learned is reserved for the learned sidecar (learned.enabled); K8G takes routine context only from it" }}
{{- end }}
{{- $uid := include "k8g.analyzerUID" (dict "i" $i "a" $a) }}
{{- if eq $uid "65532" }}
{{- fail (printf "externalAnalyzers.analyzers: %s must not run as the scanner's UID 65532" $a.name) }}
{{- end }}
{{- if hasKey $seen $uid }}
{{- fail (printf "externalAnalyzers.analyzers: %s and %s both run as UID %s; each sidecar needs its own" (get $seen $uid) $a.name $uid) }}
{{- end }}
{{- $_ := set $seen $uid $a.name }}
{{- end }}
{{- end -}}
{{- define "k8g.learnedDir" -}}/var/lib/k8g-learned{{- end -}}
{{- define "k8g.learnedTrustDir" -}}/etc/k8g-learned-trust{{- end -}}
{{- define "k8g.learnedKeyDir" -}}/etc/k8g-learned-key{{- end -}}
{{- define "k8g.image" -}}
{{- if .Values.image.digest }}{{ printf "%s@%s" .Values.image.repository .Values.image.digest | quote }}{{ else }}{{ printf "%s:%s" .Values.image.repository .Values.image.tag | quote }}{{ end }}
{{- end -}}

{{/*
`k8g learn serve` as a native sidecar of the scan Pod: it reads the packs
read-only and serves them, as UID 65532 like the scanner and the build
CronJob that writes the packs, on a 0660 socket in a directory of its own
(created 0750) inside an emptyDir only it and the scanner mount. No
ServiceAccount token.
*/}}
{{- define "k8g.learnedSidecar" -}}
{{- range .Values.externalAnalyzers.analyzers }}
{{- if eq .name "learned" }}
{{- fail "externalAnalyzers.analyzers: the name learned is used by learned.enabled" }}
{{- end }}
{{- end }}
- name: learned
  image: {{ include "k8g.image" . }}
  imagePullPolicy: {{ .Values.image.pullPolicy }}
  restartPolicy: Always
  env:
  {{- include "k8g.logEnv" . | nindent 4 }}
  args:
    - learn
    - serve
    - --listen=unix://{{ include "k8g.learnedSocket" . }}
    - --reload={{ .Values.learned.reload }}
    {{- range .Values.learned.packs }}
    - --dir={{ include "k8g.learnedDir" $ }}/{{ . }}
    {{- end }}
    {{- range .Values.learned.disable }}
    - --disable={{ . }}
    {{- end }}
    {{- if eq .Values.learned.verify.mode "required" }}
    {{- range $i, $_ := .Values.learned.verify.publicKeys }}
    - --trust={{ include "k8g.learnedTrustDir" $ }}/key-{{ $i }}.pub
    {{- end }}
    {{- else }}
    - --trust=off
    {{- end }}
  volumeMounts:
    - name: learned-socket
      mountPath: {{ include "k8g.learnedSocketVolumeDir" . }}
    - name: learned-packs
      mountPath: {{ include "k8g.learnedDir" . }}
      readOnly: true
    {{- if eq .Values.learned.verify.mode "required" }}
    - name: learned-trust
      mountPath: {{ include "k8g.learnedTrustDir" . }}
      readOnly: true
    {{- end }}
  securityContext:
    runAsNonRoot: true
    runAsUser: 65532
    runAsGroup: 65532
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop: [ALL]
  resources:
    {{- toYaml .Values.learned.resources | nindent 4 }}
{{- end -}}

{{/*
External analyzer sidecars of the scan Pod: native sidecars, so the Job
completes when the scanner exits. Each runs as its own UID with the Pod's
group 65532, shares only its own socket emptyDir with the scanner and gets
no ServiceAccount token.
*/}}
{{- define "k8g.externalAnalyzerSidecars" -}}
{{- $seen := dict }}
{{- range $i, $a := .Values.externalAnalyzers.analyzers }}
{{- with $a }}
{{- if hasKey $seen .name }}
{{- fail (printf "externalAnalyzers.analyzers: name %s is used twice" .name) }}
{{- end }}
{{- $_ := set $seen .name true }}
- name: analyzer-{{ .name }}
  image: {{ .image | quote }}
  imagePullPolicy: {{ .imagePullPolicy | default "IfNotPresent" }}
  restartPolicy: Always
  {{- with .args }}
  args:
    {{- toYaml . | nindent 4 }}
  {{- end }}
  env:
    - name: ANALYZER_SOCKET
      value: {{ include "k8g.analyzerSocket" (dict "root" $ "name" .name) | quote }}
    {{- with .env }}
    {{- toYaml . | nindent 4 }}
    {{- end }}
  volumeMounts:
    - name: analyzer-socket-{{ .name }}
      mountPath: {{ include "k8g.externalAnalyzerSocketDir" $ }}/{{ .name }}
  securityContext:
    runAsNonRoot: true
    runAsUser: {{ include "k8g.analyzerUID" (dict "i" $i "a" $a) }}
    runAsGroup: 65532
    allowPrivilegeEscalation: false
    readOnlyRootFilesystem: true
    capabilities:
      drop: [ALL]
  resources:
    {{- toYaml (.resources | default $.Values.externalAnalyzers.resources) | nindent 4 }}
{{- end }}
{{- end }}
{{- end -}}

{{/*
One socket emptyDir per sidecar (mounted by that sidecar and the scanner
only) and, because the Pod disables token automounting, the scanner's own
projected ServiceAccount token (what automounting would provide).
*/}}
{{- define "k8g.externalAnalyzerVolumes" -}}
{{- if .Values.learned.enabled }}
- name: learned-socket
  emptyDir:
    sizeLimit: 1Mi
{{- end }}
{{- range .Values.externalAnalyzers.analyzers }}
- name: analyzer-socket-{{ .name }}
  emptyDir:
    sizeLimit: 1Mi
{{- end }}
- name: kube-api-access
  projected:
    defaultMode: 0444
    sources:
      - serviceAccountToken:
          path: token
          expirationSeconds: 3607
      - configMap:
          name: kube-root-ca.crt
          items:
            - key: ca.crt
              path: ca.crt
      - downwardAPI:
          items:
            - path: namespace
              fieldRef:
                apiVersion: v1
                fieldPath: metadata.namespace
{{- end -}}
{{/*
K8G_STATE_DIR is K8G's per-Pod state directory. The emptyDir lives as long
as the Pod, so container restarts keep it.
*/}}
{{- define "k8g.stateEnv" -}}
env:
  - name: K8G_STATE_DIR
    value: /var/lib/k8g
  {{- include "k8g.logEnv" . | nindent 2 }}
{{- end -}}
{{- define "k8g.stateMount" -}}
- name: k8g-state
  mountPath: /var/lib/k8g
{{- end -}}
{{- define "k8g.stateVolume" -}}
- name: k8g-state
  emptyDir:
    sizeLimit: 1Mi
{{- end -}}

{{/* Operational log settings for every k8g container. */}}
{{- define "k8g.logEnv" -}}
- name: K8G_LOG_LEVEL
  value: {{ .Values.log.level | quote }}
- name: K8G_LOG_FORMAT
  value: {{ .Values.log.format | quote }}
{{- end }}

{{/*
Extra request headers of the telemetry probes. The argument is a probes
dict: lokiEndpoint/prometheusEndpoint/tempoEndpoint, headers.<backend>
(non-secret "Key: Value" pairs, passed as --<backend>-header) and
headersSecret (existingSecret and <backend>Key: a Secret key holding
"Key: Value" lines, mounted at /etc/k8g-probe-headers/<backend> and passed
as --<backend>-header-file). Credentials never go into arguments.
*/}}
{{- define "k8g.probeHeaderDir" -}}/etc/k8g-probe-headers{{- end -}}
{{- define "k8g.probeHeaderArgs" -}}
{{- $p := . }}
{{- range $b := list "loki" "prometheus" "tempo" }}
{{- $endpoint := index $p (printf "%sEndpoint" $b) | default "" }}
{{- $headers := index ($p.headers | default dict) $b | default dict }}
{{- $key := index ($p.headersSecret | default dict) (printf "%sKey" $b) | default "" }}
{{- if and (not $endpoint) (or $headers $key) }}
{{- fail (printf "probe headers for %s are set but its endpoint is empty" $b) }}
{{- end }}
{{- range $name, $value := $headers }}
{{- if regexMatch "(?i)(auth|token|secret|password|passwd|api-?key|api_key|cookie|credential|session|signature)" $name }}
{{- fail (printf "probe header %s for %s is a credential: put it in headersSecret, not in headers" $name $b) }}
{{- end }}
- {{ printf "--%s-header=%s: %s" $b $name (toString $value) | quote }}
{{- end }}
{{- if $key }}
- --{{ $b }}-header-file={{ include "k8g.probeHeaderDir" $ }}/{{ $b }}
{{- end }}
{{- end }}
{{- end -}}
{{- define "k8g.probeHeaderItems" -}}
{{- $p := . }}
{{- range $b := list "loki" "prometheus" "tempo" }}
{{- $key := index ($p.headersSecret | default dict) (printf "%sKey" $b) | default "" }}
{{- if and $key (index $p (printf "%sEndpoint" $b)) }}
- key: {{ $key | quote }}
  path: {{ $b }}
{{- end }}
{{- end }}
{{- end -}}
{{- define "k8g.probeHeaderMount" -}}
{{- if include "k8g.probeHeaderItems" . }}
- name: probe-headers
  mountPath: {{ include "k8g.probeHeaderDir" . }}
  readOnly: true
{{- end }}
{{- end -}}
{{- define "k8g.probeHeaderVolume" -}}
{{- with include "k8g.probeHeaderItems" . }}
- name: probe-headers
  secret:
    secretName: {{ required "headersSecret.existingSecret is required when a headersSecret key is set" $.headersSecret.existingSecret | quote }}
    defaultMode: 288
    items:
      {{- . | trim | nindent 6 }}
{{- end }}
{{- end -}}

{{/* The operator's read-only collection rules for Investigations: the same
resources as the scan Role in rbac.yaml. Rendered into its ClusterRole, or
into a Role per namespace when every in-cluster collection names one. */}}
{{- define "k8g.operatorCollectRules" -}}
- apiGroups: [""]
  resources: [pods, services, events, persistentvolumeclaims, resourcequotas]
  verbs: [get, list]
- apiGroups: [apps]
  resources: [deployments, replicasets, statefulsets, daemonsets]
  verbs: [get, list]
- apiGroups: [discovery.k8s.io]
  resources: [endpointslices]
  verbs: [get, list]
- apiGroups: [batch]
  resources: [jobs, cronjobs]
  verbs: [get, list]
- apiGroups: [autoscaling]
  resources: [horizontalpodautoscalers]
  verbs: [get, list]
- apiGroups: [policy]
  resources: [poddisruptionbudgets]
  verbs: [get, list]
- apiGroups: [networking.k8s.io]
  resources: [ingresses, networkpolicies]
  verbs: [get, list]
- apiGroups: [rbac.authorization.k8s.io]
  resources: [roles, rolebindings]
  verbs: [get, list]
{{- end }}

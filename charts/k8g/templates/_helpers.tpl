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
see metrics.md's Kuma section (or ROADMAP.md) for the full real-cluster
finding; a Kuma-meshed metrics/api/a2a Pod likely still needs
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
        - --require-complete
      securityContext:
        allowPrivilegeEscalation: false
        readOnlyRootFilesystem: true
        capabilities:
          drop: [ALL]
      resources:
        {{- toYaml .Values.resources | nindent 8 }}
{{- end -}}

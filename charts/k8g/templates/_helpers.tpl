{{- define "k8g.name" -}}
{{- printf "%s-k8g" .Release.Name | trunc 52 | trimSuffix "-" -}}
{{- end -}}
{{/*
K8G never needs a service mesh data-plane proxy for its own outbound calls
(client-go talks to the Kubernetes API server directly). A one-shot Job must
never participate in a mesh that injects a sidecar which never exits on its
own (the classic "sidecar never exits, Job hangs forever" problem), so the
scan Job/CronJob's opt-out below is unconditional, not driven by Values.
Long-running Deployments (mode=api/metrics) can instead be configured via
.Values.meshInjection, since an operator may deliberately want the mesh's
sidecar present there -- it is what lets a Service/ServiceMonitor reach a
Pod that only ever binds its own loopback address (the sidecar transparently
proxies inbound Service traffic to localhost inside the Pod).
*/}}
{{- define "k8g.meshOptOutAnnotationsForced" -}}
sidecar.istio.io/inject: "false"
linkerd.io/inject: disabled
kuma.io/sidecar-injection: disabled
{{- end -}}
{{- define "k8g.meshOptOutAnnotations" -}}
{{- if eq .Values.meshInjection "disabled" }}
{{- include "k8g.meshOptOutAnnotationsForced" . }}
{{- else if eq .Values.meshInjection "enabled" }}
sidecar.istio.io/inject: "true"
linkerd.io/inject: enabled
kuma.io/sidecar-injection: enabled
{{- end -}}
{{- end -}}
{{- define "k8g.pod" -}}
metadata:
  labels:
    app.kubernetes.io/name: k8g
    app.kubernetes.io/instance: {{ .Release.Name }}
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

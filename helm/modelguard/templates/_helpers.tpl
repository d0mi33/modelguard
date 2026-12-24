{{- define "modelguard.fullname" -}}
{{- if contains .Chart.Name .Release.Name -}}
{{ .Release.Name | trunc 50 | trimSuffix "-" }}
{{- else -}}
{{ printf "%s-%s" .Release.Name .Chart.Name | trunc 50 | trimSuffix "-" }}
{{- end -}}
{{- end }}

{{- define "modelguard.selectorLabels" -}}
app.kubernetes.io/name: {{ .Chart.Name }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "modelguard.labels" -}}
{{ include "modelguard.selectorLabels" . }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
helm.sh/chart: {{ .Chart.Name }}-{{ .Chart.Version }}
{{- end }}

{{/* image reference, called with (dict "root" $ "component" "api") */}}
{{- define "modelguard.image" -}}
{{- $image := (index .root.Values .component).image -}}
{{- $tag := coalesce $image.tag .root.Values.global.imageTag .root.Chart.AppVersion -}}
{{- with .root.Values.global.imageRegistry }}{{ . }}/{{ end }}{{ $image.repository }}:{{ $tag }}
{{- end }}

{{/* scanner and tester settings as JSON, the API copies them into the Jobs it creates */}}
{{- define "modelguard.jobOptions" -}}
{{- $values := index .root.Values .component -}}
{{- $options := omit $values "image" -}}
{{- $_ := set $options "pullPolicy" $values.image.pullPolicy -}}
{{- $_ := set $options "imagePullSecrets" .root.Values.global.imagePullSecrets -}}
{{- if ne .root.Values.storage.accessMode "ReadWriteMany" -}}
{{- $_ := set $options "affinity" (include "modelguard.nextToApi" .root | fromYaml) -}}
{{- end -}}
{{ toJson $options }}
{{- end }}

{{- define "modelguard.nextToApi" -}}
podAffinity:
  requiredDuringSchedulingIgnoredDuringExecution:
    - topologyKey: kubernetes.io/hostname
      labelSelector:
        matchLabels:
          {{- include "modelguard.selectorLabels" . | nindent 10 }}
          app.kubernetes.io/component: api
{{- end }}

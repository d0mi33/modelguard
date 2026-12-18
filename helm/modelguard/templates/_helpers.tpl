{{/*
Expand the name of the chart.
*/}}
{{- define "modelguard.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
Truncated at 63 chars because some K8s name fields are limited.
*/}}
{{- define "modelguard.fullname" -}}
{{- if .Values.fullnameOverride }}
{{- .Values.fullnameOverride | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- $name := default .Chart.Name .Values.nameOverride }}
{{- if contains $name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name $name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Create chart name and version as used by the chart label.
*/}}
{{- define "modelguard.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels applied to every resource.
*/}}
{{- define "modelguard.labels" -}}
helm.sh/chart: {{ include "modelguard.chart" . }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
app.kubernetes.io/part-of: modelguard
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{ include "modelguard.selectorLabels" . }}
{{- end }}

{{/*
Selector labels (used in both metadata.labels and spec.selector.matchLabels).
*/}}
{{- define "modelguard.selectorLabels" -}}
app.kubernetes.io/name: {{ include "modelguard.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Namespace helper: use global.namespace if set, else Release.Namespace.
*/}}
{{- define "modelguard.namespace" -}}
{{- default .Release.Namespace .Values.global.namespace }}
{{- end }}

{{/*
Image helper: prefix with global.imageRegistry when set.
*/}}
{{- define "modelguard.image" -}}
{{- $registry := .global.imageRegistry -}}
{{- $repo := .image.repository -}}
{{- $tag := default $.appVersion .image.tag -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry $repo $tag -}}
{{- else -}}
{{- printf "%s:%s" $repo $tag -}}
{{- end -}}
{{- end }}

{{/*
PVC name.
*/}}
{{- define "modelguard.pvcName" -}}
{{- printf "%s-models" (include "modelguard.fullname" .) }}
{{- end }}

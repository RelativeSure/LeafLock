{{/*
Expand the name of the chart.
*/}}
{{- define "leaflock.name" -}}
{{- default .Chart.Name .Values.nameOverride | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Create a default fully qualified app name.
We truncate at 63 chars because some Kubernetes name fields are limited to this (by the DNS naming spec).
If release name contains chart name it will be used as a full name.
*/}}
{{- define "leaflock.fullname" -}}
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
{{- define "leaflock.chart" -}}
{{- printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/*
Common labels
*/}}
{{- define "leaflock.labels" -}}
helm.sh/chart: {{ include "leaflock.chart" . }}
{{ include "leaflock.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- if .Values.commonLabels }}
{{ toYaml .Values.commonLabels }}
{{- end }}
{{- end }}

{{/*
Selector labels
*/}}
{{- define "leaflock.selectorLabels" -}}
app.kubernetes.io/name: {{ include "leaflock.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{/*
Backend labels
*/}}
{{- define "leaflock.backend.labels" -}}
helm.sh/chart: {{ include "leaflock.chart" . }}
{{ include "leaflock.backend.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- if .Values.commonLabels }}
{{ toYaml .Values.commonLabels }}
{{- end }}
{{- end }}

{{/*
Backend selector labels
*/}}
{{- define "leaflock.backend.selectorLabels" -}}
app.kubernetes.io/name: {{ include "leaflock.name" . }}-backend
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: backend
{{- end }}

{{/*
Frontend labels
*/}}
{{- define "leaflock.frontend.labels" -}}
helm.sh/chart: {{ include "leaflock.chart" . }}
{{ include "leaflock.frontend.selectorLabels" . }}
{{- if .Chart.AppVersion }}
app.kubernetes.io/version: {{ .Chart.AppVersion | quote }}
{{- end }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- if .Values.commonLabels }}
{{ toYaml .Values.commonLabels }}
{{- end }}
{{- end }}

{{/*
Frontend selector labels
*/}}
{{- define "leaflock.frontend.selectorLabels" -}}
app.kubernetes.io/name: {{ include "leaflock.name" . }}-frontend
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: frontend
{{- end }}

{{/*
Create the name of the service account to use
*/}}
{{- define "leaflock.serviceAccountName" -}}
{{- if .Values.serviceAccount.create }}
{{- default (include "leaflock.fullname" .) .Values.serviceAccount.name }}
{{- else }}
{{- default "default" .Values.serviceAccount.name }}
{{- end }}
{{- end }}

{{/*
Backend service name
*/}}
{{- define "leaflock.backend.serviceName" -}}
{{ include "leaflock.fullname" . }}-backend
{{- end }}

{{/*
Frontend service name
*/}}
{{- define "leaflock.frontend.serviceName" -}}
{{ include "leaflock.fullname" . }}-frontend
{{- end }}

{{/*
Backend deployment name
*/}}
{{- define "leaflock.backend.deploymentName" -}}
{{ include "leaflock.fullname" . }}-backend
{{- end }}

{{/*
Frontend deployment name
*/}}
{{- define "leaflock.frontend.deploymentName" -}}
{{ include "leaflock.fullname" . }}-frontend
{{- end }}

{{/*
ConfigMap name
*/}}
{{- define "leaflock.configMapName" -}}
{{ include "leaflock.fullname" . }}-config
{{- end }}

{{/*
Secret name
*/}}
{{- define "leaflock.secretName" -}}
{{ include "leaflock.fullname" . }}-secret
{{- end }}

{{/*
Backend image
*/}}
{{- define "leaflock.backend.image" -}}
{{- $registry := .Values.backend.image.registry | default .Values.global.imageRegistry -}}
{{- $repository := .Values.backend.image.repository -}}
{{- $tag := .Values.backend.image.tag | default .Chart.AppVersion -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry $repository $tag -}}
{{- else -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end }}

{{/*
Frontend image
*/}}
{{- define "leaflock.frontend.image" -}}
{{- $registry := .Values.frontend.image.registry | default .Values.global.imageRegistry -}}
{{- $repository := .Values.frontend.image.repository -}}
{{- $tag := .Values.frontend.image.tag | default .Chart.AppVersion -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry $repository $tag -}}
{{- else -}}
{{- printf "%s:%s" $repository $tag -}}
{{- end -}}
{{- end }}

{{/*
Image reference for the bundled PostgreSQL and Redis. tag may carry a digest
("18-alpine@sha256:..."), which Renovate keeps up to date.
*/}}
{{- define "leaflock.dependencyImage" -}}
{{- $registry := .image.registry | default .global.imageRegistry -}}
{{- if $registry -}}
{{- printf "%s/%s:%s" $registry .image.repository .image.tag -}}
{{- else -}}
{{- printf "%s:%s" .image.repository .image.tag -}}
{{- end -}}
{{- end }}

{{- define "leaflock.postgresql.image" -}}
{{- include "leaflock.dependencyImage" (dict "image" .Values.postgresql.image "global" .Values.global) }}
{{- end }}

{{- define "leaflock.redis.image" -}}
{{- include "leaflock.dependencyImage" (dict "image" .Values.redis.image "global" .Values.global) }}
{{- end }}

{{/*
Bundled PostgreSQL
*/}}
{{- define "leaflock.postgresql.fullname" -}}
{{ include "leaflock.fullname" . }}-postgresql
{{- end }}

{{- define "leaflock.postgresql.selectorLabels" -}}
app.kubernetes.io/name: {{ include "leaflock.name" . }}-postgresql
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: database
{{- end }}

{{- define "leaflock.postgresql.serviceName" -}}
{{- if .Values.postgresql.enabled }}
{{- include "leaflock.postgresql.fullname" . }}
{{- end }}
{{- end }}

{{- define "leaflock.postgresql.port" -}}
{{- .Values.postgresql.service.port | default 5432 }}
{{- end }}

{{/*
Secret holding the PostgreSQL password (created by the chart unless
postgresql.auth.existingSecret is set)
*/}}
{{- define "leaflock.postgresql.secretName" -}}
{{- .Values.postgresql.auth.existingSecret | default (include "leaflock.postgresql.fullname" .) }}
{{- end }}

{{- define "leaflock.postgresql.secretKey" -}}
{{- if .Values.postgresql.auth.existingSecret }}
{{- .Values.postgresql.auth.secretKeys.userPasswordKey | default "password" }}
{{- else }}
{{- "password" }}
{{- end }}
{{- end }}

{{- define "leaflock.postgresql.tlsSecretName" -}}
{{- .Values.postgresql.tls.existingSecret | default (printf "%s-tls" (include "leaflock.postgresql.fullname" .)) }}
{{- end }}

{{/*
Bundled Redis
*/}}
{{- define "leaflock.redis.fullname" -}}
{{ include "leaflock.fullname" . }}-redis
{{- end }}

{{- define "leaflock.redis.selectorLabels" -}}
app.kubernetes.io/name: {{ include "leaflock.name" . }}-redis
app.kubernetes.io/instance: {{ .Release.Name }}
app.kubernetes.io/component: cache
{{- end }}

{{- define "leaflock.redis.serviceName" -}}
{{- if .Values.redis.enabled }}
{{- include "leaflock.redis.fullname" . }}
{{- end }}
{{- end }}

{{- define "leaflock.redis.port" -}}
{{- .Values.redis.service.port | default 6379 }}
{{- end }}

{{/*
Secret holding the Redis password (created by the chart unless
redis.auth.existingSecret is set)
*/}}
{{- define "leaflock.redis.secretName" -}}
{{- .Values.redis.auth.existingSecret | default (include "leaflock.redis.fullname" .) }}
{{- end }}

{{- define "leaflock.redis.secretKey" -}}
{{- if .Values.redis.auth.existingSecret }}
{{- .Values.redis.auth.existingSecretPasswordKey | default "redis-password" }}
{{- else }}
{{- "redis-password" }}
{{- end }}
{{- end }}

{{/*
Return the existing value of a key in a Secret, or a new random one. Keeps
generated passwords stable across upgrades.
*/}}
{{- define "leaflock.secretValue" -}}
{{- $existing := lookup "v1" "Secret" .namespace .name }}
{{- if and $existing $existing.data (index $existing.data .key) }}
{{- index $existing.data .key | b64dec }}
{{- else }}
{{- randAlphaNum 32 }}
{{- end }}
{{- end }}

{{/*
Name of the secret holding AUTH_SECRET
*/}}
{{- define "leaflock.authSecretName" -}}
{{- .Values.secrets.existingSecret | default (include "leaflock.secretName" .) }}
{{- end }}

{{- define "leaflock.authSecretKey" -}}
{{- if .Values.secrets.existingSecret }}
{{- .Values.secrets.existingSecretKey | default "auth-secret" }}
{{- else }}
{{- "auth-secret" }}
{{- end }}
{{- end }}

{{/*
Common annotations
*/}}
{{- define "leaflock.annotations" -}}
{{- if .Values.commonAnnotations }}
{{ toYaml .Values.commonAnnotations }}
{{- end }}
{{- end }}

{{/*
Pod annotations for backend
*/}}
{{- define "leaflock.backend.podAnnotations" -}}
checksum/config: {{ include (print $.Template.BasePath "/configmap.yaml") . | sha256sum }}
{{- /* Hash the inputs, not the rendered Secret: a generated value differs per render */}}
checksum/secret: {{ .Values.secrets | toJson | sha256sum }}
{{- if .Values.backend.deployment.annotations }}
{{ toYaml .Values.backend.deployment.annotations }}
{{- end }}
{{- end }}

{{/*
Pod annotations for frontend
*/}}
{{- define "leaflock.frontend.podAnnotations" -}}
checksum/config: {{ include (print $.Template.BasePath "/configmap.yaml") . | sha256sum }}
{{- if .Values.frontend.deployment.annotations }}
{{ toYaml .Values.frontend.deployment.annotations }}
{{- end }}
{{- end }}

{{/*
Return the proper image pull secrets
*/}}
{{- define "leaflock.imagePullSecrets" -}}
{{- $pullSecrets := list }}
{{- if .Values.global.imagePullSecrets }}
  {{- $pullSecrets = .Values.global.imagePullSecrets }}
{{- end }}
{{- if .Values.backend.image.pullSecrets }}
  {{- $pullSecrets = concat $pullSecrets .Values.backend.image.pullSecrets }}
{{- end }}
{{- if .Values.frontend.image.pullSecrets }}
  {{- $pullSecrets = concat $pullSecrets .Values.frontend.image.pullSecrets }}
{{- end }}
{{- if (not (empty $pullSecrets)) }}
imagePullSecrets:
{{- range $pullSecrets }}
  - name: {{ . }}
{{- end }}
{{- end }}
{{- end }}

{{/*
Validate required values
*/}}
{{- define "leaflock.validateRequiredValues" -}}
{{- if and (not .Values.postgresql.enabled) (not .Values.externalDatabase.url) (not .Values.externalDatabase.existingSecret) }}
  {{- fail "Either postgresql.enabled must be true or externalDatabase.url / externalDatabase.existingSecret must be set" }}
{{- end }}
{{- if and (not .Values.redis.enabled) (not .Values.externalRedis.url) }}
  {{- fail "Either redis.enabled must be true or externalRedis.url must be set" }}
{{- end }}
{{- if and (not .Values.secrets.existingSecret) (not .Values.secrets.authSecret) (not .Values.secrets.autoGenerate) }}
  {{- fail "AUTH_SECRET is required: set secrets.existingSecret (recommended) or secrets.authSecret (at least 32 characters)" }}
{{- end }}
{{- if and .Values.secrets.authSecret (lt (len .Values.secrets.authSecret) 32) }}
  {{- fail "secrets.authSecret must be at least 32 characters" }}
{{- end }}
{{- end }}

{{/*
Backend environment variables that reference secrets or computed values.
Plain settings come from the ConfigMap via envFrom.
*/}}
{{- define "leaflock.backend.env" -}}
- name: AUTH_SECRET
  valueFrom:
    secretKeyRef:
      name: {{ include "leaflock.authSecretName" . }}
      key: {{ include "leaflock.authSecretKey" . }}
{{- if .Values.postgresql.enabled }}
- name: POSTGRESQL_HOST
  value: {{ include "leaflock.postgresql.serviceName" . | quote }}
- name: POSTGRESQL_PORT
  value: {{ include "leaflock.postgresql.port" . | quote }}
- name: POSTGRESQL_USER
  value: {{ .Values.postgresql.auth.username | quote }}
- name: POSTGRESQL_DATABASE
  value: {{ .Values.postgresql.auth.database | quote }}
- name: POSTGRESQL_SSLMODE
  value: {{ ternary "require" "disable" (.Values.postgresql.tls.enabled | default false) | quote }}
- name: POSTGRESQL_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "leaflock.postgresql.secretName" . }}
      key: {{ include "leaflock.postgresql.secretKey" . }}
{{- else if .Values.externalDatabase.existingSecret }}
- name: DATABASE_URL
  valueFrom:
    secretKeyRef:
      name: {{ .Values.externalDatabase.existingSecret }}
      key: {{ .Values.externalDatabase.existingSecretKey | default "database-url" }}
{{- else }}
- name: DATABASE_URL
  value: {{ .Values.externalDatabase.url | quote }}
{{- end }}
{{- if .Values.redis.enabled }}
- name: REDIS_URL
  value: {{ printf "%s:%v" (include "leaflock.redis.serviceName" .) (include "leaflock.redis.port" .) | quote }}
{{- if .Values.redis.auth.enabled }}
- name: REDIS_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ include "leaflock.redis.secretName" . }}
      key: {{ include "leaflock.redis.secretKey" . }}
{{- end }}
{{- else }}
- name: REDIS_URL
  value: {{ .Values.externalRedis.url | quote }}
{{- if .Values.externalRedis.existingSecret }}
- name: REDIS_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ .Values.externalRedis.existingSecret }}
      key: {{ .Values.externalRedis.existingSecretKey | default "redis-password" }}
{{- end }}
{{- end }}
{{- if and .Values.config.smtp.enabled .Values.config.smtp.existingSecret }}
- name: SMTP_PASSWORD
  valueFrom:
    secretKeyRef:
      name: {{ .Values.config.smtp.existingSecret }}
      key: {{ .Values.config.smtp.existingSecretKey | default "smtp-password" }}
{{- end }}
{{- end }}

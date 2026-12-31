{{/*
What is fixed for this connector and not a choice of the user. The README of chart-lib describes the settings:
https://github.com/OmniTrustILM/helm-common#settings
*/}}
{{- define "software-cryptography-provider.settings" -}}
{{- /* the default is the chart name, which is an alias with capital letters in the platform chart */}}
containerName: software-cryptography-provider
names:
  deployment: software-cryptography-provider-deployment
  service: software-cryptography-provider-service
  secret: software-cryptography-provider-secret
probePaths: {liveness: /health/liveness, readiness: /health/readiness, startup: /health/liveness}
env:
  - name: PORT
    value: {{ .Values.service.port | quote }}
  - name: LOGGING_LEVEL_COM_OTILM
    value: {{ .Values.logging.level | quote }}
  - name: JAVA_OPTS
    value: {{ .Values.javaOpts | quote }}
  - name: TOKEN_DELETE_ON_REMOVE
    value: {{ .Values.tokenDelete | quote }}
{{- /* values.yaml has the keys of the older charts, so a key that is missing was set to null by the user */}}
legacyValues: true
{{- /* also in values.yaml, whose new defaults an upgrade with --reuse-values does not read */}}
strategy: {type: Recreate}
proxy: true
database: {env: jdbc}
{{- if or .Values.existingSecret .Values.encryptionKey }}
secret:
  {{- with .Values.encryptionKey }}
  data:
    encryption_key: {{ . | quote }}
  {{- end }}
  env:
    - {name: ENCRYPTION_KEY, key: encryption_key, optional: {{ not (empty .Values.existingSecret) }}}
{{- end }}
{{- end -}}

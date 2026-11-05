{{- define "cybernews-agent.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "cybernews-agent.fullname" -}}
{{- printf "%s" (include "cybernews-agent.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

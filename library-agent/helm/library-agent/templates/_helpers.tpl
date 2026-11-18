{{- define "library-agent.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" -}}
{{- end -}}

{{- define "library-agent.fullname" -}}
{{- printf "%s" (include "library-agent.name" .) | trunc 63 | trimSuffix "-" -}}
{{- end -}}

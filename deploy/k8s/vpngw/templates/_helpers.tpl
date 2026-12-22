{{- define "vpngw.name" -}}
{{- .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}

{{/* The release name, or <release>-vpngw when it does not contain vpngw. */}}
{{- define "vpngw.fullname" -}}
{{- if contains .Chart.Name .Release.Name }}
{{- .Release.Name | trunc 63 | trimSuffix "-" }}
{{- else }}
{{- printf "%s-%s" .Release.Name .Chart.Name | trunc 63 | trimSuffix "-" }}
{{- end }}
{{- end }}

{{- define "vpngw.selectorLabels" -}}
app.kubernetes.io/name: {{ include "vpngw.name" . }}
app.kubernetes.io/instance: {{ .Release.Name }}
{{- end }}

{{- define "vpngw.labels" -}}
helm.sh/chart: {{ printf "%s-%s" .Chart.Name .Chart.Version | replace "+" "_" }}
{{ include "vpngw.selectorLabels" . }}
app.kubernetes.io/version: {{ include "vpngw.tag" . | quote }}
app.kubernetes.io/managed-by: {{ .Release.Service }}
{{- end }}

{{- define "vpngw.tag" -}}
{{- .Values.image.tag | default .Chart.AppVersion }}
{{- end }}

{{- define "vpngw.image" -}}
{{- $tag := include "vpngw.tag" . }}
{{- if not $tag }}{{ fail "image.tag: the image tag (the chart has no appVersion)" }}{{ end }}
{{- printf "%s:%s" .Values.image.repository $tag }}
{{- end }}

{{/* The Secret of the secret settings. */}}
{{- define "vpngw.secretName" -}}
{{- .Values.secrets.existingSecret | default (printf "%s-secrets" (include "vpngw.fullname" .)) }}
{{- end }}

{{/* The keys of that Secret, one per line: each is a setting read as <KEY>_FILE. */}}
{{- define "vpngw.secretKeys" -}}
{{- if .Values.secrets.existingSecret }}
{{- range .Values.secrets.keys }}
{{ . }}
{{- end }}
{{- else }}
{{- $keys := list "EMERGENCY_PASS" }}
{{- range $k, $v := (.Values.secrets.values | default dict) }}
{{- if $v }}{{ $keys = append $keys $k }}{{ end }}
{{- end }}
{{- range ($keys | uniq | sortAlpha) }}
{{ . }}
{{- end }}
{{- end }}
{{- end }}

{{/* The TLS Secret the gateway mounts, empty for none. */}}
{{- define "vpngw.tlsSecret" -}}
{{- if .Values.tls.certManager.enabled }}
{{- printf "%s-tls" (include "vpngw.fullname" .) }}
{{- else }}
{{- .Values.tls.secretName }}
{{- end }}
{{- end }}

{{- define "vpngw.portalHostname" -}}
{{- required "config.PORTAL_HOSTNAME: the name of the portal and the panel" .Values.config.PORTAL_HOSTNAME }}
{{- end }}

{{/* The settings of the ConfigMap: config over what the chart sets. */}}
{{- define "vpngw.config" -}}
{{- $chart := dict "PORTAL_HTTP_LISTEN" ":8080" }}
{{- if include "vpngw.tlsSecret" . }}
{{- $_ := set $chart "TLS_CERT_FILE" "/etc/vpngw/tls/tls.crt" }}
{{- $_ := set $chart "TLS_KEY_FILE" "/etc/vpngw/tls/tls.key" }}
{{- end }}
{{- $cfg := merge (deepCopy (.Values.config | default dict)) $chart }}
{{- range $k, $v := $cfg }}
{{- if not (kindIs "invalid" $v) }}
{{- /* YAML numbers come as floats: 10000000, not 1e+07. */}}
{{- if and (kindIs "float64" $v) (eq $v (floor $v)) }}{{ $v = int64 $v }}{{ end }}
{{ $k }}: {{ $v | toString | quote }}
{{- end }}
{{- end }}
{{- end }}

{{/* OpenVPN's port and protocol (TCP or UDP) from OPENVPN_PORT and OPENVPN_PROTO, checked against the gateway's other ports. */}}
{{- define "vpngw.openvpnProtocol" -}}
{{- $p := .Values.config.OPENVPN_PROTO | default "udp" | toString | lower }}
{{- if not (has $p (list "udp" "tcp")) }}
{{- fail (printf "config.OPENVPN_PROTO: udp or tcp, not %q" $p) }}
{{- end }}
{{- upper $p }}
{{- end }}

{{- define "vpngw.openvpnPort" -}}
{{- $port := .Values.config.OPENVPN_PORT | default 1194 | int }}
{{- if or (lt $port 1) (gt $port 65535) }}
{{- fail (printf "config.OPENVPN_PORT: a port from 1 to 65535, not %v" .Values.config.OPENVPN_PORT) }}
{{- end }}
{{- /* The pod's own ports: those of the Services, port 80 (the redirect to HTTPS), ocserv behind the SNI router, the DNS proxy. */}}
{{- $used := dict "TCP" (dict "80" "the redirect to HTTPS" "443" "AnyConnect and the portal" "4443" "ocserv behind the SNI router" "8080" "the portal behind the Ingress" "15053" "the DNS proxy") "UDP" (dict "443" "AnyConnect (DTLS)" "444" "the mesh" "500" "IKEv2" "4500" "IKEv2 (NAT-T)" "15053" "the DNS proxy") }}
{{- $proto := include "vpngw.openvpnProtocol" . }}
{{- with get (get $used $proto) (toString $port) }}
{{- fail (printf "config.OPENVPN_PORT: %d/%s is taken by %s; choose another port" $port (lower $proto) .) }}
{{- end }}
{{- $port }}
{{- end }}

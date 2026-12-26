import { api } from './client'

// The Gateway pages and Settings (internal/admin/api_gateway.go).

export interface Message {
  message: string
}

export interface ServiceProc {
  name: string
  running: boolean
  pid?: number
  since?: string
  restarts: number
  last_exit?: string
  output: string[]
}

export interface Certificate {
  source: string
  subject: string
  names: string[]
  issuer: string
  not_before?: string
  not_after?: string
  fingerprint: string
  error?: string
  uncovered: string[]
  file: string
}

export interface Services {
  vpn: boolean
  processes: ServiceProc[]
  idp?: { issuer: string; last_ok?: string; error?: string }
  db_error?: string
  certificate?: Certificate
  endpoints: { host: string; label?: string }[]
  problems: { page: string; severity: 'error' | 'warning'; title: string; detail?: string }[]
}

// Block: a block after failed sign-ins of a user (user:NAME), a VPN
// address (ip:), a panel address (portal:) or a metrics scraper (metrics:).
export interface Block {
  key: string
  since: string
  until: string
  failures: number
  logins: string[] // that failed, the last few
  addrs: string[] // where from
}

export interface FirewallState {
  counters: { key: string; label: string; packets: number; bytes: number }[]
  blocks: Block[]
  gateways: { name: string; installed: boolean }[]
  sessions: number
  firewall_missing: string[]
  ruleset: boolean
}

export type SettingKind = 'string' | 'int' | 'bool' | 'duration' | 'secret'

export interface Setting {
  key: string
  title: string
  section: string
  kind: SettingKind
  choices?: string[]
  help?: string
  value: string
  set: boolean
  default: string
  // env and file are fixed; auto: not set, vpngw derives or generates it
  // (auto says what is in use).
  origin: 'env' | 'file' | 'panel' | 'default' | 'auto'
  file?: string
  auto?: string
  panel?: string
  required?: boolean
  restart?: 'gateway' | 'part'
  problem?: string
}

export interface SettingsState {
  sections: { id: string; title: string; about: string }[]
  settings: Setting[]
  pending: string[]
  can_restart: boolean
}

export interface SettingsSaved extends Message {
  changed: string[]
  pending: string[]
}

export interface ConfigFile {
  name: string
  backend: string
  path: string
  secret?: boolean
  overridden: boolean
  updated_at?: string
  updated_by?: string
  // The generated config changed since the override was saved.
  stale?: boolean
}

export interface DiffLine {
  op: ' ' | '+' | '-'
  text: string
}

export interface ConfigDetail extends ConfigFile {
  generated: string
  effective: string
  error?: string
  diff: DiffLine[]
  // How the generated config changed since the override (when stale).
  base_diff: DiffLine[]
}

const enc = encodeURIComponent

export const gateway = {
  services: () => api.get<Services>('/api/services'),
  restartService: (name: string) => api.post<Message>(`/api/services/${enc(name)}/restart`),
  uploadCertificate: (cert: string | File, key: string | File) => {
    const f = new FormData()
    f.append('cert', cert)
    f.append('key', key)
    return api.post<Message>('/api/certificate', f)
  },
  firewall: () => api.get<FirewallState>('/api/firewall'),
  ruleset: () => api.get<{ ruleset: string }>('/api/firewall/ruleset'),
  unblock: (key: string) => api.post<Message>('/api/firewall/unblock', { key }),
  settings: () => api.get<SettingsState>('/api/settings'),
  saveSettings: (set: Record<string, string>, reset: string[]) => api.put<SettingsSaved>('/api/settings', { set, reset }),
  restart: () => api.post<Message>('/api/restart'),
  metricsURL: () => api.get<{ url: string; generated: boolean }>('/api/settings/metrics'),
  configs: () => api.get<{ configs: ConfigFile[] }>('/api/configs'),
  config: (name: string) => api.get<ConfigDetail>(`/api/configs/${enc(name)}`),
  saveConfig: (name: string, content: string) => api.put<Message>(`/api/configs/${enc(name)}`, { content }),
  resetConfig: (name: string) => api.del<Message>(`/api/configs/${enc(name)}`),
  rebaseConfig: (name: string) => api.post<Message>(`/api/configs/${enc(name)}/rebase`),
}

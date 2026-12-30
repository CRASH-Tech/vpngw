import { api } from './client'
import type { LoginView, Note, Rules } from '@/lib/rules'

// The user portal and the sign-in page (internal/portal/api.go).

export interface LoginState {
  vpn: boolean
  idp_ok: boolean
  node: string
  signed_in: boolean
  error?: string
}

// MeLogin is a VPN login with what it reaches (lib/rules) and its profiles.
export interface MeLogin extends LoginView {
  downloads: string[] // ovpn, mikrotik, ps1, mobileconfig, sswan, swanctl
}

// MeRules are the user's own rules with what they do on every login.
export interface MeRules {
  rules: Rules
  notes: Note[]
  logins: MeLogin[]
  message?: string
  error?: string
}

export interface MeSession {
  proto: string
  login: string
  from: string
  addr: string
  since?: string
  in: number
  out: number
}

export interface MeClient {
  description: string
  os: string
  file?: string
  name?: string
  size?: number
  link?: string
  store?: string
}

export interface Me {
  username: string
  email?: string
  emergency?: boolean
  admin: boolean
  groups: string[]
  password?: { active: boolean; issued?: string; expires?: string; session_ends?: string; last_ok?: string; last_error?: string; next_check?: string; permanent?: boolean; temporary_ends?: string }
  self_signed?: boolean
  routes_widened?: boolean
  no_routes?: boolean
  session_limit: number
  protocols: Record<string, boolean>
  endpoints: { host: string; label?: string }[]
  ike_id: string
  openvpn_port: number
  logins: MeLogin[]
  login_names: string[]
  sessions: MeSession[]
  clients: { protocol: string; items: MeClient[] }[]
  blocked?: { until: string; addrs: string[]; own: boolean }
  profile_link?: string // opens the .mobileconfig without a session (Safari after another browser)
}

export const me = {
  loginState: () => api.get<LoginState>('/api/login'),
  localLogin: (username: string, password: string, ret: string) => api.post<{ return: string }>('/api/login', { username, password, return: ret }),
  get: () => api.get<Me>('/api/me'),
  password: () => api.get<{ password: string }>('/api/me/password'),
  reissue: () => api.post<{ message: string }>('/api/me/password'),
  setPermanent: (permanent: boolean) => api.put<{ message: string }>('/api/me/password', { permanent }),
  rules: () => api.get<MeRules>('/api/me/rules'),
  previewRules: (r: Rules) => api.post<MeRules>('/api/me/rules/preview', r),
  saveRules: (r: Rules) => api.put<MeRules>('/api/me/rules', r),
  disconnect: (ip: string) => api.post<{ message: string }>(`/api/me/sessions/${encodeURIComponent(ip)}/disconnect`),
}

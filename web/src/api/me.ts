import { api } from './client'

// The user portal and the sign-in page (internal/portal/api.go).

export interface LoginState {
  vpn: boolean
  idp_ok: boolean
  node: string
  signed_in: boolean
  error?: string
}

export interface MeLogin {
  login: string
  error?: string
  networks: string[]
  domains?: string[]
  except?: string[]
  dns?: string[]
  domain?: string
  full_tunnel?: boolean
  warnings?: string[]
  downloads: string[] // ovpn, ps1, mobileconfig, sswan, swanctl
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
  password?: { active: boolean; issued?: string; session_ends?: string; last_ok?: string; last_error?: string; next_check?: string }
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
}

export const me = {
  loginState: () => api.get<LoginState>('/api/login'),
  localLogin: (username: string, password: string, ret: string) => api.post<{ return: string }>('/api/login', { username, password, return: ret }),
  get: () => api.get<Me>('/api/me'),
  password: () => api.get<{ password: string }>('/api/me/password'),
  reissue: () => api.post<{ message: string }>('/api/me/password'),
  disconnect: (ip: string) => api.post<{ message: string }>(`/api/me/sessions/${encodeURIComponent(ip)}/disconnect`),
}

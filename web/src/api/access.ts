import type { SeenAs, Source, Trace } from './mesh'
import { api } from './client'
import type { Note, Rules } from '@/lib/rules'
import type { Block } from './gateway'

// Access in the API (internal/admin/api_access.go): sessions, users, the
// journal, traffic.

export interface LiveSession {
  user: string
  email?: string
  login: string
  group?: string
  emergency?: boolean
  proto: string
  addr: string
  from: string
  cc?: string // the country of from
  state: string // active, or pending while the client connects
  since?: string
  created: string
  in: number // from the client
  out: number
  rate_in: number
  rate_out: number
  profile?: string
  gateway?: string
  networks: string[]
  full_tunnel?: boolean
  widened?: boolean // the profile changed since the client got its routes
  exit?: string // where its internet leaves now; this node without the internet
  exit_cc?: string
  current?: Profile // the profile now (firewall, DNS)
  routed?: Profile // the one the client got its routes with, when they differ
}

export interface Totals {
  count: number
  in: number
  out: number
  rate_in: number
  rate_out: number
}

export interface LiveSessions {
  sessions: LiveSession[]
  totals: Totals
  geo?: string // where the countries come from: db-ip, url, file, off
}

export interface MeshSession {
  node: string
  user: string
  login?: string
  group?: string
  proto: string
  addr: string
  from?: string
  cc?: string // the country of from
  allow?: string[] // what the user may reach
  internet?: boolean // the internet (allow: its complement less the user's exclusions)
  rules?: SessionRules // the user's own rules on it
  exit?: string // where its internet leaves now (older nodes: none)
  exit_cc?: string
  vpn_dns?: boolean
  since: string
  in: number
  out: number
  rate_in: number
  rate_out: number
}

// SessionRules are the user's own rules a session follows now.
export interface SessionRules {
  only?: boolean
  names?: string[] // "!name" excluded
  excluded?: string[]
  own_dns?: boolean
  bypass?: string[] // addresses of excluded names leaving around the exit now
  changed?: boolean // the routes came with another profile: a reconnect takes the new ones
}

export interface MeshSessions {
  sessions: MeshSession[]
  errors: Record<string, string>
  geo?: string
}

export interface DestCheck {
  addr: string
  net?: string
  label: string
  domain?: string
  allowed: boolean
  node?: string
  node_up?: boolean
  node_rx?: string
  ok: boolean
  verdict?: string
  path: string
  note?: string
  tech: string
  seen_as?: SeenAs[]
}

export interface SessionCheck {
  session: LiveSession
  firewall: { present: boolean; chain?: string; mark?: string; accepted?: string; error?: string }
  dests: DestCheck[]
  gateway: string
  counters: { name: string; packets: number }[]
  dns: string[]
  domains?: { include: string[]; except?: string[]; upstream?: string[] }
}

export interface User {
  name: string
  email?: string
  full_name?: string
  admin?: boolean
  permanent?: boolean // the password never ends and is not checked with the IdP
  status: 'active' | 'revoked' | 'expired' | 'none'
  groups: string[]
  last_check?: string
  last_check_ok?: string
  last_check_error?: string
  idp_fail_since?: string
  blocked_until?: string // the VPN refuses the user's sign-ins until then
  last_login?: string
  sessions: number
  day: [number, number]
  month: [number, number]
}

export interface Profile {
  id: string
  networks: string[]
  full_tunnel?: boolean
  gateway?: string
  dns: string[]
  domain?: string
  domains?: string[]
  except?: string[]
  upstream?: string[]
  domain_pool?: string
  client_pool?: string
  warnings?: string[]
  // The user's rules (lib/rules LoginView).
  internet?: boolean
  only?: boolean
  excluded?: string[]
  names?: string[]
  own_dns?: boolean
  dns_gateway?: boolean
  resolvers?: string[]
}

export interface Login {
  login: string
  group?: string
  plain?: boolean
  error?: string
  profile?: Profile
  via: string[]
  default: string
  widened?: Record<string, number>
  notes?: Note[]
  bypass?: string[]
  reconnect?: string[]
  exit?: string // where its internet leaves now; this node without the internet
  exit_cc?: string
  downloads: string[] // profiles access.downloadURL makes; none without a password
}

export interface UserDetail extends User {
  sub: string
  password_issued?: string
  password_expires?: string
  session_ends?: string
  idp_groups: string[]
  logins: Login[]
  live: LiveSession[]
  claim?: string
  rules: Rules
  rule_notes: Note[]
  blocks: Block[] // the user's own, then those of addresses the user failed from
}

export interface TrafficBucket {
  ts: string
  in: number
  out: number
}

// By minute for the last hour (up to the last whole minute), by hour for
// 48 hours, by day (UTC) for 30 days; in: from the clients, out: to them.
export interface TrafficSeries {
  minutes: TrafficBucket[]
  hours: TrafficBucket[]
  days: TrafficBucket[]
}

// A user's traffic over the nodes of the mesh (each counts its own
// sessions): the sum, each node's, and the nodes that could not tell.
export interface UserTraffic extends TrafficSeries {
  nodes: (TrafficSeries & { node: string })[]
  errors: Record<string, string>
}

export interface PastSession {
  proto: string
  login: string
  addr: string
  from: string
  start: string
  end?: string
  in: number
  out: number
  reason?: string
}

export interface JournalEntry {
  id: number
  time: string
  level: string
  event: string
  actor?: string
  user?: string
  proto?: string
  ip?: string
  message: string
}

export interface JournalPage {
  entries: JournalEntry[]
  before?: number
  events: string[]
  protocols: string[]
}

export interface Message {
  message: string
}

// Groups (internal/admin/api_groups.go): the IdP groups with VPN settings
// this node knows from its users' claims.
export interface GroupBrief {
  name: string
  members: number
  active: number
  sessions: number
  networks: number
  pool?: string
  gateway?: string
  problems: number
  from: string
  from_at?: string
  error?: string
}

// In the detail, members and problems are lists.
export interface GroupDetail extends Omit<GroupBrief, 'problems' | 'members'> {
  profile?: Profile
  pool_sources: Source[]
  pool_error?: string
  members: GroupMember[]
  live: LiveSession[]
  problems: string[]
  routes: { network: string; trace?: Trace; error?: string }[]
  gateway_problems: string[]
}

export interface GroupMember {
  user: string
  active: boolean
  error?: string
  sessions: number
}

const u = (name: string) => `/api/users/${encodeURIComponent(name)}`

export const access = {
  meshSessions: () => api.get<MeshSessions>('/api/mesh/sessions'),
  check: (ip: string, dst = '') => api.get<SessionCheck>(`/api/sessions/${encodeURIComponent(ip)}${dst ? `?dst=${encodeURIComponent(dst)}` : ''}`),
  disconnect: (ip: string) => api.post<Message>(`/api/sessions/${encodeURIComponent(ip)}/disconnect`),
  users: () => api.get<{ users: User[] }>('/api/users'),
  user: (name: string) => api.get<UserDetail>(u(name)),
  userTraffic: (name: string) => api.get<UserTraffic>(`${u(name)}/traffic`),
  userSessions: (name: string) => api.get<{ sessions: PastSession[] }>(`${u(name)}/sessions`),
  revoke: (name: string) => api.post<Message>(`${u(name)}/revoke`),
  resetRules: (name: string) => api.del<Message>(`${u(name)}/rules`),
  // A profile of the user's login as the portal makes it; OpenVPN with the
  // login and password saved.
  downloadURL: (name: string, kind: string, login: string) =>
    `${u(name)}/download/${kind}?${new URLSearchParams({ login, ...(kind === 'ovpn' ? { saved: '1' } : {}) })}`,
  revalidate: () => api.post<Message>('/api/users/revalidate'),
  journal: (query: string) => api.get<JournalPage>(`/api/journal${query ? `?${query}` : ''}`),
  traffic: () => api.get<TrafficSeries>('/api/traffic'),
  groups: () => api.get<GroupBrief[]>('/api/groups'),
  group: (name: string) => api.get<GroupDetail>(`/api/groups/${encodeURIComponent(name)}`),
}

// The journal's filters, as the address and the API take them.
export const journalFilters = ['user', 'event', 'protocol', 'q', 'since', 'until'] as const
export type JournalFilter = (typeof journalFilters)[number]

// journalQuery builds the API query of the filters set (and a page).
export function journalQuery(f: Partial<Record<JournalFilter, string>>, before?: number): string {
  const q = new URLSearchParams()
  for (const k of journalFilters) {
    const v = f[k]?.trim()
    if (v) q.set(k, v)
  }
  if (before) q.set('before', String(before))
  return q.toString()
}

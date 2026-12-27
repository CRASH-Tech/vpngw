import { api } from './client'
import type { MeshSession } from './access'

// The mesh in the API (internal/admin/api_mesh.go): the map, nodes, this
// node, links, networks, trace.

// What a network a node offers is for this node (tunnels.MapExport).
export type ExportRole = 'here' | 'active' | 'backup' | 'down' | 'host'

export interface MapExport {
  prefix: string
  role: ExportRole
  backup?: boolean // the node offers it as a backup, whatever its role is now
}

export interface MapNode {
  key: string
  name: string
  addr?: string
  iface?: string
  version?: string
  self?: boolean
  neighbor?: boolean
  reachable: boolean
  hops?: number
  path?: string[]
  exit?: boolean
  sessions: number
  exports?: MapExport[]
  updated?: string
  rx?: number
  tx?: number
  pos?: { x: number; y: number }
  public?: string[] // how other nodes reach it (endpoints)
  seen?: string // the address it is seen from
  cc?: string // its country
  pools?: string[] // its VPN clients' ranges
  transit?: string[] // its routed hosts
  routed?: string[] // sources it takes untranslated
}

export interface MapLink {
  a: string
  b: string
  state: string // up, degraded, down, disabled
  rtt?: number
  loss?: number
  mtu?: number
  rate: number // bytes/s, both ways
  ab?: number // bytes/s from a to b
  ba?: number
  own?: boolean
}

// Where the countries come from (internal/geoip).
export interface GeoStatus {
  source: 'db-ip' | 'file' | 'off'
  built?: string
  error?: string
}

export interface MeshMap {
  self: string
  time: string
  nodes: MapNode[]
  links: MapLink[]
  geo?: GeoStatus
}

export interface LinkSample {
  t: number
  up: boolean
  rtt?: number
  loss?: number
  rx: number
  tx: number
}

export interface LinkHistory {
  neighbor: string
  key: string
  samples: LinkSample[]
}

// NAT along the way (internal/tunnels/nat.go): which source address a
// destination sees, hop by hop.
export interface Source {
  prefix: string
  proto?: string
  live?: boolean
  host?: boolean
}

export type TranslationKind = 'dnat' | 'overlay' | 'masquerade' | 'routed' | 'none'

export interface Translation {
  node: string
  kind: TranslationKind
  from?: string
  to?: string // '' for a masquerade whose address is not known here
  dev?: string
  why: string
}

export interface SeenAs {
  source: string
  proto?: string
  live?: boolean
  exit?: string
  arrives?: string
  addr?: string // '' not known
  routed?: boolean
  done?: boolean
  chain: Translation[]
  lan?: string
  no_return?: boolean
  note?: string
}

export interface UserRoute {
  networks?: string[]
  prefix: string
  internet?: boolean
  exit?: string
  host?: boolean
  via?: string
  drop?: boolean
  backups?: string[]
  fallback?: boolean // its vpnGateway is down: the nearest internet exit in another country
  seen?: SeenAs[]
}

export interface UserExit {
  node: string
  self?: boolean
  iface?: string
  path?: string[]
  reachable: boolean
  out: number
  in: number
}

export interface UserPaths {
  node: string
  session: MeshSession
  allowed: string[]
  routes: UserRoute[]
  exits: UserExit[]
  usage_error?: string
}

export interface Subjects {
  node: string
  logins: string[]
  sources: string[]
  groups: string[]
}

export interface TraceExit {
  node: string
  self?: boolean
  hop?: boolean
  role: string // in use, backup, down, waiting, bypassed
  path?: string[]
  reachable: boolean
  backup?: boolean // it offers the network as a backup, whatever its role is now
}

export interface RouteInfo {
  prefix?: string
  dev?: string
  via?: string
  error?: string
}

export interface Delivery {
  node: string
  error?: string
  export?: string
  accepts: boolean
  reason?: string
  route: RouteInfo
  sources?: { src: string; translation: Translation; addr?: string; kept?: boolean; lan?: string; no_return?: boolean; note?: string }[]
}

export interface Trace {
  node: string
  subject: string
  about?: string
  dst?: string
  name?: string
  domain?: boolean
  access?: string // allowed, blocked
  network?: string
  kind?: string // mesh, internet, node, host, drop
  prefix?: string
  gateway?: string // the client's vpnGateway, when it decides (the internet)
  gateway_from?: string
  fallback?: boolean // none of its nodes is up: the nearest internet exit in another country
  exit?: string
  via?: string
  exits: TraceExit[]
  host_route?: RouteInfo
  steps: string[]
  delivery?: Delivery[]
  ways?: UserPaths
  sources?: Source[]
  seen_as?: SeenAs[]
}

export interface TraceQuery {
  node: string
  client?: string // a login or a routed host's address
  dst?: string
}

export interface NodeLink {
  name?: string
  key: string
  state: string
  rtt?: number
  loss?: number
  mtu?: number
}

export interface MeshNode {
  name: string
  key: string
  addr?: string
  iface?: string
  mtu?: number
  version?: string
  self?: boolean
  neighbor?: boolean
  reachable: boolean
  hops?: number
  cost?: number
  via?: string
  path: string[]
  exports: MapExport[]
  exit?: boolean
  backup: string[] // exports it offers only as a backup
  pools: string[]
  transit: string[]
  routed: string[]
  links: NodeLink[]
  public: string[]
  panel?: string
  updated?: string
  rx: number
  tx: number
  sessions: number
}

// Where a setting's value comes from.
export type Origin = 'env' | 'admin' | 'default'

export interface LANRoute {
  sources: string[]
  via: string
  dev: string
  networks: string[]
}

// What a new node key means for a neighbour: it takes it over the link
// itself (ok), or has to be given it by hand (down, or why).
export interface KeyChange {
  name: string
  ok: boolean
  down?: boolean
  why?: string
}

export interface SelfNode {
  name: string
  key: string
  key_from: 'env' | 'generated'
  running: boolean
  since?: string
  error?: string
  join_error?: string
  address: string
  address_auto: boolean
  listen: string[]
  listen_setting: string
  listen_failed: string[]
  public: string[]
  mtu: number
  transport: string
  transit: number
  dropped: number
  exports: string[]
  exports_text: string // TUNNEL_EXPORTS with the marks
  exports_from: Origin
  routed: string[]
  routed_from: Origin
  lan_routes: LANRoute[]
  source_routes: { prefix: string; dev: string; node: string }[]
  routed_problems: string[]
  pools: string[]
  transit_sources: string[]
  transit_gateway: string // the via of the transit networks
  transit_gateway_info?: { desc: string; missing?: boolean }
  exit_nodes: string[]
  transit_domains?: { include: string[]; except?: string[]; via: string; dns?: string }
  panel: string
}

export interface Reason {
  text: string
  detail?: string
}

export interface Link {
  name: string
  public_key: string
  endpoint?: string
  transport?: string
  keepalive?: number
  disabled?: boolean
  source: 'admin' | 'auto' | 'env' // auto: linked by itself, every node of the mesh with every other
  iface: string
  state: string // up, degraded, down, waiting, disabled
  around?: string[] // no direct link now: the nodes traffic to it goes through, it last
  connected: boolean
  from?: string
  interface_up: boolean
  mtu?: number
  path_mtu?: number
  rtt?: number
  loss?: number
  direction?: string
  via?: string
  up_since?: string
  last_up?: string
  down_since?: string
  reconnects?: number
  last_error?: Reason
  endpoints: { endpoint: string; current?: boolean; last_ok?: string; error?: Reason }[]
  rx: number
  tx: number
}

export interface Reject {
  from: string
  transport: string
  kind: string
  reason: string
  key?: string
  count: number
  first: string
  last: string
}

export interface Invite {
  key: string
  state: string // pending, used, expired, revoked
  created_at: string
  created_by?: string
  expires_at: string
  used_at?: string
  used_by?: string
}

export interface Links {
  node: string
  links: Link[]
  rejects: Reject[]
  refused: Record<string, number>
  invites: Invite[]
  can_invite: boolean
  cannot_invite?: string
  invite_endpoints: string // suggested address for new nodes, '' none known
  join_error?: string
  listens: boolean
  transports: string[]
  default_transport: string
}

export interface LinkForm {
  public_key: string
  endpoint: string
  transport: string
  keepalive: number
  disabled: boolean
}

export interface Offer {
  node: string
  self?: boolean
  reachable: boolean
  hops?: number
  role: ExportRole
  backup?: boolean // offered as a backup, whatever its role is now
  ours?: 'routed' | 'partly' | 'nat'
  routed: string[]
  seen: SeenAs[]
  asked?: boolean
}

export interface ExitChoice {
  node: string
  self?: boolean
  up: boolean
  settled: boolean
  hop?: boolean
  backup?: boolean
  in_use?: boolean
  cost?: number // path cost: round-trip ms plus loss
  clients: number
}

export interface Network {
  prefix: string
  internet?: boolean
  here?: boolean
  state: 'here' | 'used' | 'backup' | 'down' | 'unused'
  offers: Offer[]
  exit?: { candidates: ExitChoice[] }
  local?: boolean
}

export interface Networks {
  node: string
  networks: Network[]
  gateways: { gateway: string; groups: string[]; problems: string[] }[] // vpnGateway of the groups
  failback_hold: string
  sources: string[]
  nat?: NATInfo[]
  seen_problems: string[]
}

export interface NATInfo {
  node: string
  error?: string
  exports: { prefix: string; dev?: string; addr?: string; accepts: boolean }[]
  routed: string[]
  lan: { sources: string[]; via: string; dev: string; networks: string[] }[]
  returns: { prefix: string; dev: string; node: string }[]
  problems: string[]
}

type Message = { message: string }
const q = encodeURIComponent

export const mesh = {
  map: () => api.get<MeshMap>('/api/mesh/map'),
  savePositions: (pos: Record<string, { x: number; y: number }>) => api.put<{ ok: boolean }>('/api/mesh/positions', pos),
  history: (node: string) => api.get<{ links: LinkHistory[] }>(`/api/mesh/links/history?node=${q(node)}`),
  paths: (node: string, addr: string) => api.get<UserPaths>(`/api/mesh/paths?node=${q(node)}&addr=${q(addr)}`),
  subjects: (node: string) => api.get<Subjects>(`/api/mesh/subjects?node=${q(node)}`),
  trace: (t: TraceQuery) => api.get<Trace>(`/api/mesh/trace?${traceParams(t)}`),

  nodes: () => api.get<MeshNode[]>('/api/mesh/nodes'),
  self: () => api.get<SelfNode>('/api/mesh/self'),
  setExports: (exports: string, routed: string) => api.put<Message>('/api/mesh/self/exports', { exports, routed }),
  checkNewKey: () => api.get<{ neighbours: KeyChange[] }>('/api/mesh/self/new-key'),
  newKey: () => api.post<Message & { key: string; neighbours: KeyChange[] }>('/api/mesh/self/new-key'),
  restart: () => api.post<Message>('/api/mesh/self/restart'),

  links: () => api.get<Links>('/api/mesh/links'),
  saveLink: (name: string, f: LinkForm) => api.put<Message>(`/api/mesh/links/${q(name)}`, f),
  deleteLink: (name: string) => api.del<Message>(`/api/mesh/links/${q(name)}`),
  toggleLink: (name: string) => api.post<Message>(`/api/mesh/links/${q(name)}/toggle`),
  remote: (name: string) => api.get<{ name: string; config: string }>(`/api/mesh/links/${q(name)}/remote`),
  invite: (ttl: string, endpoints: string) => api.post<{ join: string; expires: string }>('/api/mesh/invites', { ttl, endpoints }),
  revokeInvite: (key: string) => api.del<Message>(`/api/mesh/invites/${q(key)}`),
  join: (join: string, endpoints: string) => api.post<Message>('/api/mesh/join', { join, endpoints }),

  networks: (nat = false) => api.get<Networks>(`/api/mesh/networks${nat ? '?nat=1' : ''}`),
}

// traceParams: a client that is an IPv4 address is a routed host, anything
// else a login.
export function traceParams(t: TraceQuery): string {
  const p = new URLSearchParams({ node: t.node, dst: (t.dst ?? '').trim() })
  const c = (t.client ?? '').trim()
  if (/^\d+\.\d+\.\d+\.\d+$/.test(c)) p.set('host', c)
  else if (c) p.set('login', c)
  return p.toString()
}

export const isDefault = (prefix?: string) => prefix === '0.0.0.0/0' || prefix === '::/0'

// What each export role means, for people, and how it is drawn.
export const roleInfo: Record<string, { state: 'ok' | 'warn' | 'bad' | ''; text: string; title?: string }> = {
  here: { state: 'ok', text: 'offered here' },
  active: { state: 'ok', text: 'in use' },
  backup: { state: '', text: 'backup' },
  down: { state: 'bad', text: 'down' },
  host: { state: '', text: 'not used', title: "The internet leaves through this node's own route; a group's vpnGateway may name this exit" },
}

export const usedRole = (r: string) => r === 'here' || r === 'active'

// offerInfo: an offer's role as shown, a backup in use said to be one.
export function offerInfo(o: { role: string; backup?: boolean }): { state: 'ok' | 'warn' | 'bad' | ''; text: string; title?: string } {
  if (o.backup && usedRole(o.role)) return { state: 'ok', text: 'backup · in use', title: 'Offered as a backup: no node offering it without the mark is up' }
  return roleInfo[o.role] ?? { state: '', text: o.role }
}

// backupInUse: what is in use of a network's offers is a backup.
export const backupInUse = (offers: { role: string; backup?: boolean }[]) => {
  const used = offers.filter((o) => usedRole(o.role))
  return used.length > 0 && used.every((o) => o.backup)
}

export function linkState(l: { state: string; loss?: number }): 'ok' | 'warn' | 'bad' | '' {
  if (l.state === 'down') return 'bad'
  if (l.state === 'disabled' || l.state === 'waiting') return ''
  if (l.state === 'degraded' || (l.loss ?? 0) > 0.01) return 'warn'
  return 'ok'
}

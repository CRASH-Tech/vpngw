import type { NavGroup } from './nav'
import { proto } from './format'
import { contains, parsePrefix } from './meshmap'

// What search (Ctrl K) finds: pages; with a query, users, this node's
// sessions, nodes of the mesh, its networks and settings too.
export interface SearchResult {
  key: string
  title: string
  hint: string
  icon: string
  mono?: boolean
  to: { name: string; params?: Record<string, string>; query?: Record<string, string> }
}

export interface MeshLike {
  nodes: { name: string; addr?: string; self?: boolean }[]
  networks: string[] // prefixes offered in the mesh
}

interface UserLike {
  name: string
  email?: string
  full_name?: string
}

interface SettingLike {
  key: string
  title: string
  section: string
}

interface SessionLike {
  user: string
  login: string
  addr: string
  from: string
  proto: string
}

const LIMIT = 8

export function searchResults(
  query: string,
  groups: NavGroup[],
  users: UserLike[],
  sessions: SessionLike[],
  mesh: MeshLike = { nodes: [], networks: [] },
  settings: SettingLike[] = [],
): SearchResult[] {
  const s = query.trim().toLowerCase()
  const pages: SearchResult[] = groups
    .flatMap((g) => g.items.map((i) => ({ ...i, section: g.title ?? '' })))
    .filter((i) => !s || `${i.section} ${i.title} ${i.about ?? ''}`.toLowerCase().includes(s))
    .map((i) => ({ key: `page:${i.route}`, title: i.title, hint: i.section, icon: i.icon, to: { name: i.route } }))
  if (!s) return pages
  // An address finds its session first.
  const found: SearchResult[] = sessions
    .filter((x) => `${x.addr} ${x.from} ${x.user} ${x.login}`.toLowerCase().includes(s))
    .slice(0, LIMIT)
    .map((x) => ({ key: `session:${x.addr}`, title: x.addr, hint: `${x.login} · ${proto(x.proto)} from ${x.from}`, icon: 'broadcast', mono: true, to: { name: 'session', params: { ip: x.addr } } }))
  const people: SearchResult[] = users
    .filter((u) => `${u.name} ${u.email ?? ''} ${u.full_name ?? ''}`.toLowerCase().includes(s))
    .slice(0, LIMIT)
    .map((u) => ({ key: `user:${u.name}`, title: u.name, hint: u.email ?? '', icon: 'users', to: { name: 'user', params: { name: u.name } } }))
  const nodes: SearchResult[] = mesh.nodes
    .filter((n) => `${n.name} ${n.addr ?? ''}`.toLowerCase().includes(s))
    .slice(0, LIMIT)
    .map((n) => ({ key: `node:${n.name}`, title: n.name, hint: `node${n.self ? ' (this one)' : ''}${n.addr ? ` · ${n.addr}` : ''}`, icon: 'node', to: { name: 'node', params: { name: n.name } } }))
  // A network by its prefix, or the networks holding an address.
  const isAddr = parsePrefix(s) !== null
  const nets: SearchResult[] = mesh.networks
    .filter((p) => (isAddr ? contains(p, s) : p.includes(s)))
    .slice(0, LIMIT)
    .map((p) => ({ key: `net:${p}`, title: p, hint: isAddr ? `network holding ${s}` : 'network', icon: 'environments', mono: true, to: { name: 'networks', query: { q: p } } }))
  // A setting by its title or variable name (spaces for underscores).
  const key = s.replace(/\s+/g, '_')
  const sets: SearchResult[] = settings
    .filter((x) => x.title.toLowerCase().includes(s) || x.key.toLowerCase().includes(key))
    .slice(0, LIMIT)
    .map((x) => ({ key: `setting:${x.key}`, title: x.title, hint: `setting ${x.key}`, icon: 'settings', to: { name: 'settings', query: { key: x.key } } }))
  return /^[\d./]+$/.test(s) ? [...found, ...nodes, ...nets, ...people, ...pages, ...sets] : [...people, ...nodes, ...found, ...nets, ...pages, ...sets]
}

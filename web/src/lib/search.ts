import type { NavGroup } from './nav'
import { proto } from './format'

// What search (Ctrl K) finds: pages; with a query, users and this node's
// sessions too.
export interface SearchResult {
  key: string
  title: string
  hint: string
  icon: string
  mono?: boolean
  to: { name: string; params?: Record<string, string> }
}

interface UserLike {
  name: string
  email?: string
  full_name?: string
}

interface SessionLike {
  user: string
  login: string
  addr: string
  from: string
  proto: string
}

const LIMIT = 8

export function searchResults(query: string, groups: NavGroup[], users: UserLike[], sessions: SessionLike[]): SearchResult[] {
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
  return /^[\d.]+$/.test(s) ? [...found, ...people, ...pages] : [...people, ...found, ...pages]
}

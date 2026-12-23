// Users' own rules (internal/policy/rules.go): what goes through the VPN,
// as the portal edits them and the portal and the panel show them.

export interface Exclusion {
  entry: string
  own_dns?: boolean
}

export interface LoginRules {
  group: string
  entries: string[]
}

export interface Rules {
  exclude?: Exclusion[]
  logins?: LoginRules[]
}

// Note is a problem of the rules. error: they cannot be saved so; all: the
// entry is in the list for every login; group: the login it is about.
export interface Note {
  error?: boolean
  all?: boolean
  group?: string
  entry?: string
  text: string
}

// LoginView is what a login reaches, the portal's and the panel's alike.
export interface LoginView {
  login: string
  group: string
  error?: string
  networks: string[]
  domains?: string[]
  except?: string[]
  dns?: string[]
  domain?: string
  full_tunnel?: boolean
  internet?: boolean
  only?: boolean
  excluded?: string[]
  names?: string[]
  own_dns?: boolean
  dns_gateway?: boolean
  exit?: string
  bypass?: string[]
  reconnect?: string[]
  notes?: Note[]
  warnings?: string[]
}

export const quickPicks = ['192.168.0.0/24', '192.168.1.0/24', '10.0.0.0/24']

// isNetwork tells a network entry from a domain (as the server does: digits,
// dots and an optional /bits).
export function isNetwork(entry: string): boolean {
  return /^!?\s*[\d.]+(\/\d+)?$/.test(entry.trim())
}

// parseEntries reads a list typed one entry per line (or separated by
// commas or spaces); empty lines go.
export function parseEntries(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((e) => e.trim())
    .filter((e) => e !== '')
}

export function loginEntries(r: Rules, group: string): string[] {
  return r.logins?.find((l) => l.group.toLowerCase() === group.toLowerCase())?.entries ?? []
}

// withLogin returns rules with the list of one login replaced (an empty
// list removes it).
export function withLogin(r: Rules, group: string, entries: string[]): Rules {
  const logins = (r.logins ?? []).filter((l) => l.group.toLowerCase() !== group.toLowerCase())
  if (entries.length) logins.push({ group, entries })
  logins.sort((a, b) => a.group.localeCompare(b.group))
  return { exclude: r.exclude ?? [], logins }
}

// sameRules compares rules as saved (order of the lists aside).
export function sameRules(a: Rules, b: Rules): boolean {
  const norm = (r: Rules) =>
    JSON.stringify({
      x: (r.exclude ?? []).map((e) => `${e.entry.trim().toLowerCase()}|${!!e.own_dns}`).sort(),
      l: (r.logins ?? [])
        .filter((l) => l.entries.length)
        .map((l) => `${l.group.toLowerCase()}:${l.entries.map((e) => e.trim().toLowerCase()).join(',')}`)
        .sort(),
    })
  return norm(a) === norm(b)
}

export type Mode = 'all' | 'all-less' | 'split' | 'only'

export function mode(l: LoginView): Mode {
  if (l.full_tunnel) return 'all'
  if (l.internet) return 'all-less'
  if (l.only) return 'only'
  return 'split'
}

export const modeTitle: Record<Mode, string> = {
  all: 'all traffic',
  'all-less': 'all traffic, less exclusions',
  split: 'split tunnel',
  only: 'only what is listed',
}

// through is what a login sends through the VPN: its networks (or the
// internet), the sites.
export function through(l: LoginView): { internet: boolean; networks: string[]; sites: string[]; everySite: boolean } {
  const user = (l.names ?? []).filter((n) => !n.startsWith('!'))
  const sites = l.domains?.length ? l.domains : user.filter((n) => n !== '*').map(siteLabel)
  return {
    internet: !!l.internet || !!l.full_tunnel,
    networks: l.internet || l.full_tunnel ? [] : l.networks,
    sites,
    everySite: !l.domains?.length && user.includes('*'),
  }
}

// outside is what stays outside the VPN on a login: the networks and sites
// the user (or the group) excludes, and the addresses that leave around the
// exit now.
export function outside(l: LoginView): { networks: string[]; sites: string[]; bypass: string[] } {
  const sites = [...(l.except ?? []), ...(l.names ?? []).filter((n) => n.startsWith('!')).map((n) => siteLabel(n.slice(1)))]
  return { networks: l.excluded ?? [], sites: [...new Set(sites)], bypass: l.bypass ?? [] }
}

// siteLabel shows a top-level domain as "*.ru".
export function siteLabel(name: string): string {
  return name === '*' || name.includes('.') ? name : `*.${name}`
}

// notesOf are the notes about one login; notes about entries for every
// login only when they say something about this login.
export function notesOf(notes: Note[], group: string): Note[] {
  return notes.filter((n) => (n.group ?? '').toLowerCase() === group.toLowerCase())
}

// commonNotes are the notes of the list for every login without a login
// (the same note once).
export function commonNotes(notes: Note[]): Note[] {
  const seen = new Set<string>()
  return notes.filter((n) => {
    if (!n.all || n.group) return false
    const k = `${n.entry}|${n.text}`
    if (seen.has(k)) return false
    seen.add(k)
    return true
  })
}

// reconnectNote says what a login's live sessions need for the new routes.
export function reconnectNote(protos: string[] | undefined): string {
  if (!protos?.length) return ''
  if (protos.includes('ikev2')) return 'Reconnect for the new routes; with the Windows script or the strongSwan app on Android, download the profile again first.'
  return 'Reconnect for the new routes.'
}

export interface Example {
  title: string
  every?: boolean // the list for every login
  entries: string[]
  note: string
}

export const examples: Example[] = [
  { title: 'Home networks outside the VPN', every: true, entries: ['192.168.1.0/24'], note: 'On every login: your printer and NAS stay reachable.' },
  { title: 'Everything through the VPN except Russian sites', entries: ['!*.ru'], note: 'They leave from the node you connect to; nothing leaks.' },
  {
    title: 'Every site through the VPN, Russian ones through your provider',
    entries: ['*', '!*.ru'],
    note: 'Traffic without DNS (addresses typed in, some games and calls) goes outside the VPN.',
  },
  { title: 'Only YouTube through the VPN', entries: ['youtube.com', 'googlevideo.com', 'ytimg.com', 'ggpht.com'], note: 'The rest goes outside it.' },
  { title: 'Work network and a few sites', entries: ['10.1.0.0/16', 'youtube.com'], note: 'Only these through the VPN.' },
]

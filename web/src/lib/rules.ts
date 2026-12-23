// Users' own rules (internal/policy/rules.go): what goes through the VPN,
// as the portal edits them and the portal and the panel show them.

// LoginRules are one login's rules: entries without "!" are the only ones
// through the VPN, "!entry" goes direct; own_dns: "Use VPN DNS" off.
export interface LoginRules {
  group: string
  entries: string[]
  own_dns?: boolean
}

export interface Rules {
  logins?: LoginRules[]
}

// Note is a problem of the rules. error: they cannot be saved so; group:
// the login it is about.
export interface Note {
  error?: boolean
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
  exit_cc?: string
  bypass?: string[]
  reconnect?: string[]
  notes?: Note[]
  warnings?: string[]
}

// parseEntries reads a list typed one entry per line (or separated by
// commas or spaces); empty lines go.
export function parseEntries(text: string): string[] {
  return text
    .split(/[\s,;]+/)
    .map((e) => e.trim())
    .filter((e) => e !== '')
}

// loginRules are the rules of one login (none: empty).
export function loginRules(r: Rules, group: string): LoginRules {
  const l = r.logins?.find((x) => x.group.toLowerCase() === group.toLowerCase())
  return { group, entries: [...(l?.entries ?? [])], own_dns: !!l?.own_dns }
}

// withLogin returns rules with the rules of one login replaced (none
// removes it).
export function withLogin(r: Rules, l: LoginRules): Rules {
  const logins = (r.logins ?? []).filter((x) => x.group.toLowerCase() !== l.group.toLowerCase())
  if (l.entries.length || l.own_dns) logins.push({ group: l.group, entries: [...l.entries], ...(l.own_dns ? { own_dns: true } : {}) })
  logins.sort((a, b) => a.group.localeCompare(b.group))
  return { logins }
}

// sameRules compares rules as saved (order of the logins aside).
export function sameRules(a: Rules, b: Rules): boolean {
  const norm = (r: Rules) =>
    JSON.stringify(
      (r.logins ?? [])
        .filter((l) => l.entries.length || l.own_dns)
        .map((l) => `${l.group.toLowerCase()}:${!!l.own_dns}:${l.entries.map((e) => e.trim().toLowerCase()).join(',')}`)
        .sort(),
    )
  return norm(a) === norm(b)
}

// only are a login's entries through the VPN, direct the ones with "!"
// (without it).
export const onlyOf = (l: LoginRules) => l.entries.filter((e) => !e.startsWith('!'))
export const directOf = (l: LoginRules) => l.entries.filter((e) => e.startsWith('!')).map((e) => e.slice(1))

// usesVPNDNS: the client asks the VPN's DNS servers (and only them, for
// the internet).
export const usesVPNDNS = (l: LoginView) => (!!l.dns_gateway || !!l.dns?.length) && !l.own_dns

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

// routing is a login's row as the portal and the panel show it: what goes
// via the VPN, what direct ("rest" when it is not a full tunnel: whatever
// is not listed goes direct too) and whether the VPN DNS is used.
export function routing(l: LoginView): { via: string[]; direct: string[]; rest: boolean; dns: boolean } {
  const t = through(l)
  const o = outside(l)
  return {
    via: [...(t.internet ? ['internet'] : []), ...t.networks, ...(t.everySite ? ['every site'] : []), ...t.sites],
    direct: [...o.networks, ...o.sites],
    rest: !t.internet,
    dns: usesVPNDNS(l),
  }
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

// reconnectNote says what a login's live sessions need for the new routes.
export function reconnectNote(protos: string[] | undefined): string {
  if (!protos?.length) return ''
  if (protos.includes('ikev2')) return 'Reconnect for the new routes; with the Windows script or the strongSwan app on Android, download the profile again first.'
  return 'Reconnect for the new routes.'
}

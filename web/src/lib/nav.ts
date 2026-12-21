// The sidebar: sections and their pages (docs/rework.md, Web UI). A page that
// has not moved to this UI yet says so and links to the classic panel.

export interface NavItem {
  route: string // route name; also the page a problem names (Problem.page)
  title: string
  icon: string
  path: string
  classic?: string // the page of the classic panel while this one is not built
  about?: string // what the page will show
}

export interface NavGroup {
  id: string
  title?: string
  icon?: string
  items: NavItem[]
}

export const navGroups: NavGroup[] = [
  {
    id: 'top',
    items: [
      { route: 'home', title: 'Home', icon: 'home', path: '/' },
      { route: 'problems', title: 'Problems', icon: 'alert', path: '/problems' },
    ],
  },
  {
    id: 'access',
    title: 'Access',
    icon: 'users',
    items: [
      { route: 'sessions', title: 'Sessions', icon: 'broadcast', path: '/access/sessions', classic: '/admin', about: 'Live VPN sessions of this node and the whole mesh.' },
      { route: 'users', title: 'Users', icon: 'users', path: '/access/users', classic: '/admin/users', about: 'Users with their networks, traffic, sessions and activity.' },
      { route: 'groups', title: 'Groups', icon: 'shield', path: '/access/groups', about: "Each IdP group's networks, pool, DNS, gateway, domains, policy and members; what-if for user@group." },
    ],
  },
  {
    id: 'mesh',
    title: 'Mesh',
    icon: 'network',
    items: [
      { route: 'map', title: 'Map', icon: 'discovery', path: '/mesh/map', classic: '/admin/mesh', about: 'Nodes and links of the mesh, live.' },
      { route: 'nodes', title: 'Nodes', icon: 'hypervisors', path: '/mesh/nodes', classic: '/admin/tunnels', about: 'Every node, this one included: identity, key, listen address, exports, transit.' },
      { route: 'links', title: 'Links', icon: 'link', path: '/mesh/links', classic: '/admin/tunnels', about: 'Neighbours of this node, joining with a join string, refused connections.' },
      { route: 'networks', title: 'Networks', icon: 'environments', path: '/mesh/networks', classic: '/admin/tunnels', about: 'Every network of the mesh: who offers it, exits, rules, NAT or routed.' },
      { route: 'trace', title: 'Trace', icon: 'search', path: '/mesh/trace', classic: '/admin/mesh', about: 'The way of a packet through the mesh, from a session or a user.' },
    ],
  },
  {
    id: 'gateway',
    title: 'Gateway',
    icon: 'vm',
    items: [
      { route: 'services', title: 'Services', icon: 'machines', path: '/gateway/services', classic: '/admin/status', about: 'VPN daemons, the certificate, the identity provider, the database.' },
      { route: 'firewall', title: 'Firewall', icon: 'shield', path: '/gateway/firewall', classic: '/admin/status', about: 'Counters, the ruleset and blocked addresses.' },
      { route: 'journal', title: 'Journal', icon: 'audit', path: '/gateway/journal', classic: '/admin/audit', about: 'Sign-ins, sessions and admin actions.' },
    ],
  },
  {
    id: 'bottom',
    items: [{ route: 'settings', title: 'Settings', icon: 'settings', path: '/settings', classic: '/admin/settings', about: 'Settings by meaning, the variable name in small print; daemon configs under Advanced.' }],
  },
]

export const navItems: NavItem[] = navGroups.flatMap((g) => g.items)

export interface Counts {
  errors: number
  warnings: number
}

// countsByPage counts problems per page; Problems itself counts all of them.
export function countsByPage(problems: { page: string; severity: string }[]): Record<string, Counts> {
  const out: Record<string, Counts> = {}
  const bump = (page: string, severity: string) => {
    const c = (out[page] ??= { errors: 0, warnings: 0 })
    if (severity === 'error') c.errors++
    else c.warnings++
  }
  for (const p of problems) {
    bump(p.page, p.severity)
    bump('problems', p.severity)
  }
  return out
}

// sumCounts adds the counts of a section's pages (a folded section shows them).
export function sumCounts(counts: Record<string, Counts>, routes: string[]): Counts {
  return routes.reduce((a, r) => ({ errors: a.errors + (counts[r]?.errors ?? 0), warnings: a.warnings + (counts[r]?.warnings ?? 0) }), { errors: 0, warnings: 0 })
}

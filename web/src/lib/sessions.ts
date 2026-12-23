import type { LiveSession, MeshSession, Profile } from '@/api/access'
import type { SessionRow } from '@/components/SessionRows.vue'
import type { LoginView } from './rules'

// A login, a session of this node or of the mesh as a LoginView, for the
// rows of the panel (lib/rules routing).

export function profileView(login: string, group: string, p?: Profile): LoginView {
  return {
    login, group, networks: p?.networks ?? [], domains: p?.domains, except: p?.except, dns: p?.dns, domain: p?.domain,
    full_tunnel: p?.full_tunnel, internet: p?.internet, only: p?.only, excluded: p?.excluded, names: p?.names,
    own_dns: p?.own_dns, dns_gateway: p?.dns_gateway, warnings: p?.warnings,
  }
}

export function liveView(s: LiveSession): LoginView {
  return { ...profileView(s.login, s.group ?? '', s.current), exit: s.exit, exit_cc: s.exit_cc }
}

// A session of another node carries less: what it may reach, the user's
// rules and whether its client uses the VPN DNS.
export function meshView(s: MeshSession): LoginView {
  return {
    login: s.login || s.user, group: s.group ?? '', networks: s.internet ? [] : (s.allow ?? []), internet: s.internet,
    only: s.rules?.only, names: s.rules?.names, excluded: s.rules?.excluded, dns_gateway: s.vpn_dns,
    exit: s.exit, exit_cc: s.exit_cc,
  }
}

// Rows of components/SessionRows.
export function liveRow(s: LiveSession): SessionRow {
  return {
    key: s.addr, user: s.user, emergency: s.emergency, login: s.login, proto: s.proto, here: true, addr: s.addr, from: s.from, cc: s.cc,
    view: liveView(s), reconnect: !!s.routed || !!s.widened, since: s.since, in: s.in, out: s.out,
  }
}

// site: this node's mesh name (its sessions open and disconnect here).
export function meshRow(s: MeshSession, site: string | undefined): SessionRow {
  return {
    key: `${s.node} ${s.addr}`, user: s.user, login: s.login || s.user, proto: s.proto, node: s.node, here: s.node === site,
    addr: s.addr, from: s.from, cc: s.cc, view: meshView(s), reconnect: s.rules?.changed, since: s.since, in: s.in, out: s.out,
  }
}

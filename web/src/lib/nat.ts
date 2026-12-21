import type { SeenAs, Translation } from '@/api/mesh'

// NAT along the way, for people: the chain of a client's source address
// from its node to the destination ("10.240.0.2 → 10.255.74.37 NAT at
// vpn-test → 10.201.0.1 masquerade at vpn-test2").

const kindWords: Record<string, string> = {
  overlay: 'NAT',
  masquerade: 'masquerade',
  routed: 'kept',
  none: 'not translated',
  dnat: 'domain proxy',
}

export const kindTitle = (k: string) => kindWords[k] ?? k

// hopText is one translation of the source.
export function hopText(t: Translation): string {
  switch (t.kind) {
    case 'overlay':
      return `${t.to} NAT at ${t.node}`
    case 'masquerade':
      return `${t.to || `${t.node}'s address`} masquerade at ${t.node}`
    case 'routed':
      return `kept at ${t.node}`
    case 'none':
      return `not translated at ${t.node}`
  }
  return `${t.to ?? ''} ${t.kind} at ${t.node}`.trim()
}

// chainText is the whole way of the source; the domain proxy's change of
// the destination is told apart (destText).
export function chainText(s: SeenAs): string {
  const hops = s.chain.filter((t) => t.kind !== 'dnat').map(hopText)
  const tail = s.done ? '' : ` → ${s.exit ? `${s.exit}: ` : ''}${s.note ?? 'not known'}`
  return [s.source, ...hops].join(' → ') + tail
}

export function destText(s: SeenAs): string {
  const d = s.chain.find((t) => t.kind === 'dnat')
  return d ? `${d.from} → ${d.to} at ${d.node} (domain proxy)` : ''
}

// seenText sums a line up: with which address the destination sees it.
export function seenText(s: SeenAs): string {
  if (!s.done) return 'not known'
  const last = s.chain[s.chain.length - 1]
  if (s.routed) return `its own address${s.source.includes('/') ? 'es' : ''} (routed)`
  if (!last) return s.addr ?? ''
  if (last.kind === 'masquerade') return `as ${last.to || `an address of ${last.node}`} (masquerade at ${last.node})`
  if (last.kind === 'overlay') return `as ${last.to} (NAT at ${last.node})`
  return s.addr ? `as ${s.addr}` : ''
}

export type SeenState = 'ok' | 'warn' | 'bad' | ''

// seenState: routed green, translated neutral, unknown a warning.
export function seenState(s: SeenAs): SeenState {
  if (!s.done) return 'warn'
  if (s.no_return) return 'warn'
  return s.routed ? 'ok' : ''
}

// hopAddrs: the source address as it leaves each node of the way (for the
// map's labels), starting with the client's own at the first node.
export function hopAddrs(s: SeenAs): Record<string, string> {
  const out: Record<string, string> = {}
  let cur = s.source
  const first = s.chain.find((t) => t.kind !== 'dnat')
  if (first) out[first.node] = cur
  for (const t of s.chain) {
    if (t.kind === 'dnat') continue
    if (t.kind === 'overlay' || t.kind === 'masquerade') cur = t.to || `${t.node}'s address`
    out[t.node] = cur
  }
  return out
}

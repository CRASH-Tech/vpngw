import { describe, expect, it } from 'vitest'
import type { MeshMap, Trace, UserPaths } from '@/api/mesh'
import {
  shortRate,
  userRate,
  H,
  MAX_CHIPS,
  W,
  addrLine,
  arrow,
  boxesMeet,
  cardBox,
  cards,
  clientWays,
  clipOut,
  contains,
  coverage,
  flowSeconds,
  lanes,
  layout,
  linkLoad,
  load,
  netState,
  networks,
  nodeWays,
  parsePrefix,
  placeNetworks,
  rowBoxes,
  seenLabels,
  traceLabels,
  traceWays,
  userChips,
  visible,
} from './meshmap'

// Four nodes: a (this one) linked to b and c, c linked to d; c and d offer
// the same network, b the internet.
const map: MeshMap = {
  self: 'ka',
  time: '2026-12-21T12:00:00Z',
  nodes: [
    { key: 'ka', name: 'a', self: true, reachable: true, allows_us: true, sessions: 2, exports: [{ prefix: '10.1.0.0/24', role: 'here' }] },
    { key: 'kb', name: 'b', reachable: true, hops: 1, path: ['b'], allows_us: true, sessions: 0, exit: true, exports: [{ prefix: '0.0.0.0/0', role: 'host' }] },
    { key: 'kc', name: 'c', reachable: true, hops: 1, path: ['c'], allows_us: true, sessions: 0, exports: [{ prefix: '10.210.0.0/24', role: 'balance' }] },
    { key: 'kd', name: 'd', reachable: true, hops: 2, path: ['c', 'd'], allows_us: true, sessions: 0, exports: [{ prefix: '10.210.0.0/24', role: 'balance' }], pos: { x: 900, y: 500 } },
  ],
  links: [
    { a: 'ka', b: 'kb', state: 'up', rate: 0 },
    { a: 'ka', b: 'kc', state: 'up', rate: 0 },
    { a: 'kc', b: 'kd', state: 'up', rate: 0 },
  ],
}

describe('the map', () => {
  it('places every node inside, this one on top, saved places kept', () => {
    const p = layout(map.nodes, {})
    expect(Object.keys(p).sort()).toEqual(['ka', 'kb', 'kc', 'kd'])
    for (const k of Object.keys(p)) {
      expect(p[k]!.x).toBeGreaterThan(0)
      expect(p[k]!.x).toBeLessThan(W)
      expect(p[k]!.y).toBeGreaterThan(0)
      expect(p[k]!.y).toBeLessThan(H)
    }
    expect(p.ka!.y).toBeLessThan(p.kb!.y)
    expect(p.kd).toEqual({ x: 900, y: 500 })
    // A node already placed stays; one that left the mesh goes.
    const again = layout(map.nodes, { ...p, kb: { x: 10, y: 20 }, gone: { x: 1, y: 1 } })
    expect(again.kb).toEqual({ x: 10, y: 20 })
    expect(again.gone).toBeUndefined()
  })

  it("puts a network only one node offers on its card, a shared one between the nodes, not the internet", () => {
    const nets = networks(map)
    expect([...nets.keys()].sort()).toEqual(['10.1.0.0/24', '10.210.0.0/24'])
    expect(netState(nets.get('10.210.0.0/24')!)).toBe('ok')
    const p = layout(map.nodes, {})
    const cs = cards(map, true)
    expect(cs.ka!.rows.map((r) => r.text)).toEqual(['10.1.0.0/24'])
    expect(cs.kb!.rows).toEqual([{ kind: 'exit', text: 'internet', role: 'host' }])
    expect(cs.kc!.rows).toEqual([]) // 10.210.0.0/24 is shared with d
    expect(cards(map, false).ka!.rows).toEqual([])
    expect(cs.ka!.h).toBeGreaterThan(cs.kc!.h)
    const shared = placeNetworks(map, p, nets, cs)
    expect(Object.keys(shared)).toEqual(['10.210.0.0/24'])
    const b = shared['10.210.0.0/24']!
    for (const k of Object.keys(p)) expect(boxesMeet(b, cardBox(p[k]!, cs[k]!), 0)).toBe(false)
    expect(b.x).toBeGreaterThanOrEqual(4)
    expect(b.x + b.w).toBeLessThanOrEqual(W - 4)
    // The row of a's network is inside a's card.
    const row = rowBoxes(p, cs)['10.1.0.0/24']!
    const ca = cardBox(p.ka!, cs.ka!)
    expect(row.y).toBeGreaterThan(ca.y)
    expect(row.y + row.h).toBeLessThanOrEqual(ca.y + ca.h)
  })

  it('cards tell where a node is and what is behind it', () => {
    const n = { key: 'k', name: 'n', reachable: true, allows_us: true, sessions: 0, seen: '95.165.4.233', public: ['udp://vpn.example.net:444'], pools: ['10.250.0.0/18'], transit: ['10.221.0.0/24'] }
    expect(addrLine(n)).toBe('95.165.4.233 · vpn.example.net')
    expect(addrLine({ ...n, public: ['udp://95.165.4.233:444'] })).toBe('95.165.4.233')
    expect(addrLine({ ...n, seen: undefined })).toBe('vpn.example.net')
    expect(addrLine({ ...n, seen: undefined, public: ['tls://[2a00::1]:8444'] })).toBe('2a00::1')
    const c = cards({ ...map, nodes: [n] }, true).k!
    expect(c.rows.map((r) => `${r.kind} ${r.text}`)).toEqual(['pool 10.250.0.0/18', 'hosts 10.221.0.0/24'])
    // Many ranges: the last row says how many more.
    const many = cards({ ...map, nodes: [{ ...n, pools: ['10.1.0.0/24', '10.2.0.0/24', '10.3.0.0/24', '10.4.0.0/24', '10.5.0.0/24', '10.6.0.0/24'] }] }, true).k!
    expect(many.rows).toHaveLength(5)
    expect(many.more).toBe(2)
  })

  it('puts users beside their node, many folded into a bubble', () => {
    const p = layout(map.nodes, {})
    const cs = cards(map, true)
    const two = [
      { id: 'a|10.250.0.2', w: 120 },
      { id: 'a|10.250.0.3', w: 140 },
    ]
    const u = userChips(p, cs, { ka: two }, new Set())
    expect(Object.keys(u.chips)).toHaveLength(2)
    expect(boxesMeet(u.chips['a|10.250.0.2']!, u.chips['a|10.250.0.3']!, 0)).toBe(false)
    for (const c of Object.values(u.chips)) expect(boxesMeet(c, cardBox(p.ka!, cs.ka!), 0)).toBe(false)
    const many = Array.from({ length: MAX_CHIPS + 3 }, (_, i) => ({ id: `a|10.250.0.${i}`, w: 120 }))
    const folded = userChips(p, cs, { ka: many }, new Set())
    expect(Object.keys(folded.chips)).toHaveLength(0)
    expect(folded.bubbles.ka?.count).toBe(MAX_CHIPS + 3)
    const opened = userChips(p, cs, { ka: many }, new Set(['ka']))
    expect(Object.keys(opened.chips)).toHaveLength(MAX_CHIPS + 3)
    for (const c of Object.values(opened.chips)) {
      expect(c.y).toBeGreaterThanOrEqual(4)
      expect(c.y + c.h).toBeLessThanOrEqual(H - 4)
    }
  })

  it('draws a link between the cards, a lane each way', () => {
    const box = { x: 0, y: 0, w: 100, h: 50 }
    expect(clipOut({ x: 50, y: 25 }, { x: 250, y: 25 }, box)).toEqual({ x: 100, y: 25 })
    expect(clipOut({ x: 50, y: 25 }, { x: 50, y: -100 }, box)).toEqual({ x: 50, y: 0 })
    const v = visible({ x: 50, y: 25 }, { x: 350, y: 25 }, box, { x: 300, y: 0, w: 100, h: 50 })
    expect(v).toEqual({ a: { x: 100, y: 25 }, b: { x: 300, y: 25 } })
    const l = lanes({ x: 0, y: 0 }, { x: 100, y: 0 }, 4)
    expect(l.ab).toEqual({ a: { x: 0, y: 4 }, b: { x: 100, y: 4 } })
    expect(l.ba).toEqual({ a: { x: 100, y: -4 }, b: { x: 0, y: -4 } })
    expect(arrow({ x: 0, y: 0 }, { x: 100, y: 10 })).toBe('→')
    expect(arrow({ x: 100, y: 0 }, { x: 0, y: 10 })).toBe('←')
    expect(arrow({ x: 0, y: 100 }, { x: 10, y: 0 })).toBe('↑')
    expect(arrow({ x: 0, y: 100 }, { x: 100, y: 0 })).toBe('↗')
    expect(arrow({ x: 100, y: 0 }, { x: 0, y: 100 })).toBe('↙')
    expect(flowSeconds(0)).toBe(0)
    expect(flowSeconds(1e6)).toBeLessThan(flowSeconds(1e3))
    // Load: bytes/s against bit/s.
    expect(load(12_500_000, 1e9)).toBeCloseTo(0.1)
    expect(load(100, undefined)).toBeNull()
    expect(linkLoad({ a: 'x', b: 'y', state: 'up', rate: 0, ab: 1e6, ba: 1e7, cap_ab: 1e8, cap_ba: 1e8 })).toBeCloseTo(0.8)
    expect(linkLoad({ a: 'x', b: 'y', state: 'up', rate: 0, ab: 1e6 })).toBeNull()
  })

  it('draws the way to a node over its path', () => {
    const p = layout(map.nodes, {})
    const w = nodeWays(map, p, 'kd')
    expect(w.segs).toEqual([
      { a: p.ka, b: p.kc, backup: false },
      { a: p.kc, b: p.kd, backup: false },
    ])
  })

  it('draws a client: the exit in use over its backup, the internet ringed', () => {
    const p = layout(map.nodes, {})
    const up: UserPaths = {
      node: 'a',
      session: { node: 'a', user: 'u', proto: 'openvpn', addr: '10.250.0.2', since: '', in: 0, out: 0, rate_in: 0, rate_out: 0 },
      allowed: [],
      routes: [
        { prefix: '10.210.0.0/24', networks: ['10.210.0.0/24'], exit: 'd', backups: ['c'] },
        { prefix: '0.0.0.0/0', internet: true, exit: 'b' },
      ],
      exits: [
        { node: 'b', path: ['b'], reachable: true, in: 0, out: 0 },
        { node: 'c', path: ['c'], reachable: true, in: 0, out: 0 },
        { node: 'd', path: ['c', 'd'], reachable: true, in: 0, out: 0 },
      ],
    }
    const w = clientWays(map, p, {}, 'ka', up)
    // a–c drawn once as a backup, again in use on the way to d.
    expect(w.segs.filter((s) => s.a === p.ka && s.b === p.kc).map((s) => s.backup)).toEqual([true, false])
    expect(w.rings).toEqual([{ at: p.kb, key: 'kb', backup: false }])
  })

  it('draws a trace from its node', () => {
    const p = layout(map.nodes, {})
    const t: Trace = { node: 'a', subject: 'u', prefix: '0.0.0.0/0', exits: [{ node: 'b', role: 'in use', path: ['b'], reachable: true }], steps: [] }
    const w = traceWays(map, p, {}, t)
    expect(w.rings).toEqual([
      { at: p.ka, key: 'ka', start: true },
      { at: p.kb, key: 'kb', backup: false },
    ])
    expect(w.segs).toEqual([{ a: p.ka, b: p.kb, backup: false }])
  })
})

describe('prefixes', () => {
  it('parses and compares', () => {
    expect(parsePrefix('10.0.0.0/8')).toEqual([167772160, 8])
    expect(parsePrefix('10.1.2.3')).toEqual([167838211, 32])
    expect(parsePrefix('10.1.2')).toBeNull()
    expect(parsePrefix('300.1.2.3')).toBeNull()
    expect(contains('10.210.0.0/24', '10.210.0.10')).toBe(true)
    expect(contains('10.210.0.0/24', '10.211.0.10')).toBe(false)
    expect(contains('0.0.0.0/0', '192.0.2.1')).toBe(true)
    expect(contains('10.240.0.0/24', '10.240.0.0/20')).toBe(false)
  })
  it('says how our sources arrive', () => {
    expect(coverage([], ['10.0.0.0/8'])).toBe('')
    expect(coverage(['10.240.0.0/20'], [])).toBe('nat')
    expect(coverage(['10.240.0.0/20'], ['10.240.0.0/16'])).toBe('routed')
    expect(coverage(['10.240.0.0/20', '10.221.0.0/24'], ['10.240.0.0/20'])).toBe('partly')
    expect(coverage(['10.240.0.0/20'], ['10.240.0.0/24'])).toBe('partly')
  })
})

describe('labels of the way', () => {
  it('labels the address in the mesh and at the destination', () => {
    const placed = layout(map.nodes, {})
    const cs = cards(map, true)
    const boxes = { ...rowBoxes(placed, cs), ...placeNetworks(map, placed, networks(map), cs) }
    const tr: Trace = {
      node: 'a',
      subject: 'alice',
      dst: '10.210.0.5',
      kind: 'mesh',
      prefix: '10.210.0.0/24',
      exit: 'd',
      exits: [{ node: 'd', role: 'in use', path: ['c', 'd'], reachable: true }],
      steps: [],
      seen_as: [
        {
          source: '10.240.0.2',
          exit: 'd',
          arrives: '10.255.0.1',
          addr: '10.210.0.1',
          done: true,
          chain: [
            { node: 'a', kind: 'overlay', to: '10.255.0.1', why: '' },
            { node: 'd', kind: 'masquerade', to: '10.210.0.1', why: '' },
          ],
        },
      ],
    }
    const ls = traceLabels(map, placed, boxes, 'a', { trace: tr })
    expect(ls.map((l) => l.text).sort()).toEqual(['10.210.0.1', '10.255.0.1'])
    const m = ls.find((l) => l.text === '10.255.0.1')!
    expect(m.at.x).toBeCloseTo((placed.ka!.x + placed.kc!.x) / 2)
    // The internet: below the exit; a routed source says it is kept.
    const inet: Trace = { ...tr, prefix: '0.0.0.0/0', exits: [{ node: 'b', role: 'in use', path: ['b'], reachable: true }],
      seen_as: [{ source: '10.240.0.0/20', exit: 'b', arrives: '10.240.0.0/20', addr: '10.240.0.0/20', routed: true, done: true, chain: [] }] }
    const li = traceLabels(map, placed, boxes, 'a', { trace: inet })
    expect(li.map((l) => l.text).sort()).toEqual(['10.240.0.0/20', '10.240.0.0/20 kept'])
    expect(li.find((l) => l.text.endsWith('kept'))!.at.y).toBeGreaterThan(placed.kb!.y)
  })

  it('labels a network inside a card beside the card', () => {
    const placed = layout(map.nodes, {})
    const cs = cards(map, true)
    const at = Object.fromEntries(Object.keys(cs).map((k) => [k, cardBox(placed[k]!, cs[k]!)]))
    const ls = seenLabels(map, placed, rowBoxes(placed, cs), 'ka', [{ exit: 'a', path: [], prefix: '10.1.0.0/24', seen: [{ source: '10.240.0.2', addr: '10.1.0.1', done: true, chain: [] }] }], at)
    expect(ls).toHaveLength(1)
    const card = at.ka!
    const l = ls[0]!
    expect(l.anchor === 'start' ? l.at.x > card.x + card.w : l.at.x < card.x).toBe(true)
    const row = rowBoxes(placed, cs)['10.1.0.0/24']!
    expect(l.at.y).toBeGreaterThan(row.y)
    expect(l.at.y).toBeLessThan(row.y + row.h + 6)
  })
})

describe('user traffic on chips', () => {
  it('is short', () => {
    expect(shortRate(0)).toBe('0')
    expect(shortRate(100)).toBe('800')
    expect(shortRate(1500)).toBe('12k')
    expect(shortRate(150_000)).toBe('1.2M')
    expect(shortRate(25e6)).toBe('200M')
    expect(shortRate(2e9)).toBe('16G')
  })
  it('is empty when idle', () => {
    expect(userRate(10, 20)).toBe('')
    expect(userRate(150_000, 40)).toBe('↓1.2M ↑320')
  })
})

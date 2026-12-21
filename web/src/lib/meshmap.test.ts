import { describe, expect, it } from 'vitest'
import type { MeshMap, Trace, UserPaths } from '@/api/mesh'
import { H, W, boxesMeet, clientWays, contains, coverage, layout, netState, networks, nodeWays, parsePrefix, placeNetworks, traceLabels, traceWays, userPositions } from './meshmap'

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

  it('draws networks but not the internet, each in its own box', () => {
    const nets = networks(map)
    expect([...nets.keys()].sort()).toEqual(['10.1.0.0/24', '10.210.0.0/24'])
    expect(netState(nets.get('10.210.0.0/24')!)).toBe('ok')
    const p = layout(map.nodes, {})
    const boxes = placeNetworks(map, p, nets, new Set())
    const a = boxes['10.1.0.0/24']!
    const b = boxes['10.210.0.0/24']!
    expect(boxesMeet(a, b, 0)).toBe(false)
    for (const x of [a, b]) {
      expect(x.x).toBeGreaterThanOrEqual(4)
      expect(x.x + x.w).toBeLessThanOrEqual(W - 4)
    }
  })

  it('fans users out around their node', () => {
    const p = layout(map.nodes, {})
    const u = userPositions(p, { ka: ['a|10.250.0.2', 'a|10.250.0.3'] })
    expect(Object.keys(u)).toHaveLength(2)
    expect(u['a|10.250.0.2']).not.toEqual(u['a|10.250.0.3'])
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
    expect(w.rings).toEqual([{ at: p.kb, backup: false }])
  })

  it('draws a trace from its node', () => {
    const p = layout(map.nodes, {})
    const t: Trace = { node: 'a', subject: 'u', prefix: '0.0.0.0/0', exits: [{ node: 'b', role: 'in use', path: ['b'], reachable: true }], steps: [] }
    const w = traceWays(map, p, {}, t)
    expect(w.rings).toEqual([{ at: p.ka, start: true }, { at: p.kb, backup: false }])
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
    const boxes = placeNetworks(map, placed, networks(map), new Set())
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
})

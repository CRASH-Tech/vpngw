import type { MapExport, MapNode, MeshMap, SeenAs, Trace, UserPaths } from '@/api/mesh'
import { isDefault, usedRole } from '@/api/mesh'

// The geometry of the mesh map: where nodes, networks and users go. Pure, so
// it is tested without a browser; components/MeshMap.vue draws it.

export const W = 1000
export const H = 620
export const R = 26 // a node's disc
export const BOX_H = 24 // a network's box

export interface Pt {
  x: number
  y: number
}

export interface Box {
  x: number
  y: number
  w: number
  h: number
}

// layout places nodes without a place: saved positions first, the rest on an
// ellipse, this node on top. placed keeps where nodes already are.
export function layout(nodes: MapNode[], placed: Record<string, Pt>): Record<string, Pt> {
  const out: Record<string, Pt> = { ...placed }
  const cx = W / 2
  const cy = H / 2 - 10
  const rx = W / 2 - 170
  const ry = H / 2 - 110
  const all = [...nodes].sort((a, b) => (a.self ? -1 : b.self ? 1 : a.name.localeCompare(b.name)))
  all.forEach((n, i) => {
    if (n.pos) {
      out[n.key] = { x: n.pos.x, y: n.pos.y }
      return
    }
    if (out[n.key]) return
    const a = -Math.PI / 2 + (2 * Math.PI * i) / all.length
    out[n.key] = all.length === 1 ? { x: cx, y: cy } : { x: cx + rx * Math.cos(a), y: cy + ry * Math.sin(a) }
  })
  for (const k of Object.keys(out)) if (!nodes.some((n) => n.key === k)) delete out[k]
  return out
}

export interface NetOffer {
  node: MapNode
  exp: MapExport
}

// networks are the networks the nodes offer (not the internet: that is the
// exit badge), by prefix, in a stable order.
export function networks(map: MeshMap): Map<string, NetOffer[]> {
  const out = new Map<string, NetOffer[]>()
  for (const n of map.nodes) {
    for (const e of n.exports ?? []) {
      if (isDefault(e.prefix)) continue
      if (!out.has(e.prefix)) out.set(e.prefix, [])
      out.get(e.prefix)!.push({ node: n, exp: e })
    }
  }
  return out
}

// netState: how a network's box is drawn.
export function netState(by: NetOffer[]): 'ok' | '' | 'bad' | 'off' {
  if (by.some((x) => usedRole(x.exp.role))) return 'ok'
  if (by.some((x) => x.exp.role === 'backup')) return ''
  if (by.every((x) => x.exp.role === 'down')) return 'bad'
  return 'off'
}

export const boxWidth = (prefix: string) => 18 + prefix.length * 7.7

// Users fan out on the side away from the middle of the map, where links rarely go.
export const usersDir = (p: Pt) => Math.atan2(p.y - H / 2, p.x - W / 2) || -Math.PI / 2

// userPositions places users (by node key, in order) around their node.
export function userPositions(placed: Record<string, Pt>, byNode: Record<string, string[]>): Record<string, Pt> {
  const out: Record<string, Pt> = {}
  for (const key of Object.keys(byNode)) {
    const p = placed[key]
    if (!p) continue
    const list = byNode[key]!
    const dir = usersDir(p)
    const per = 9
    list.forEach((id, i) => {
      const row = Math.floor(i / per)
      const k = i % per
      const inRow = Math.min(per, list.length - row * per)
      const ring = R + 28 + (Math.sin(dir) > 0.3 ? 34 : 0) + 16 * row
      const a = dir + (k - (inRow - 1) / 2) * 0.32
      out[id] = { x: p.x + ring * Math.cos(a), y: p.y + ring * Math.sin(a) }
    })
  }
  return out
}

// freeDir is the middle of the widest free sector around a node: away from
// its links, its name (below) and its users.
function freeDir(map: MeshMap, placed: Record<string, Pt>, key: string, hasUsers: boolean): number {
  const p = placed[key]!
  const occ = [Math.PI / 2]
  for (const l of map.links) {
    if (l.a !== key && l.b !== key) continue
    const q = placed[l.a === key ? l.b : l.a]
    if (q) occ.push(Math.atan2(q.y - p.y, q.x - p.x))
  }
  if (hasUsers) {
    const u = usersDir(p)
    occ.push(u - 0.9, u, u + 0.9)
  }
  const a = occ.map((x) => ((x % (2 * Math.PI)) + 2 * Math.PI) % (2 * Math.PI)).sort((x, y) => x - y)
  let best = -Math.PI / 2
  let gap = -1
  for (let i = 0; i < a.length; i++) {
    const from = a[i]!
    const to = i + 1 < a.length ? a[i + 1]! : a[0]! + 2 * Math.PI
    if (to - from > gap + 1e-6) {
      gap = to - from
      best = (from + to) / 2
    }
  }
  return best
}

function clampBox(b: Box): Box {
  b.x = Math.max(4, Math.min(W - 4 - b.w, b.x))
  b.y = Math.max(4, Math.min(H - 4 - b.h, b.y))
  return b
}

export function segDist(px: number, py: number, x1: number, y1: number, x2: number, y2: number): number {
  const dx = x2 - x1
  const dy = y2 - y1
  const l2 = dx * dx + dy * dy
  const t = l2 ? Math.max(0, Math.min(1, ((px - x1) * dx + (py - y1) * dy) / l2)) : 0
  return Math.hypot(px - x1 - t * dx, py - y1 - t * dy)
}

function segCross(a: Pt, b: Pt, c: Pt, d: Pt): boolean {
  const o = (p: Pt, q: Pt, r: Pt) => Math.sign((q.x - p.x) * (r.y - p.y) - (q.y - p.y) * (r.x - p.x))
  return o(a, b, c) !== o(a, b, d) && o(c, d, a) !== o(c, d, b)
}

export function segHitsBox(x1: number, y1: number, x2: number, y2: number, b: Box, pad: number): boolean {
  const l = b.x - pad
  const t = b.y - pad
  const r = b.x + b.w + pad
  const btm = b.y + b.h + pad
  const inside = (x: number, y: number) => x >= l && x <= r && y >= t && y <= btm
  if (inside(x1, y1) || inside(x2, y2)) return true
  const a = { x: x1, y: y1 }
  const c = { x: x2, y: y2 }
  const corners = [
    { x: l, y: t },
    { x: r, y: t },
    { x: r, y: btm },
    { x: l, y: btm },
  ]
  for (let i = 0; i < 4; i++) if (segCross(a, c, corners[i]!, corners[(i + 1) % 4]!)) return true
  return false
}

export const boxesMeet = (a: Box, b: Box, pad: number) => a.x < b.x + b.w + pad && b.x < a.x + a.w + pad && a.y < b.y + b.h + pad && b.y < a.y + a.h + pad

// boxCost: how bad a box is at b, tied to the nodes in ties: links and ties
// it covers, nodes (with their names) and boxes it meets, ties that cross nodes.
function boxCost(map: MeshMap, placed: Record<string, Pt>, boxes: Record<string, Box>, b: Box, ties: string[]): number {
  let cost = 0
  for (const l of map.links) {
    const p = placed[l.a]
    const q = placed[l.b]
    if (p && q && segHitsBox(p.x, p.y, q.x, q.y, b, 4)) cost += 10
  }
  const mx = b.x + b.w / 2
  const my = b.y + b.h / 2
  for (const n of map.nodes) {
    const p = placed[n.key]
    if (!p) continue
    if (boxesMeet(b, { x: p.x - R - 30, y: p.y - R, w: 2 * R + 60, h: 2 * R + 46 }, 4)) cost += 25
    for (const t of ties) {
      const tp = placed[t]
      if (t !== n.key && tp && segDist(p.x, p.y, tp.x, tp.y, mx, my) < R + 4) cost += 8
    }
  }
  for (const k of Object.keys(boxes)) if (boxesMeet(b, boxes[k]!, 6)) cost += 25
  if (b.x < 4 || b.y < 4 || b.x + b.w > W - 4 || b.y + b.h > H - 4) cost += 30
  return cost
}

// placeNetworks: a network offered by a single node goes next to it, in its
// free sector; one offered by several between them, where it covers the least.
export function placeNetworks(map: MeshMap, placed: Record<string, Pt>, nets: Map<string, NetOffer[]>, withUsers: Set<string>): Record<string, Box> {
  const boxes: Record<string, Box> = {}
  const own: Record<string, string[]> = {}
  const shared: [string, string[]][] = []
  for (const [prefix, by] of nets) {
    const at = by.filter((x) => placed[x.node.key])
    if (at.length === 1) (own[at[0]!.node.key] ??= []).push(prefix)
    else if (at.length > 1) shared.push([prefix, at.map((x) => x.node.key)])
  }
  for (const key of Object.keys(own)) {
    const p = placed[key]!
    const list = own[key]!.sort()
    const a = freeDir(map, placed, key, withUsers.has(key))
    const c = Math.cos(a)
    const s = Math.sin(a)
    const gap = 6
    if (Math.abs(c) >= 0.45) {
      // To the side: a column, its inner edge towards the node.
      const total = list.length * BOX_H + (list.length - 1) * gap
      const ax = p.x + c * (R + 26)
      const ay = p.y + s * (R + 26 + total / 2)
      list.forEach((prefix, i) => {
        const w = boxWidth(prefix)
        boxes[prefix] = clampBox({ x: c > 0 ? ax : ax - w, y: ay - total / 2 + i * (BOX_H + gap), w, h: BOX_H })
      })
    } else {
      // Above or below (below the name): rows of two.
      const rows: string[][] = []
      for (let i = 0; i < list.length; i += 2) rows.push(list.slice(i, i + 2))
      const ax = p.x + c * (R + 30)
      let y = s < 0 ? p.y - R - 22 - BOX_H : p.y + R + 50
      if (s < 0) y -= (rows.length - 1) * (BOX_H + gap)
      for (const row of rows) {
        const ws = row.map(boxWidth)
        const total = ws.reduce((x, v) => x + v, 0) + (row.length - 1) * gap
        let x = ax - total / 2
        row.forEach((prefix, i) => {
          boxes[prefix] = clampBox({ x, y, w: ws[i]!, h: BOX_H })
          x += ws[i]! + gap
        })
        y += BOX_H + gap
      }
    }
  }
  shared.sort((x, y) => x[0].localeCompare(y[0]))
  for (const [prefix, keys] of shared) {
    let cx = 0
    let cy = 0
    for (const k of keys) {
      cx += placed[k]!.x
      cy += placed[k]!.y
    }
    cx /= keys.length
    cy /= keys.length
    const w = boxWidth(prefix)
    let best: Box | null = null
    let bestCost = Infinity
    for (const d of [0, 40, 70, 100, 140, 190]) {
      for (let i = 0; i < (d ? 16 : 1); i++) {
        const a = (2 * Math.PI * i) / 16
        const b = { x: cx + d * Math.cos(a) - w / 2, y: cy + d * Math.sin(a) - BOX_H / 2, w, h: BOX_H }
        const c = boxCost(map, placed, boxes, b, keys) + d / 60
        if (c < bestCost) {
          best = b
          bestCost = c
        }
      }
    }
    boxes[prefix] = clampBox(best!)
  }
  return boxes
}

export const linkWidth = (rate: number) => 2 + Math.min(10, Math.log10(1 + rate / 1000) * 3)

// A line of a highlighted way: from, to, and whether it is a backup.
export interface Seg {
  a: Pt
  b: Pt
  backup?: boolean
}

// Ways: lines to highlight on the map and rings around exits.
export interface Ways {
  segs: Seg[]
  rings: { at: Pt; backup?: boolean; start?: boolean }[]
}

// hops draws the way from node key `from` along the named nodes; drawn keeps
// segments already drawn (one in use is not drawn again as a backup). It
// returns the last node reached.
export function hops(map: MeshMap, placed: Record<string, Pt>, from: string, names: string[], backup: boolean, drawn: Record<string, boolean>, out: Ways): string | null {
  let prev = from
  for (const name of names) {
    const hn = map.nodes.find((n) => n.name.toLowerCase() === name.toLowerCase())
    if (!hn || !placed[hn.key] || !placed[prev]) return null
    const id = [prev, hn.key].sort().join('|')
    if (!(id in drawn) || (!drawn[id] && !backup)) {
      out.segs.push({ a: placed[prev]!, b: placed[hn.key]!, backup })
      drawn[id] = !backup
    }
    prev = hn.key
  }
  return prev
}

const centre = (b: Box): Pt => ({ x: b.x + b.w / 2, y: b.y + b.h / 2 })
const keyOf = (map: MeshMap, name: string) => map.nodes.find((n) => n.name.toLowerCase() === name.toLowerCase())?.key

// nodeWays: the way from this node to node key.
export function nodeWays(map: MeshMap, placed: Record<string, Pt>, key: string): Ways {
  const out: Ways = { segs: [], rings: [] }
  const n = map.nodes.find((x) => x.key === key)
  if (n && !n.self && n.path) hops(map, placed, map.self, n.path, false, {}, out)
  return out
}

// netWays: the ways from this node to the nodes a network is used through.
export function netWays(map: MeshMap, placed: Record<string, Pt>, boxes: Record<string, Box>, prefix: string): Ways {
  const out: Ways = { segs: [], rings: [] }
  const b = boxes[prefix]
  for (const x of networks(map).get(prefix) ?? []) {
    if (!usedRole(x.exp.role)) continue
    if (!x.node.self && x.node.path) hops(map, placed, map.self, x.node.path, false, {}, out)
    const p = placed[x.node.key]
    if (b && p) out.segs.push({ a: p, b: centre(b) })
  }
  return out
}

// clientWays: the ways of a client of node `ingress`: through the mesh to
// every exit (backups too), internet exits ringed, on to the networks.
export function clientWays(map: MeshMap, placed: Record<string, Pt>, boxes: Record<string, Box>, ingress: string, up: UserPaths, out: Ways = { segs: [], rings: [] }): Ways {
  const pathOf: Record<string, string[]> = {}
  for (const e of up.exits ?? []) pathOf[e.node.toLowerCase()] = e.self ? [] : (e.path ?? [])
  const drawn: Record<string, boolean> = {}
  // Backups first, so the ways in use are drawn over them.
  for (const backup of [true, false]) {
    for (const r of up.routes ?? []) {
      const names = backup ? (r.backups ?? []) : r.exit ? [r.exit] : []
      for (const name of names) {
        const hs = pathOf[name.toLowerCase()]
        if (!hs) continue
        const end = hs.length ? hops(map, placed, ingress, hs, backup, drawn, out) : ingress
        const p = end ? placed[end] : undefined
        if (!p) continue
        if (r.internet) out.rings.push({ at: p, backup })
        const b = r.prefix ? boxes[r.prefix] : undefined
        if (b) out.segs.push({ a: p, b: centre(b), backup })
      }
    }
  }
  return out
}

// traceWays: what a trace found, from its ingress node.
export function traceWays(map: MeshMap, placed: Record<string, Pt>, boxes: Record<string, Box>, t: Trace): Ways {
  const out: Ways = { segs: [], rings: [] }
  const ingress = keyOf(map, t.node)
  if (!ingress || !placed[ingress]) return out
  out.rings.push({ at: placed[ingress]!, start: true })
  if (t.ways) return clientWays(map, placed, boxes, ingress, t.ways, out)
  const drawn: Record<string, boolean> = {}
  const internet = isDefault(t.prefix)
  for (const backup of [true, false]) {
    for (const e of t.exits ?? []) {
      const use = e.role === 'in use' || e.role === 'shares'
      if (e.role === 'bypassed' || backup === use) continue
      const end = e.self || e.hop ? ingress : hops(map, placed, ingress, e.path ?? [], backup, drawn, out)
      const p = end ? placed[end] : undefined
      if (!p) continue
      if (internet) {
        out.rings.push({ at: p, backup })
        continue
      }
      const b = t.prefix ? boxes[t.prefix] : undefined
      if (b) out.segs.push({ a: p, b: centre(b), backup })
    }
  }
  return out
}

// parsePrefix: an IPv4 prefix as [address as a number, bits]; null if it is none.
export function parsePrefix(s: string): [number, number] | null {
  const m = /^(\d+)\.(\d+)\.(\d+)\.(\d+)(?:\/(\d+))?$/.exec(s.trim())
  if (!m) return null
  const o = m.slice(1, 5).map(Number)
  const bits = m[5] === undefined ? 32 : Number(m[5])
  if (o.some((x) => x > 255) || bits > 32) return null
  return [((o[0]! << 24) | (o[1]! << 16) | (o[2]! << 8) | o[3]!) >>> 0, bits]
}

const mask = (bits: number) => (bits === 0 ? 0 : (~0 << (32 - bits)) >>> 0)

// contains: whether prefix p holds the address or prefix q.
export function contains(p: string, q: string): boolean {
  const a = parsePrefix(p)
  const b = parsePrefix(q)
  if (!a || !b || a[1] > b[1]) return false
  return ((a[0] ^ b[0]) & mask(a[1])) === 0
}

const overlaps = (p: string, q: string) => contains(p, q) || contains(q, p)

// coverage: how this node's ranges (pools, routed hosts) arrive at a node
// that keeps the sources routed untranslated: routed, partly, nat; '' with
// no ranges.
export function coverage(ours: string[], routed: string[]): '' | 'routed' | 'partly' | 'nat' {
  if (!ours.length) return ''
  let all = true
  let some = false
  for (const o of ours) {
    const inside = routed.some((r) => contains(r, o))
    all &&= inside
    some ||= inside || routed.some((r) => overlaps(r, o))
  }
  return all ? 'routed' : some ? 'partly' : 'nat'
}

// A label of the way: the client's source address on a stretch.
export interface WayLabel {
  at: Pt
  text: string
}

// seenLabels labels the way to each exit with the source address on it:
// in the mesh (after the ingress node's NAT, or kept) and at the
// destination (what it sees). paths names each exit's path from the
// ingress node; prefix is the network's box ('' or the internet: below the
// exit).
export function seenLabels(
  map: MeshMap,
  placed: Record<string, Pt>,
  boxes: Record<string, Box>,
  ingress: string,
  items: { exit?: string; path: string[]; prefix?: string; seen: SeenAs[] }[],
): WayLabel[] {
  const at: Record<string, { pt: Pt; texts: string[] }> = {}
  const put = (k: string, pt: Pt, text: string) => {
    const l = (at[k] ??= { pt, texts: [] })
    if (text && !l.texts.includes(text)) l.texts.push(text)
  }
  const mid = (a: Pt, b: Pt): Pt => ({ x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 + 14 })
  for (const it of items) {
    const start = placed[ingress]
    if (!start) continue
    for (const s of it.seen) {
      const first = it.path[0] && keyOf(map, it.path[0])
      if (first && placed[first] && s.arrives) put(`m|${ingress}|${first}`, mid(start, placed[first]!), s.arrives)
      const exitKey = it.path.length ? keyOf(map, it.path[it.path.length - 1]!) : ingress
      const p = exitKey ? placed[exitKey] : undefined
      if (!p) continue
      const text = !s.done ? '?' : s.routed ? `${s.addr ?? s.source} kept` : s.addr || `${s.exit}'s address`
      const b = it.prefix && !isDefault(it.prefix) ? boxes[it.prefix] : undefined
      if (b) put(`d|${exitKey}|${it.prefix}`, mid(p, centre(b)), text)
      else put(`d|${exitKey}`, { x: p.x, y: p.y + R + 54 }, text)
    }
  }
  return Object.values(at)
    .filter((l) => l.texts.length)
    .map((l) => ({ at: l.pt, text: l.texts.length > 2 ? `${l.texts.slice(0, 2).join(', ')} +${l.texts.length - 2}` : l.texts.join(', ') }))
}

// traceLabels: the labels of a trace (to a destination) or of a client's
// ways.
export function traceLabels(map: MeshMap, placed: Record<string, Pt>, boxes: Record<string, Box>, ingressName: string, t: { trace?: Trace | null; paths?: UserPaths | null }): WayLabel[] {
  const ingress = keyOf(map, ingressName)
  if (!ingress) return []
  const items: { exit?: string; path: string[]; prefix?: string; seen: SeenAs[] }[] = []
  const pathTo = (exit?: string, self?: boolean, path?: string[]) => (self || !exit || exit.toLowerCase() === ingressName.toLowerCase() ? [] : (path ?? []))
  const up = t.trace?.ways ?? t.paths
  if (up) {
    const pathOf: Record<string, string[]> = {}
    for (const e of up.exits ?? []) pathOf[e.node.toLowerCase()] = e.self ? [] : (e.path ?? [])
    for (const r of up.routes ?? []) {
      if (!r.exit || !r.seen?.length) continue
      items.push({ exit: r.exit, path: pathTo(r.exit, false, pathOf[r.exit.toLowerCase()]), prefix: r.internet ? '' : r.prefix, seen: r.seen })
    }
  } else if (t.trace?.seen_as?.length) {
    const tr = t.trace
    for (const e of tr.exits ?? []) {
      if (e.role !== 'in use' && e.role !== 'shares') continue
      const seen = tr.seen_as!.filter((s) => (s.exit ?? '').toLowerCase() === (e.self || e.hop ? tr.node : e.node).toLowerCase())
      items.push({ exit: e.node, path: pathTo(e.node, e.self || e.hop, e.path), prefix: tr.prefix, seen })
    }
    if (!tr.exits?.length || tr.kind === 'host') items.push({ exit: tr.node, path: [], prefix: tr.prefix, seen: tr.seen_as!.filter((s) => (s.exit ?? '').toLowerCase() === tr.node.toLowerCase()) })
  }
  return seenLabels(map, placed, boxes, ingress, items)
}

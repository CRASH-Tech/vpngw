import type { ExportRole, MapExport, MapLink, MapNode, MeshMap, SeenAs, Trace, UserPaths } from '@/api/mesh'
import { isDefault, usedRole } from '@/api/mesh'

// The geometry of the mesh map: where nodes, networks and users go. Pure, so
// it is tested without a browser; components/MeshMap.vue draws it.

export const W = 1200
export const H = 760
export const R = 26 // the round end of a way at a node, and a margin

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

// --- nodes as cards ---

export const CARD_W = 220
export const HEAD_H = 30 // flag, name, sessions
export const ADDR_H = 16 // where it is
export const ROW_H = 18 // a range behind it
export const MAX_ROWS = 6

// A range behind a node, a row of its card: a network only it offers, its
// VPN clients' pool, its routed hosts, the internet exit.
export interface CardRow {
  kind: 'net' | 'pool' | 'hosts' | 'exit'
  text: string
  prefix?: string // a network (selectable)
  role?: ExportRole
}

export interface Card {
  w: number
  h: number
  addr: string // where it is: the address it is seen from, its endpoint's name
  rows: CardRow[]
  more: number // rows left out
}

const hostOf = (ep: string) => {
  const hp = ep.includes('://') ? ep.slice(ep.indexOf('://') + 3) : ep
  const m = /^\[(.*)\](?::\d+)?$/.exec(hp) ?? /^([^:]*)(?::\d+)?$/.exec(hp)
  return m ? m[1]! : hp
}

// addrLine: the address a node is seen from, and its public endpoint's name
// when that is not the same address.
export function addrLine(n: MapNode): string {
  const name = n.public?.length ? hostOf(n.public[0]!) : ''
  if (n.seen && name && name !== n.seen) return `${n.seen} · ${name}`
  return n.seen || name
}

// cardOf: the card of a node; own lists the networks only it offers (the
// shared ones are boxes between the nodes); nets: with its ranges.
export function cardOf(n: MapNode, own: Set<string>, nets: boolean): Card {
  const rows: CardRow[] = []
  if (nets) {
    for (const e of n.exports ?? []) if (!isDefault(e.prefix) && own.has(e.prefix)) rows.push({ kind: 'net', text: e.prefix, prefix: e.prefix, role: e.role })
    for (const p of n.pools ?? []) rows.push({ kind: 'pool', text: p })
    for (const p of n.transit ?? []) rows.push({ kind: 'hosts', text: p })
    const inet = (n.exports ?? []).find((e) => isDefault(e.prefix))
    if (inet) rows.push({ kind: 'exit', text: 'internet', role: inet.role })
  }
  const shown = rows.slice(0, rows.length > MAX_ROWS ? MAX_ROWS - 1 : MAX_ROWS)
  const more = rows.length - shown.length
  const addr = addrLine(n)
  const body = shown.length + (more ? 1 : 0)
  return { w: CARD_W, h: HEAD_H + (addr ? ADDR_H : 0) + (body ? body * ROW_H + 8 : 0) + 6, addr, rows: shown, more }
}

// cards of every node; nets: with the ranges behind them.
export function cards(map: MeshMap, nets: boolean): Record<string, Card> {
  const own = new Set<string>()
  for (const [prefix, by] of networks(map)) if (by.length === 1) own.add(prefix)
  return Object.fromEntries(map.nodes.map((n) => [n.key, cardOf(n, own, nets)]))
}

export const cardBox = (p: Pt, c: Card): Box => ({ x: p.x - c.w / 2, y: p.y - c.h / 2, w: c.w, h: c.h })

// rowY: the top of row i of a card, relative to the card's top.
export const rowY = (c: Card, i: number) => HEAD_H + (c.addr ? ADDR_H : 0) + 4 + i * ROW_H

// rowBoxes: where the networks inside the cards are, by prefix (ways end there).
export function rowBoxes(placed: Record<string, Pt>, cs: Record<string, Card>): Record<string, Box> {
  const out: Record<string, Box> = {}
  for (const [key, c] of Object.entries(cs)) {
    const p = placed[key]
    if (!p) continue
    const b = cardBox(p, c)
    c.rows.forEach((r, i) => {
      if (r.prefix) out[r.prefix] = { x: b.x + 6, y: b.y + rowY(c, i), w: c.w - 12, h: ROW_H }
    })
  }
  return out
}

// layout places nodes without a place: saved positions first, the rest on an
// ellipse, this node on top. placed keeps where nodes already are.
export function layout(nodes: MapNode[], placed: Record<string, Pt>): Record<string, Pt> {
  const out: Record<string, Pt> = { ...placed }
  const cx = W / 2
  const cy = H / 2
  const rx = W / 2 - 190
  const ry = H / 2 - 130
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
// exit row), by prefix, in a stable order.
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

export const BOX_H = 24 // a shared network's box
export const boxWidth = (prefix: string) => 18 + prefix.length * 7.7

// --- users ---

export const CHIP_H = 19
export const MAX_CHIPS = 6
// The width kept at a chip's end for the user's traffic, so a chip keeps its
// size as the traffic changes.
export const RATE_W = 82

// shortRate: bytes/s as bit/s in a few characters: "0", "850", "12k", "1.2M".
export function shortRate(bytesPerSec: number): string {
  let v = bytesPerSec * 8
  if (v < 1000) return String(Math.round(v))
  let i = 0
  while (v >= 1000 && i < 4) {
    v /= 1000
    i++
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)}${'kMGT'[i - 1]}`
}

// userRate: what a chip tells of a user's traffic now (to them ↓, from
// them ↑), "" when idle (under 1 kbit/s each way).
export function userRate(toUser: number, fromUser: number): string {
  if (toUser * 8 < 1000 && fromUser * 8 < 1000) return ''
  return `↓${shortRate(toUser)} ↑${shortRate(fromUser)}`
}

// Users go on the side of their node away from the middle of the map.
export const usersDir = (p: Pt) => Math.atan2(p.y - H / 2, p.x - W / 2) || -Math.PI / 2

export interface ChipIn {
  id: string
  w: number
}

export interface Bubble extends Box {
  count: number
}

// userChips places the users of each node (by key) beside its card, in a
// column on its outer side: all of them when the node is open or has few,
// else one bubble with the count.
export function userChips(
  placed: Record<string, Pt>,
  cs: Record<string, Card>,
  byNode: Record<string, ChipIn[]>,
  open: Set<string>,
): { chips: Record<string, Box>; bubbles: Record<string, Bubble> } {
  const chips: Record<string, Box> = {}
  const bubbles: Record<string, Bubble> = {}
  for (const [key, list] of Object.entries(byNode)) {
    const p = placed[key]
    const c = cs[key]
    if (!p || !c || !list.length) continue
    const b = cardBox(p, c)
    const right = Math.cos(usersDir(p)) >= 0
    const gap = 5
    if (list.length > MAX_CHIPS && !open.has(key)) {
      const w = 92
      bubbles[key] = { x: right ? b.x + b.w + 16 : b.x - 16 - w, y: b.y + 4, w, h: CHIP_H + 2, count: list.length }
      continue
    }
    const perCol = Math.max(MAX_CHIPS, Math.floor((H - 8) / (CHIP_H + gap)))
    const cols: ChipIn[][] = []
    for (let i = 0; i < list.length; i += perCol) cols.push(list.slice(i, i + perCol))
    let x = right ? b.x + b.w + 16 : b.x - 16
    for (const col of cols) {
      const w = Math.max(...col.map((u) => u.w))
      const total = col.length * (CHIP_H + gap) - gap
      let y = Math.max(4, Math.min(H - 4 - total, b.y + 4))
      for (const u of col) {
        chips[u.id] = { x: right ? x : x - u.w, y, w: u.w, h: CHIP_H }
        y += CHIP_H + gap
      }
      x += right ? w + 8 : -(w + 8)
    }
  }
  return { chips, bubbles }
}

// --- links ---

// clipOut: where the segment from p (inside box b) to q leaves b.
export function clipOut(p: Pt, q: Pt, b: Box): Pt {
  const dx = q.x - p.x
  const dy = q.y - p.y
  let t = 1
  if (dx > 0) t = Math.min(t, (b.x + b.w - p.x) / dx)
  if (dx < 0) t = Math.min(t, (b.x - p.x) / dx)
  if (dy > 0) t = Math.min(t, (b.y + b.h - p.y) / dy)
  if (dy < 0) t = Math.min(t, (b.y - p.y) / dy)
  t = Math.max(0, t)
  return { x: p.x + dx * t, y: p.y + dy * t }
}

// visible: the part of the line between two cards outside both.
export function visible(a: Pt, b: Pt, ba?: Box, bb?: Box): { a: Pt; b: Pt } {
  return { a: ba ? clipOut(a, b, ba) : a, b: bb ? clipOut(b, a, bb) : b }
}

// The two lanes of a link, a to b and b to a, off its middle line.
export function lanes(a: Pt, b: Pt, off = 3.5): { ab: { a: Pt; b: Pt }; ba: { a: Pt; b: Pt } } {
  const len = Math.hypot(b.x - a.x, b.y - a.y) || 1
  const nx = (-(b.y - a.y) / len) * off
  const ny = ((b.x - a.x) / len) * off
  return {
    ab: { a: { x: a.x + nx, y: a.y + ny }, b: { x: b.x + nx, y: b.y + ny } },
    ba: { a: { x: b.x - nx, y: b.y - ny }, b: { x: a.x - nx, y: a.y - ny } },
  }
}

// laneWidth: a lane's width by its traffic (bytes/s).
export const laneWidth = (rate: number) => 1.6 + Math.min(6, Math.log10(1 + rate / 1000) * 1.8)

// flowSeconds: how long a dash takes along its period: faster with more traffic; 0 still.
export function flowSeconds(rate: number): number {
  if (rate < 50) return 0
  return Math.max(0.35, 3.2 - Math.log10(rate / 50) * 0.55)
}

// load: a direction's share of its capacity (bytes/s against bit/s); null if not known.
export const load = (rate: number, cap?: number) => (cap ? (rate * 8) / cap : null)

export const loadState = (l: number | null) => (l == null ? '' : l >= 0.9 ? 'bad' : l >= 0.7 ? 'warn' : 'ok')

// arrow: which way a direction from a to b points on the screen.
export function arrow(a: Pt, b: Pt): string {
  const ang = Math.atan2(b.y - a.y, b.x - a.x) // y grows downwards
  const i = ((Math.round(ang / (Math.PI / 4)) % 8) + 8) % 8
  return ['→', '↘', '↓', '↙', '←', '↖', '↑', '↗'][i]!
}

// linkLoad: the more loaded direction of a link (null: capacity not known).
export function linkLoad(l: MapLink): number | null {
  const a = load(l.ab ?? 0, l.cap_ab)
  const b = load(l.ba ?? 0, l.cap_ba)
  if (a == null && b == null) return null
  return Math.max(a ?? 0, b ?? 0)
}

// --- shared networks ---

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

// boxCost: how bad a box is at b, tied to the nodes in ties: links it
// covers, cards, users and boxes it meets, ties that cross other cards.
function boxCost(map: MeshMap, placed: Record<string, Pt>, cs: Record<string, Card>, avoid: Box[], boxes: Record<string, Box>, b: Box, ties: string[]): number {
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
    const c = cs[n.key]
    if (!p || !c) continue
    const cb = cardBox(p, c)
    if (boxesMeet(b, cb, 8)) cost += 25
    for (const t of ties) {
      const tp = placed[t]
      if (t !== n.key && tp && segHitsBox(tp.x, tp.y, mx, my, cb, 2)) cost += 8
    }
  }
  for (const a of avoid) if (boxesMeet(b, a, 6)) cost += 20
  for (const k of Object.keys(boxes)) if (boxesMeet(b, boxes[k]!, 6)) cost += 25
  if (b.x < 4 || b.y < 4 || b.x + b.w > W - 4 || b.y + b.h > H - 4) cost += 30
  return cost
}

// placeNetworks: the networks several nodes offer go between them, where
// they cover the least (the ones a single node offers are rows of its card).
// avoid: users' chips and the like.
export function placeNetworks(map: MeshMap, placed: Record<string, Pt>, nets: Map<string, NetOffer[]>, cs: Record<string, Card>, avoid: Box[] = []): Record<string, Box> {
  const boxes: Record<string, Box> = {}
  const shared: [string, string[]][] = []
  for (const [prefix, by] of nets) {
    const at = by.filter((x) => placed[x.node.key])
    if (at.length > 1) shared.push([prefix, at.map((x) => x.node.key)])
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
    for (const d of [0, 40, 70, 100, 140, 190, 250]) {
      for (let i = 0; i < (d ? 16 : 1); i++) {
        const a = (2 * Math.PI * i) / 16
        const b = { x: cx + d * Math.cos(a) - w / 2, y: cy + d * Math.sin(a) - BOX_H / 2, w, h: BOX_H }
        const c = boxCost(map, placed, cs, avoid, boxes, b, keys) + d / 60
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

// bounds: the box around everything drawn, with a margin.
export function bounds(boxes: Box[], margin = 24): Box {
  if (!boxes.length) return { x: 0, y: 0, w: W, h: H }
  let x1 = Infinity
  let y1 = Infinity
  let x2 = -Infinity
  let y2 = -Infinity
  for (const b of boxes) {
    x1 = Math.min(x1, b.x)
    y1 = Math.min(y1, b.y)
    x2 = Math.max(x2, b.x + b.w)
    y2 = Math.max(y2, b.y + b.h)
  }
  return { x: x1 - margin, y: y1 - margin, w: x2 - x1 + 2 * margin, h: y2 - y1 + 2 * margin }
}

// A line of a highlighted way: from, to, and whether it is a backup.
export interface Seg {
  a: Pt
  b: Pt
  backup?: boolean
}

// Ways: lines to highlight on the map and rings around exits.
export interface Ways {
  segs: Seg[]
  rings: { at: Pt; key: string; backup?: boolean; start?: boolean }[]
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
        if (r.internet) out.rings.push({ at: p, key: end!, backup })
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
  out.rings.push({ at: placed[ingress]!, key: ingress, start: true })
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
        out.rings.push({ at: p, key: end!, backup })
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
  anchor?: 'start' | 'end' // of the text at at; default the middle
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
  cardsAt?: Record<string, Box>, // the nodes' cards: labels of networks inside them go beside them
): WayLabel[] {
  const at: Record<string, { pt: Pt; texts: string[]; anchor?: 'start' | 'end' }> = {}
  const put = (k: string, pt: Pt, text: string, anchor?: 'start' | 'end') => {
    const l = (at[k] ??= { pt, texts: [], anchor })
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
      const cb = cardsAt?.[exitKey!]
      if (b && cb && b.x >= cb.x && b.x + b.w <= cb.x + cb.w && b.y >= cb.y && b.y + b.h <= cb.y + cb.h) {
        // A row of the exit's card: beside the card, on the side away from the middle.
        const right = cb.x + cb.w / 2 >= W / 2
        put(`d|${exitKey}|${it.prefix}`, { x: right ? cb.x + cb.w + 8 : cb.x - 8, y: b.y + b.h / 2 + 4 }, text, right ? 'start' : 'end')
      } else if (b) put(`d|${exitKey}|${it.prefix}`, mid(p, centre(b)), text)
      else put(`d|${exitKey}`, { x: p.x, y: (cb ? cb.y + cb.h : p.y + R) + 18 }, text)
    }
  }
  return Object.values(at)
    .filter((l) => l.texts.length)
    .map((l) => ({ at: l.pt, anchor: l.anchor, text: l.texts.length > 2 ? `${l.texts.slice(0, 2).join(', ')} +${l.texts.length - 2}` : l.texts.join(', ') }))
}

// traceLabels: the labels of a trace (to a destination) or of a client's
// ways.
export function traceLabels(
  map: MeshMap,
  placed: Record<string, Pt>,
  boxes: Record<string, Box>,
  ingressName: string,
  t: { trace?: Trace | null; paths?: UserPaths | null },
  cardsAt?: Record<string, Box>,
): WayLabel[] {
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
  return seenLabels(map, placed, boxes, ingress, items, cardsAt)
}

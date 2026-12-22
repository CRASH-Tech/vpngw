<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, shallowRef, watch } from 'vue'
import type { MeshMap, MapLink, MapNode, Trace, UserPaths } from '@/api/mesh'
import type { MeshSession } from '@/api/access'
import { linkState, roleInfo, usedRole } from '@/api/mesh'
import {
  BOX_H,
  CHIP_H,
  H,
  HEAD_H,
  MAX_CHIPS,
  RATE_W,
  ROW_H,
  W,
  arrow,
  boxesMeet,
  bounds,
  cardBox,
  cards,
  clientWays,
  contains,
  flowSeconds,
  laneWidth,
  lanes,
  layout,
  load,
  loadState,
  netState,
  netWays,
  networks,
  nodeWays,
  placeNetworks,
  rowBoxes,
  rowY,
  traceLabels,
  traceWays,
  userChips,
  userRate,
  visible,
  type Box,
  type ChipIn,
  type Pt,
  type Ways,
} from '@/lib/meshmap'
import { brate, ms, pct } from '@/lib/format'
import { countryName, flag } from '@/lib/geo'

// The mesh map: nodes as cards (drag to place them) with where they are and
// the ranges behind them, links with their round trip and traffic each way,
// the networks several nodes offer, users beside their node, and the ways of
// what is selected. Ctrl + wheel or the buttons zoom, dragging the
// background pans.

export type Selection =
  | { kind: 'node'; id: string } // key
  | { kind: 'link'; id: string } // "a|b"
  | { kind: 'net'; id: string } // prefix
  | { kind: 'user'; id: string } // "node|addr"

const props = defineProps<{
  map: MeshMap
  nets?: boolean
  sessions?: MeshSession[] | null // users drawn beside their node when given
  selected?: Selection | null
  paths?: UserPaths | null // the selected user's ways
  trace?: Trace | null // a trace's ways, over everything else
  fixed?: boolean // no dragging of nodes
}>()
const emit = defineEmits<{ select: [s: Selection | null]; moved: [key: string, pos: Pt] }>()

const svg = ref<SVGSVGElement | null>(null)
const placed = shallowRef<Record<string, Pt>>({})
const drag = ref<{ key: string; dx: number; dy: number; moved: boolean; row?: string; from: Pt } | null>(null)
// Where nodes were dragged here: they stay there while the saved places come back.
const pinned: Record<string, Pt> = {}
watch(
  () => props.map,
  (m) => {
    if (drag.value) return
    const nodes = m.nodes.map((n) => (pinned[n.key] ? { ...n, pos: pinned[n.key] } : n))
    placed.value = layout(nodes, Object.fromEntries(Object.entries(placed.value).filter(([k]) => !nodes.find((n) => n.key === k)?.pos)))
  },
  { immediate: true },
)

const nodeByKey = (k: string) => props.map.nodes.find((n) => n.key === k)
const userId = (s: MeshSession) => `${s.node}|${s.addr}`
const keyOfName = (name: string) => props.map.nodes.find((n) => n.name === name)?.key

// --- what goes where ---
const cs = computed(() => cards(props.map, !!props.nets))
const cardsAt = computed(() => Object.fromEntries(Object.keys(cs.value).flatMap((k) => (placed.value[k] ? [[k, cardBox(placed.value[k]!, cs.value[k]!)]] : []))) as Record<string, Box>)
const cardAt = (key: string): Box | undefined => (placed.value[key] && cs.value[key] ? cardBox(placed.value[key]!, cs.value[key]!) : undefined)

const chipW = (s: MeshSession) => 16 + (s.cc ? 21 : 0) + s.user.length * 6.6 + (s.addr.length + 3) * 6.7 + RATE_W
const usersByNode = computed(() => {
  const out: Record<string, ChipIn[]> = {}
  for (const s of props.sessions ?? []) {
    const k = keyOfName(s.node)
    if (k) (out[k] ??= []).push({ id: userId(s), w: chipW(s) })
  }
  return out
})
const open = ref(new Set<string>()) // nodes whose users are all shown
function toggleOpen(key: string) {
  const s = new Set(open.value)
  if (s.has(key)) s.delete(key)
  else s.add(key)
  open.value = s
}
const people = computed(() => userChips(placed.value, cs.value, usersByNode.value, open.value))
const nets = computed(() => (props.nets ? networks(props.map) : new Map()))
const shared = computed(() => placeNetworks(props.map, placed.value, nets.value, cs.value, [...Object.values(people.value.chips), ...Object.values(people.value.bubbles)]))
const rows = computed(() => rowBoxes(placed.value, cs.value))
const boxes = computed(() => ({ ...rows.value, ...shared.value }))

// Where a user is drawn: their chip, or their node's bubble.
const userAt = (id: string): Box | undefined => {
  const c = people.value.chips[id]
  if (c) return c
  const s = props.sessions?.find((x) => userId(x) === id)
  const k = s && keyOfName(s.node)
  return k ? people.value.bubbles[k] : undefined
}
const mid = (b: Box): Pt => ({ x: b.x + b.w / 2, y: b.y + b.h / 2 })

const ways = computed<Ways | null>(() => {
  if (props.trace) return traceWays(props.map, placed.value, boxes.value, props.trace)
  const s = props.selected
  if (!s) return null
  if (s.kind === 'node') return nodeWays(props.map, placed.value, s.id)
  if (s.kind === 'net') return netWays(props.map, placed.value, boxes.value, s.id)
  if (s.kind === 'user') {
    const out: Ways = { segs: [], rings: [] }
    const sess = props.sessions?.find((x) => userId(x) === s.id)
    const ingress = sess && keyOfName(sess.node)
    const u = userAt(s.id)
    if (!ingress || !placed.value[ingress]) return out
    if (u) out.segs.push({ a: mid(u), b: placed.value[ingress]! })
    return props.paths ? clientWays(props.map, placed.value, boxes.value, ingress, props.paths, out) : out
  }
  return null
})

// The source address on each stretch of the way shown.
const labels = computed(() => {
  if (props.trace) return traceLabels(props.map, placed.value, boxes.value, props.trace.node, { trace: props.trace }, cardsAt.value)
  const s = props.selected
  if (s?.kind !== 'user' || !props.paths) return []
  return traceLabels(props.map, placed.value, boxes.value, props.paths.node, { paths: props.paths }, cardsAt.value)
})

const isSel = (kind: string, id: string) => props.selected?.kind === kind && props.selected.id === id

// A selected user lights the networks they may reach and dims the rest.
const selUser = computed(() => (props.selected?.kind === 'user' ? props.sessions?.find((x) => userId(x) === props.selected!.id) : undefined))
const reach = (prefix: string): '' | 'lit' | 'dim' => {
  const u = selUser.value
  if (!u) return ''
  return (u.allow ?? []).some((a) => contains(a, prefix) || contains(prefix, a)) ? 'lit' : 'dim'
}

// --- links ---
interface Lane {
  a: Pt
  b: Pt
  rate: number
  load: number | null
  arrow: string
  secs: number
}
interface LinkDraw {
  l: MapLink
  id: string
  vis: { a: Pt; b: Pt }
  down: boolean
  cls: string[]
  lanes: Lane[]
  label: { at: Pt; lines: { text: string; cls?: string }[]; w: number } | null
}
const draws = computed<LinkDraw[]>(() => {
  const out: LinkDraw[] = []
  // Labels go where they cover no card, network or other label, else nowhere (the tooltip and the panel tell).
  const taken: Box[] = [...Object.keys(placed.value).map((k) => cardAt(k)).filter((b): b is Box => !!b), ...Object.values(shared.value)]
  for (const l of props.map.links) {
    const pa = placed.value[l.a]
    const pb = placed.value[l.b]
    if (!pa || !pb) continue
    const id = `${l.a}|${l.b}`
    const vis = visible(pa, pb, cardAt(l.a), cardAt(l.b))
    const down = l.state === 'down' || l.state === 'disabled'
    const st = l.state === 'disabled' ? 'off' : linkState(l) || 'off'
    const cls = [st, down ? 'dash' : '', isSel('link', id) ? 'sel' : '']
    const ln = lanes(vis.a, vis.b)
    const mk = (seg: { a: Pt; b: Pt }, rate: number, cap?: number): Lane => ({ ...seg, rate, load: load(rate, cap), arrow: arrow(seg.a, seg.b), secs: flowSeconds(rate) })
    const ls = down ? [] : [mk(ln.ab, l.ab ?? 0, l.cap_ab), mk(ln.ba, l.ba ?? 0, l.cap_ba)]
    let label: LinkDraw['label'] = null
    if (!down) {
      const lines: { text: string; cls?: string }[] = []
      if (l.rtt) lines.push({ text: `${ms(l.rtt)}${(l.loss ?? 0) > 0.001 ? ` · ${pct(l.loss)} loss` : ''}` })
      for (const x of ls) {
        if (x.rate < 125 && (x.load ?? 0) < 0.01) continue // under 1 kbit/s and 1 %
        lines.push({ text: `${x.arrow} ${brate(x.rate)}${x.load != null ? ` · ${Math.round(x.load * 100)}%` : ''}`, cls: loadState(x.load) })
      }
      if (lines.length) {
        const w = 14 + Math.max(...lines.map((x) => x.text.length)) * 6.5
        const h = lines.length * 14 + 6
        for (const t of [0.5, 0.4, 0.6, 0.3, 0.7, 0.22, 0.78]) {
          const at = { x: pa.x + (pb.x - pa.x) * t, y: pa.y + (pb.y - pa.y) * t }
          const box = { x: at.x - w / 2, y: at.y - h / 2, w, h }
          if (taken.some((b) => boxesMeet(box, b, 3))) continue
          taken.push(box)
          label = { at, lines, w }
          break
        }
      }
    }
    out.push({ l, id, vis, down, cls, lanes: ls, label })
  }
  return out
})
const laneCls = (x: Lane) => [loadState(x.load) === 'bad' ? 'bad' : loadState(x.load) === 'warn' ? 'warn' : '', x.secs ? 'flow' : '']
const linkTitle = (l: MapLink) => {
  const a = nodeByKey(l.a)?.name ?? '?'
  const b = nodeByKey(l.b)?.name ?? '?'
  const dir = (from: string, to: string, rate?: number, cap?: number) => `${from} → ${to}: ${brate(rate ?? 0)}${cap ? ` of ${brate(cap / 8)} (${Math.round((load(rate ?? 0, cap) ?? 0) * 100)}%)` : ''}`
  return [`${a} — ${b}: ${l.state}${l.rtt ? `, ${ms(l.rtt)}` : ''}`, dir(a, b, l.ab, l.cap_ab), dir(b, a, l.ba, l.cap_ba)].join('\n')
}

// --- cards ---
const cardCls = (n: MapNode) => [n.self ? 'self' : n.reachable ? 'ok' : 'bad', isSel('node', n.key) ? 'sel' : '', props.fixed ? '' : 'drag']
const rowLabel: Record<string, string> = { net: 'net', pool: 'clients', hosts: 'hosts', exit: 'exit' }
const rowRole = (role?: string) => (!role ? 'ok' : role === 'here' ? 'self' : usedRole(role as never) ? 'ok' : role === 'backup' ? 'backup' : role === 'down' ? 'bad' : 'off')
const nodeTitle = (n: MapNode) =>
  [
    n.name + (n.self ? ' (this node)' : n.reachable ? '' : ' (unreachable)'),
    n.cc ? `${countryName(n.cc)}${n.cc_set ? ' (set by hand)' : ''}` : '',
    n.seen ? `seen from ${n.seen}` : '',
    ...(n.public ?? []).map((e) => `reached at ${e}`),
    `${n.sessions} VPN session${n.sessions === 1 ? '' : 's'}`,
    n.bw ? `uplink ${brate(n.bw.down / 8)} down, ${brate(n.bw.up / 8)} up` : '',
  ]
    .filter(Boolean)
    .join('\n')
const clip = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

// --- users ---
const shownUsers = computed(() => (props.sessions ?? []).filter((s) => people.value.chips[userId(s)]))
const userTitle = (s: MeshSession) =>
  [`${s.user} · ${s.proto}`, `VPN address ${s.addr}`, `now ↓ ${brate(s.rate_out)} · ↑ ${brate(s.rate_in)}`, s.from ? `from ${s.from}${s.cc ? ` (${countryName(s.cc)})` : ''}` : '', s.allow?.length ? `may reach ${s.allow.join(', ')}` : ''].filter(Boolean).join('\n')
const bubbleList = computed(() => Object.entries(people.value.bubbles))
const foldAt = computed(() => {
  // A fold button above each opened column of many users.
  const out: { key: string; at: Box; count: number }[] = []
  for (const key of open.value) {
    const list = usersByNode.value[key]
    if (!list || list.length <= MAX_CHIPS) continue
    const first = people.value.chips[list[0]!.id]
    if (first) out.push({ key, at: { x: first.x, y: first.y - CHIP_H - 5, w: 92, h: CHIP_H }, count: list.length })
  }
  return out
})

// --- view: zoom and pan ---
const MIN_H = 320
const drawn = computed(() => {
  const all: Box[] = []
  for (const k of Object.keys(placed.value)) {
    const b = cardAt(k)
    if (b) all.push(b)
  }
  all.push(...Object.values(shared.value), ...Object.values(people.value.chips), ...Object.values(people.value.bubbles), ...foldAt.value.map((f) => f.at))
  // The labels of the way shown (beside the cards they may reach past everything else).
  for (const l of labels.value) {
    const w = l.text.length * 7.9
    const x = l.anchor === 'start' ? l.at.x : l.anchor === 'end' ? l.at.x - w : l.at.x - w / 2
    all.push({ x, y: l.at.y - 13, w, h: 17 })
  }
  return bounds(all, 30)
})
// The map's size on the page: the width it is given, the height of what is
// drawn at its natural size (one unit a pixel), at most what is left of the
// window below it. Fit never magnifies: a small mesh stays small.
const wrap = ref<HTMLDivElement | null>(null)
const room = ref({ w: 0, h: 0 })
function measure() {
  const el = wrap.value
  if (!el) return
  const top = el.getBoundingClientRect().top + window.scrollY
  room.value = { w: el.clientWidth, h: Math.max(MIN_H, window.innerHeight - top - 64) }
}
let ro: ResizeObserver | undefined
onMounted(() => {
  measure()
  ro = new ResizeObserver(measure)
  if (wrap.value) ro.observe(wrap.value)
  window.addEventListener('resize', measure)
})
onBeforeUnmount(() => {
  ro?.disconnect()
  window.removeEventListener('resize', measure)
})
const size = computed(() => {
  const b = drawn.value
  const { w, h } = room.value
  if (!w) return { w: W, h: H, k: 1 } // not measured yet
  const k = Math.min(1, w / b.w, h / b.h)
  return { w, h: Math.min(h, Math.max(MIN_H, b.h * k)), k }
})
const fitBox = computed(() => {
  // What is drawn in the middle, at the fitting scale, the rest of the room around it.
  const b = drawn.value
  const { w, h, k } = size.value
  const vw = w / k
  const vh = h / k
  return { x: b.x - (vw - b.w) / 2, y: b.y - (vh - b.h) / 2, w: vw, h: vh }
})
const userView = ref<Box | null>(null) // set once zoomed or panned
const view = computed(() => userView.value ?? fitBox.value)
const viewBox = computed(() => `${view.value.x} ${view.value.y} ${view.value.w} ${view.value.h}`)
function zoom(f: number, at?: Pt) {
  const v = view.value
  const c = at ?? { x: v.x + v.w / 2, y: v.y + v.h / 2 }
  const w = Math.max(200, Math.min(W * 4, v.w * f))
  const k = w / v.w
  userView.value = { x: c.x - (c.x - v.x) * k, y: c.y - (c.y - v.y) * k, w, h: v.h * k }
}
const fit = () => (userView.value = null)
function wheel(ev: WheelEvent) {
  if (!ev.ctrlKey && !ev.metaKey) return // the page scrolls; Ctrl (or a pinch) zooms
  ev.preventDefault()
  zoom(Math.exp(ev.deltaY * 0.002), toSVG(ev))
}

// --- dragging nodes, panning ---
let skipClick = false
const pan = ref<{ from: { x: number; y: number }; view: Box; moved: boolean } | null>(null)
function toSVG(ev: { clientX: number; clientY: number }): Pt {
  const el = svg.value!
  const pt = el.createSVGPoint()
  pt.x = ev.clientX
  pt.y = ev.clientY
  const p = pt.matrixTransform(el.getScreenCTM()!.inverse())
  return { x: p.x, y: p.y }
}
function down(ev: PointerEvent, key: string) {
  ev.stopPropagation()
  const p = toSVG(ev)
  const at = placed.value[key]!
  const row = (ev.target as Element).closest('[data-row]')?.getAttribute('data-row') ?? undefined
  drag.value = { key, dx: at.x - p.x, dy: at.y - p.y, moved: false, row, from: p }
  svg.value?.setPointerCapture(ev.pointerId)
}
function bgDown(ev: PointerEvent) {
  if ((ev.target as Element).closest('[data-hit]')) return
  pan.value = { from: { x: ev.clientX, y: ev.clientY }, view: { ...view.value }, moved: false }
  svg.value?.setPointerCapture(ev.pointerId)
}
function move(ev: PointerEvent) {
  const d = drag.value
  if (d) {
    const p = toSVG(ev)
    if (props.fixed || (!d.moved && Math.hypot(p.x - d.from.x, p.y - d.from.y) < 4)) return
    const c = cs.value[d.key]
    const hw = (c?.w ?? 0) / 2
    const hh = (c?.h ?? 0) / 2
    placed.value = { ...placed.value, [d.key]: { x: Math.max(hw, Math.min(W - hw, p.x + d.dx)), y: Math.max(hh, Math.min(H - hh, p.y + d.dy)) } }
    d.moved = true
    return
  }
  const pn = pan.value
  if (!pn || !svg.value) return
  const dx = ev.clientX - pn.from.x
  const dy = ev.clientY - pn.from.y
  if (!pn.moved && Math.hypot(dx, dy) < 4) return
  pn.moved = true
  const scale = pn.view.w / svg.value.clientWidth
  userView.value = { ...pn.view, x: pn.view.x - dx * scale, y: pn.view.y - dy * scale }
}
function up() {
  const pn = pan.value
  pan.value = null
  if (pn?.moved) {
    skipClick = true
    setTimeout(() => (skipClick = false))
  }
  const d = drag.value
  drag.value = null
  if (!d) return
  skipClick = true
  setTimeout(() => (skipClick = false))
  if (!d.moved) emit('select', d.row ? { kind: 'net', id: d.row } : { kind: 'node', id: d.key })
  else {
    pinned[d.key] = placed.value[d.key]!
    emit('moved', d.key, placed.value[d.key]!)
  }
}
function background(ev: MouseEvent) {
  if (skipClick || (ev.target as Element).closest('[data-hit]')) return
  emit('select', null)
}
onBeforeUnmount(() => {
  drag.value = null
  pan.value = null
})
</script>

<template>
  <div ref="wrap" class="relative">
    <svg
      ref="svg"
      :viewBox="viewBox"
      class="mesh-map block w-full touch-none select-none"
      :class="{ panning: pan?.moved }"
      :style="room.w ? { height: `${size.h}px` } : { aspectRatio: `${W} / ${H}` }"
      role="img"
      aria-label="Map of the mesh"
      @pointerdown="bgDown"
      @pointermove="move"
      @pointerup="up"
      @pointercancel="up"
      @wheel="wheel"
      @click="background"
    >
      <!-- links: a lane each way, the flow moving its way -->
      <g class="links">
        <g v-for="d in draws" :key="d.id" class="ml" :class="d.cls" data-hit @click="emit('select', { kind: 'link', id: d.id })">
          <title>{{ linkTitle(d.l) }}</title>
          <line :x1="d.vis.a.x" :y1="d.vis.a.y" :x2="d.vis.b.x" :y2="d.vis.b.y" class="hit" />
          <line v-if="d.down" :x1="d.vis.a.x" :y1="d.vis.a.y" :x2="d.vis.b.x" :y2="d.vis.b.y" class="wire" />
          <template v-for="(x, i) in d.lanes" :key="i">
            <line :x1="x.a.x" :y1="x.a.y" :x2="x.b.x" :y2="x.b.y" class="lane" :class="laneCls(x)" :stroke-width="laneWidth(x.rate)" />
            <line
              v-if="x.secs"
              :x1="x.a.x"
              :y1="x.a.y"
              :x2="x.b.x"
              :y2="x.b.y"
              class="stream"
              :class="laneCls(x)"
              :stroke-width="laneWidth(x.rate)"
              :style="{ animationDuration: `${x.secs}s` }"
            />
          </template>
        </g>
      </g>

      <g v-if="nets" class="net-ties">
        <template v-for="[prefix, by] in nets" :key="prefix">
          <template v-if="shared[prefix]">
            <template v-for="x in by" :key="x.node.key">
              <line
                v-if="placed[x.node.key]"
                :x1="placed[x.node.key]!.x"
                :y1="placed[x.node.key]!.y"
                :x2="shared[prefix]!.x + shared[prefix]!.w / 2"
                :y2="shared[prefix]!.y + shared[prefix]!.h / 2"
                class="tie"
                :class="[rowRole(x.exp.role), x.exp.role === 'backup' || x.exp.role === 'down' ? 'dash' : '', ['rule', 'acl', 'host'].includes(x.exp.role) ? 'dot' : '', reach(prefix)]"
              >
                <title>{{ x.node.name }} offers {{ prefix }}: {{ roleInfo[x.exp.role]?.text ?? x.exp.role }}</title>
              </line>
            </template>
          </template>
        </template>
      </g>

      <!-- users' ties to their node -->
      <g v-if="sessions" class="user-ties">
        <template v-for="s in shownUsers" :key="userId(s)">
          <line
            v-if="keyOfName(s.node) && cardAt(keyOfName(s.node)!)"
            :x1="people.chips[userId(s)]!.x + (people.chips[userId(s)]!.x > cardAt(keyOfName(s.node)!)!.x ? 0 : people.chips[userId(s)]!.w)"
            :y1="people.chips[userId(s)]!.y + CHIP_H / 2"
            :x2="people.chips[userId(s)]!.x > cardAt(keyOfName(s.node)!)!.x ? cardAt(keyOfName(s.node)!)!.x + cardAt(keyOfName(s.node)!)!.w : cardAt(keyOfName(s.node)!)!.x"
            :y2="Math.min(cardAt(keyOfName(s.node)!)!.y + cardAt(keyOfName(s.node)!)!.h - 8, Math.max(cardAt(keyOfName(s.node)!)!.y + 14, people.chips[userId(s)]!.y + CHIP_H / 2))"
            class="utie"
          />
        </template>
      </g>

      <g v-if="ways" class="paths">
        <line v-for="(s, i) in ways.segs" :key="`s${i}`" :x1="s.a.x" :y1="s.a.y" :x2="s.b.x" :y2="s.b.y" class="path" :class="{ backup: s.backup }" />
      </g>

      <!-- networks several nodes offer -->
      <g v-if="nets" class="nets">
        <template v-for="[prefix, by] in nets" :key="prefix">
          <g
            v-if="shared[prefix]"
            class="mnet"
            :class="[netState(by), isSel('net', prefix) ? 'sel' : '', reach(prefix)]"
            :transform="`translate(${shared[prefix]!.x},${shared[prefix]!.y})`"
            data-hit
            @click="emit('select', { kind: 'net', id: prefix })"
          >
            <title>{{ prefix }} · offered by {{ by.map((x: { node: MapNode }) => x.node.name).join(', ') }}</title>
            <rect :width="shared[prefix]!.w" :height="BOX_H" rx="7" />
            <text :x="shared[prefix]!.w / 2" y="16.5">{{ prefix }}</text>
          </g>
        </template>
      </g>

      <!-- nodes -->
      <g class="nodes">
        <g
          v-for="n in map.nodes"
          v-show="placed[n.key]"
          :key="n.key"
          class="mn"
          :class="cardCls(n)"
          :transform="`translate(${(placed[n.key]?.x ?? 0) - cs[n.key]!.w / 2},${(placed[n.key]?.y ?? 0) - cs[n.key]!.h / 2})`"
          data-hit
          @pointerdown="down($event, n.key)"
        >
          <title>{{ nodeTitle(n) }}</title>
          <rect :width="cs[n.key]!.w" :height="cs[n.key]!.h" rx="10" class="card" />
          <text v-if="n.cc" x="10" y="20.5" class="cflag flag">{{ flag(n.cc) }}</text>
          <text :x="n.cc ? 36 : 12" y="20" class="name">{{ clip(n.name, n.exit ? 17 : 20) }}</text>
          <g v-if="n.exit" class="badge" :transform="`translate(${cs[n.key]!.w - 52},15)`">
            <title>internet exit</title>
            <circle r="8" />
            <path d="M0 -4.5L3.8 0H1.2V4.2H-1.2V0H-3.8Z" />
          </g>
          <g class="count" :transform="`translate(${cs[n.key]!.w - 24},15)`">
            <rect x="-15" y="-9.5" width="30" height="19" rx="9.5" />
            <text y="4.5">{{ n.sessions }}</text>
          </g>
          <text v-if="cs[n.key]!.addr" x="12" :y="HEAD_H + 9" class="addr">{{ clip(cs[n.key]!.addr, Math.floor((cs[n.key]!.w - 22) / 6.95)) }}</text>
          <line v-if="cs[n.key]!.rows.length" x1="8" :x2="cs[n.key]!.w - 8" :y1="rowY(cs[n.key]!, 0) - 3" :y2="rowY(cs[n.key]!, 0) - 3" class="sep" />
          <g
            v-for="(r, i) in cs[n.key]!.rows"
            :key="r.kind + r.text"
            class="crow"
            :class="[r.prefix ? 'pick' : '', r.prefix && isSel('net', r.prefix) ? 'sel' : '', r.prefix ? reach(r.prefix) : '']"
            :transform="`translate(6,${rowY(cs[n.key]!, i)})`"
            :data-row="r.prefix"
          >
            <rect :width="cs[n.key]!.w - 12" :height="ROW_H" rx="4" class="rbg" />
            <circle cx="8" :cy="ROW_H / 2" r="3.2" class="rdot" :class="rowRole(r.role)" />
            <text x="17" y="13" class="rk">{{ rowLabel[r.kind] }}</text>
            <text x="66" y="13" class="rv">{{ r.text }}</text>
            <title>{{ r.kind === 'net' ? `${r.text}: ${roleInfo[r.role!]?.text ?? r.role}` : r.kind === 'pool' ? `${r.text}: its VPN clients` : r.kind === 'hosts' ? `${r.text}: hosts routed through it` : `internet exit: ${roleInfo[r.role!]?.text ?? r.role}` }}</title>
          </g>
          <text v-if="cs[n.key]!.more" x="23" :y="rowY(cs[n.key]!, cs[n.key]!.rows.length) + 13" class="rk">+{{ cs[n.key]!.more }} more</text>
        </g>
      </g>

      <!-- link labels over the cards' shadows -->
      <g class="link-labels">
        <template v-for="d in draws" :key="d.id">
          <g v-if="d.label" class="llbl" :transform="`translate(${d.label.at.x - d.label.w / 2},${d.label.at.y - (d.label.lines.length * 14 + 6) / 2})`">
            <rect :width="d.label.w" :height="d.label.lines.length * 14 + 6" rx="5" />
            <text v-for="(x, i) in d.label.lines" :key="i" :x="d.label.w / 2" :y="14 + i * 14" :class="x.cls">{{ x.text }}</text>
          </g>
        </template>
      </g>

      <g v-if="ways" class="rings">
        <template v-for="(r, i) in ways.rings" :key="`r${i}`">
          <rect
            v-if="cardAt(r.key)"
            :x="cardAt(r.key)!.x - (r.start ? 9 : 5)"
            :y="cardAt(r.key)!.y - (r.start ? 9 : 5)"
            :width="cardAt(r.key)!.w + (r.start ? 18 : 10)"
            :height="cardAt(r.key)!.h + (r.start ? 18 : 10)"
            rx="14"
            class="exit-ring"
            :class="{ backup: r.backup, start: r.start }"
          />
        </template>
      </g>

      <!-- users -->
      <g v-if="sessions" class="users">
        <g
          v-for="s in shownUsers"
          :key="userId(s)"
          class="mu"
          :class="{ sel: isSel('user', userId(s)) }"
          :transform="`translate(${people.chips[userId(s)]!.x},${people.chips[userId(s)]!.y})`"
          data-hit
          @click="emit('select', { kind: 'user', id: userId(s) })"
        >
          <title>{{ userTitle(s) }}</title>
          <rect :width="people.chips[userId(s)]!.w" :height="CHIP_H" :rx="CHIP_H / 2" />
          <text v-if="s.cc" x="8" y="14" class="flag">{{ flag(s.cc) }}</text>
          <text :x="s.cc ? 29 : 8" y="13.5"><tspan class="un">{{ s.user }}</tspan><tspan class="ua"> · {{ s.addr }}</tspan></text>
          <text :x="people.chips[userId(s)]!.w - 9" y="13.5" class="ur" :class="{ idle: !userRate(s.rate_out, s.rate_in) }">{{ userRate(s.rate_out, s.rate_in) || 'idle' }}</text>
        </g>
        <g
          v-for="[key, b] in bubbleList"
          :key="`b${key}`"
          class="mu bubble"
          :class="{ sel: selected?.kind === 'user' && selUser && keyOfName(selUser.node) === key }"
          :transform="`translate(${b.x},${b.y})`"
          data-hit
          @click="toggleOpen(key)"
        >
          <title>{{ b.count }} users connected to {{ nodeByKey(key)?.name }}: show them</title>
          <rect :width="b.w" :height="b.h" :rx="b.h / 2" />
          <text :x="b.w / 2" y="14.5" class="mid">{{ b.count }} users ▾</text>
        </g>
        <g v-for="f in foldAt" :key="`f${f.key}`" class="mu bubble" :transform="`translate(${f.at.x},${f.at.y})`" data-hit @click="toggleOpen(f.key)">
          <title>fold the {{ f.count }} users of {{ nodeByKey(f.key)?.name }}</title>
          <rect :width="f.at.w" :height="f.at.h" :rx="f.at.h / 2" />
          <text :x="f.at.w / 2" y="13.5" class="mid">{{ f.count }} users ▴</text>
        </g>
      </g>

      <g v-if="labels.length" class="seen">
        <text v-for="(l, i) in labels" :key="i" :x="l.at.x" :y="l.at.y" class="seen-lbl" :text-anchor="l.anchor ?? 'middle'">{{ l.text }}</text>
      </g>
    </svg>
    <div class="absolute top-2 right-2 flex gap-1">
      <button type="button" class="zbtn" title="Zoom in (Ctrl + wheel)" @click="zoom(1 / 1.25)">+</button>
      <button type="button" class="zbtn" title="Zoom out (Ctrl + wheel)" @click="zoom(1.25)">−</button>
      <button type="button" class="zbtn px-2" :class="{ on: !userView }" title="Show everything" @click="fit">Fit</button>
    </div>
  </div>
</template>

<style>
/* The map's colours, in both themes (global: the theme class is on <html>). */
.mesh-map {
  --ok: var(--color-emerald-500);
  --warn: var(--color-amber-500);
  --bad: var(--color-red-600);
  --off: var(--color-slate-400);
  --way: var(--color-sky-500);
  --fg: var(--color-slate-900);
  --fg2: var(--color-slate-500);
  --bg: #fff;
  --bg2: var(--color-slate-50);
  --line: var(--color-slate-200);
}
.dark .mesh-map {
  --off: var(--color-slate-500);
  --way: var(--color-sky-400);
  --fg: var(--color-slate-100);
  --bg: var(--color-slate-900);
  --bg2: var(--color-slate-800);
  --line: var(--color-slate-700);
}
</style>

<style scoped>
.mesh-map {
  cursor: default;
}
.mesh-map.panning {
  cursor: grabbing;
}
.zbtn {
  min-width: 1.75rem;
  height: 1.75rem;
  border-radius: 0.375rem;
  border: 1px solid var(--color-slate-300);
  background: color-mix(in oklab, white 85%, transparent);
  font-size: 0.875rem;
  line-height: 1;
  color: var(--color-slate-700);
}
.zbtn.on {
  color: var(--color-sky-600);
}
:global(.dark) .zbtn {
  border-color: var(--color-slate-700);
  background: color-mix(in oklab, var(--color-slate-900) 85%, transparent);
  color: var(--color-slate-200);
}

/* links */
.ml .hit {
  stroke: transparent;
  stroke-width: 18;
  cursor: pointer;
}
.ml .wire {
  stroke: var(--off);
  stroke-width: 2;
  stroke-dasharray: 8 7;
}
.ml.bad .wire {
  stroke: var(--bad);
}
.ml .lane,
.ml .stream {
  stroke: var(--ok);
  stroke-linecap: round;
  pointer-events: none;
  transition: stroke-width 0.4s;
}
.ml .lane {
  opacity: 0.45;
}
.ml.warn .lane,
.ml.warn .stream,
.ml .lane.warn,
.ml .stream.warn {
  stroke: var(--warn);
}
.ml .lane.bad,
.ml .stream.bad {
  stroke: var(--bad);
}
.ml .lane:not(.flow) {
  opacity: 0.8;
}
.ml .stream {
  stroke-dasharray: 5 11;
  animation: flow linear infinite;
}
@keyframes flow {
  to {
    stroke-dashoffset: -16;
  }
}
@media (prefers-reduced-motion: reduce) {
  .ml .stream {
    animation: none;
  }
}
.ml.sel .lane,
.ml.sel .stream,
.ml.sel .wire {
  stroke: var(--way);
}
.ml.sel .lane {
  opacity: 0.7;
  filter: drop-shadow(0 0 4px var(--way));
}
.llbl {
  pointer-events: none;
}
.llbl rect {
  fill: var(--bg);
  stroke: var(--line);
  opacity: 0.92;
}
.llbl text {
  fill: var(--fg2);
  font-size: 11.5px;
  text-anchor: middle;
  font-variant-numeric: tabular-nums;
}
.llbl text.warn {
  fill: var(--color-amber-600);
  font-weight: 600;
}
.llbl text.bad {
  fill: var(--bad);
  font-weight: 600;
}

/* ways */
.seen-lbl {
  fill: var(--way);
  font-size: 13px;
  font-family: ui-monospace, monospace;
  font-weight: 600;
  pointer-events: none;
  paint-order: stroke;
  stroke: var(--bg);
  stroke-width: 5px;
}
.paths .path {
  stroke: var(--way);
  stroke-width: 4;
  stroke-dasharray: 2 8;
  stroke-linecap: round;
  fill: none;
  pointer-events: none;
  opacity: 0.9;
}
.paths .path.backup {
  stroke: var(--fg2);
  stroke-width: 2.5;
  stroke-dasharray: 7 7;
  opacity: 0.75;
}
.rings .exit-ring {
  fill: none;
  stroke: var(--way);
  stroke-width: 2.5;
  pointer-events: none;
}
.rings .exit-ring.backup {
  stroke: var(--fg2);
  stroke-dasharray: 4 5;
}
.rings .exit-ring.start {
  stroke: var(--warn);
  stroke-width: 2;
  stroke-dasharray: 3 4;
}

/* cards */
.mn {
  cursor: pointer;
}
.mn.drag {
  cursor: grab;
}
.mn .card {
  fill: var(--bg2);
  stroke: var(--ok);
  stroke-width: 2;
  filter: drop-shadow(0 1px 2px rgb(0 0 0 / 0.12));
}
.mn.bad .card {
  stroke: var(--bad);
  stroke-dasharray: 6 4;
}
.mn.self .card {
  stroke: var(--way);
  stroke-width: 3;
}
.mn.sel .card {
  filter: drop-shadow(0 0 7px var(--way));
}
.mn text {
  pointer-events: none;
}
.mn .cflag {
  font-size: 17px;
}
.mn .name {
  fill: var(--fg);
  font-size: 15px;
  font-weight: 600;
}
.mn .addr {
  fill: var(--fg2);
  font: 11.5px var(--font-mono);
}
.mn .sep {
  stroke: var(--line);
}
.mn .count rect {
  fill: var(--bg);
  stroke: var(--line);
}
.mn .count text {
  fill: var(--fg);
  font-size: 12.5px;
  font-weight: 700;
  text-anchor: middle;
}
.mn .badge circle {
  fill: var(--color-sky-600);
}
.mn .badge path {
  fill: #fff;
  pointer-events: none;
}
.crow .rbg {
  fill: transparent;
}
.crow.pick:hover .rbg {
  fill: color-mix(in oklab, var(--way) 12%, transparent);
}
.crow.sel .rbg {
  fill: color-mix(in oklab, var(--way) 22%, transparent);
}
.crow.lit .rbg {
  fill: color-mix(in oklab, var(--ok) 18%, transparent);
}
.crow.dim {
  opacity: 0.4;
}
.crow .rk {
  fill: var(--fg2);
  font-size: 11px;
}
.mn > .rk {
  fill: var(--fg2);
  font-size: 11px;
}
.crow .rv {
  fill: var(--fg);
  font: 12px var(--font-mono);
}
.rdot {
  fill: var(--ok);
}
.rdot.self {
  fill: var(--way);
}
.rdot.backup {
  fill: none;
  stroke: var(--fg2);
  stroke-width: 1.4;
}
.rdot.bad {
  fill: var(--bad);
}
.rdot.off {
  fill: var(--off);
}

/* users */
.utie {
  stroke: var(--way);
  stroke-width: 1;
  opacity: 0.45;
}
.users .mu {
  cursor: pointer;
}
.users .mu rect {
  fill: var(--bg);
  stroke: color-mix(in oklab, var(--way) 60%, transparent);
  stroke-width: 1.2;
}
.users .mu.sel rect {
  stroke: var(--warn);
  stroke-width: 2;
  fill: color-mix(in oklab, var(--warn) 12%, var(--bg));
}
.users .mu text {
  font-size: 12px;
  fill: var(--fg);
}
.users .mu text.mid {
  text-anchor: middle;
  fill: var(--way);
  font-weight: 600;
}
.users .mu .ua {
  fill: var(--fg2);
  font-family: var(--font-mono);
  font-size: 11px;
}
.users .mu text.ur {
  text-anchor: end;
  fill: var(--way);
  font-family: var(--font-mono);
  font-size: 10.5px;
}
.users .mu text.ur.idle {
  fill: var(--fg2);
  opacity: 0.7;
}
.users .bubble rect {
  fill: color-mix(in oklab, var(--way) 10%, var(--bg));
}

/* shared networks and their ties */
.tie {
  stroke: var(--ok);
  stroke-width: 1.6;
  opacity: 0.75;
}
.tie.self {
  stroke: var(--way);
}
.tie.bad {
  stroke: var(--bad);
}
.tie.off {
  stroke: var(--off);
}
.tie.backup,
.tie.dash {
  stroke-dasharray: 6 5;
}
.tie.backup {
  stroke: var(--fg2);
}
.tie.dot {
  stroke-dasharray: 1.5 5;
  stroke-linecap: round;
}
.tie.dim {
  opacity: 0.2;
}
.mnet {
  cursor: pointer;
}
.mnet rect {
  fill: var(--bg2);
  stroke: var(--ok);
  stroke-width: 1.6;
}
.mnet.off rect {
  stroke: var(--off);
  stroke-dasharray: 3 3;
}
.mnet.bad rect {
  stroke: var(--bad);
}
.mnet:not(.ok):not(.off):not(.bad) rect {
  stroke: var(--fg2);
  stroke-dasharray: 6 4;
}
.mnet text {
  fill: var(--fg);
  font: 12.5px var(--font-mono);
  text-anchor: middle;
  pointer-events: none;
}
.mnet.off text {
  fill: var(--fg2);
}
.mnet.sel rect {
  stroke: var(--way);
  stroke-width: 2.4;
  filter: drop-shadow(0 0 5px var(--way));
}
.mnet.lit rect {
  fill: color-mix(in oklab, var(--ok) 18%, var(--bg2));
}
.mnet.dim {
  opacity: 0.35;
}
</style>

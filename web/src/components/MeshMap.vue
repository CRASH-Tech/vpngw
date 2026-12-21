<script setup lang="ts">
import { computed, ref, shallowRef, watch } from 'vue'
import type { MeshMap, MapLink, MapNode, Trace, UserPaths } from '@/api/mesh'
import type { MeshSession } from '@/api/access'
import { linkState, roleInfo } from '@/api/mesh'
import {
  BOX_H,
  H,
  R,
  W,
  clientWays,
  layout,
  linkWidth,
  netState,
  netWays,
  networks,
  nodeWays,
  placeNetworks,
  traceWays,
  traceLabels,
  userPositions,
  type Pt,
  type Ways,
} from '@/lib/meshmap'
import { ms, pct, rate } from '@/lib/format'

// The mesh map: nodes (drag to place them), links with their round trip and
// traffic, the networks the nodes offer, users around their node, and the
// ways of what is selected.

export type Selection =
  | { kind: 'node'; id: string } // key
  | { kind: 'link'; id: string } // "a|b"
  | { kind: 'net'; id: string } // prefix
  | { kind: 'user'; id: string } // "node|addr"

const props = defineProps<{
  map: MeshMap
  nets?: boolean
  sessions?: MeshSession[] | null // users drawn around their node when given
  selected?: Selection | null
  paths?: UserPaths | null // the selected user's ways
  trace?: Trace | null // a trace's ways, over everything else
  fixed?: boolean // no dragging
}>()
const emit = defineEmits<{ select: [s: Selection | null]; moved: [key: string, pos: Pt] }>()

const svg = ref<SVGSVGElement | null>(null)
const placed = shallowRef<Record<string, Pt>>({})
const drag = ref<{ key: string; dx: number; dy: number; moved: boolean } | null>(null)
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

const usersByNode = computed(() => {
  const out: Record<string, string[]> = {}
  for (const s of props.sessions ?? []) {
    const k = keyOfName(s.node)
    if (k) (out[k] ??= []).push(userId(s))
  }
  return out
})
const nets = computed(() => (props.nets ? networks(props.map) : new Map()))
const boxes = computed(() => placeNetworks(props.map, placed.value, nets.value, new Set(Object.keys(usersByNode.value))))
const users = computed(() => userPositions(placed.value, usersByNode.value))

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
    const u = users.value[s.id]
    if (!ingress || !placed.value[ingress]) return out
    if (u) out.segs.push({ a: u, b: placed.value[ingress]! })
    return props.paths ? clientWays(props.map, placed.value, boxes.value, ingress, props.paths, out) : out
  }
  return null
})

// The source address on each stretch of the way shown.
const labels = computed(() => {
  if (props.trace) return traceLabels(props.map, placed.value, boxes.value, props.trace.node, { trace: props.trace })
  const s = props.selected
  if (s?.kind !== 'user' || !props.paths) return []
  return traceLabels(props.map, placed.value, boxes.value, props.paths.node, { paths: props.paths })
})

const isSel = (kind: string, id: string) => props.selected?.kind === kind && props.selected.id === id
const linkCls = (l: MapLink) => {
  const st = l.state === 'disabled' ? 'off' : linkState(l) || 'off'
  return [st, l.state === 'down' || l.state === 'disabled' ? 'dash' : '', isSel('link', `${l.a}|${l.b}`) ? 'sel' : '']
}
const tieCls: Record<string, string> = { here: 'self', active: 'ok', balance: 'ok', backup: 'dash', down: 'bad dash', rule: 'off dot', acl: 'off dot', host: 'off dot' }
const nodeSub = (n: MapNode) => {
  if (n.self) return 'this node'
  if (!n.reachable) return 'unreachable'
  const c = (n.exports ?? []).filter((e) => e.prefix !== '0.0.0.0/0').length
  return c ? `${c} network${c > 1 ? 's' : ''}` : ''
}
const lineOf = (l: MapLink) => ({ a: placed.value[l.a], b: placed.value[l.b] })

// --- dragging ---
let skipClick = false
function toSVG(ev: PointerEvent): Pt {
  const el = svg.value!
  const pt = el.createSVGPoint()
  pt.x = ev.clientX
  pt.y = ev.clientY
  const p = pt.matrixTransform(el.getScreenCTM()!.inverse())
  return { x: p.x, y: p.y }
}
function down(ev: PointerEvent, key: string) {
  const p = toSVG(ev)
  const at = placed.value[key]!
  drag.value = { key, dx: at.x - p.x, dy: at.y - p.y, moved: false }
  if (!props.fixed) svg.value?.setPointerCapture(ev.pointerId)
}
function move(ev: PointerEvent) {
  const d = drag.value
  if (!d || props.fixed) return
  const p = toSVG(ev)
  placed.value = { ...placed.value, [d.key]: { x: Math.max(R, Math.min(W - R, p.x + d.dx)), y: Math.max(R, Math.min(H - R - 40, p.y + d.dy)) } }
  d.moved = true
}
function up() {
  const d = drag.value
  drag.value = null
  if (!d) return
  skipClick = true
  setTimeout(() => (skipClick = false))
  if (!d.moved) emit('select', { kind: 'node', id: d.key })
  else {
    pinned[d.key] = placed.value[d.key]!
    emit('moved', d.key, placed.value[d.key]!)
  }
}
function background(ev: MouseEvent) {
  if (skipClick || (ev.target as Element).closest('[data-hit]')) return
  emit('select', null)
}
</script>

<template>
  <svg ref="svg" :viewBox="`0 0 ${W} ${H}`" class="mesh-map block h-auto w-full touch-none select-none" role="img" aria-label="Map of the mesh" @pointermove="move" @pointerup="up" @click="background">
    <g class="links">
      <template v-for="l in map.links" :key="`${l.a}|${l.b}`">
        <g v-if="lineOf(l).a && lineOf(l).b" class="ml" :class="linkCls(l)" data-hit @click="emit('select', { kind: 'link', id: `${l.a}|${l.b}` })">
          <title>{{ nodeByKey(l.a)?.name }} — {{ nodeByKey(l.b)?.name }}: {{ l.state }}{{ l.rtt ? `, ${ms(l.rtt)}` : '' }}, {{ rate(l.rate) }}</title>
          <line :x1="lineOf(l).a!.x" :y1="lineOf(l).a!.y" :x2="lineOf(l).b!.x" :y2="lineOf(l).b!.y" class="hit" />
          <line :x1="lineOf(l).a!.x" :y1="lineOf(l).a!.y" :x2="lineOf(l).b!.x" :y2="lineOf(l).b!.y" class="wire" :stroke-width="linkWidth(l.rate)" />
          <text v-if="l.state !== 'down' && l.state !== 'disabled' && l.rtt" :x="(lineOf(l).a!.x + lineOf(l).b!.x) / 2" :y="(lineOf(l).a!.y + lineOf(l).b!.y) / 2 - 8" class="lbl">
            {{ ms(l.rtt) }}{{ (l.loss ?? 0) > 0.001 ? ` · ${pct(l.loss)}` : '' }}
          </text>
        </g>
      </template>
    </g>

    <g v-if="nets" class="net-ties">
      <template v-for="[prefix, by] in nets" :key="prefix">
        <template v-if="boxes[prefix]">
          <template v-for="x in by" :key="x.node.key">
            <line
              v-if="placed[x.node.key]"
              :x1="placed[x.node.key]!.x"
              :y1="placed[x.node.key]!.y"
              :x2="boxes[prefix]!.x + boxes[prefix]!.w / 2"
              :y2="boxes[prefix]!.y + boxes[prefix]!.h / 2"
              class="tie"
              :class="tieCls[x.exp.role] ?? 'off dot'"
            >
              <title>{{ x.node.name }} offers {{ prefix }}: {{ roleInfo[x.exp.role]?.text ?? x.exp.role }}</title>
            </line>
          </template>
        </template>
      </template>
    </g>

    <g v-if="ways" class="paths">
      <line v-for="(s, i) in ways.segs" :key="`s${i}`" :x1="s.a.x" :y1="s.a.y" :x2="s.b.x" :y2="s.b.y" class="path" :class="{ backup: s.backup }" />
      <circle v-for="(r, i) in ways.rings" :key="`r${i}`" :cx="r.at.x" :cy="r.at.y" :r="R + (r.start ? 12 : 7)" class="exit-ring" :class="{ backup: r.backup, start: r.start }" />
    </g>

    <g v-if="nets" class="nets">
      <template v-for="[prefix, by] in nets" :key="prefix">
        <g
          v-if="boxes[prefix]"
          class="mnet"
          :class="[netState(by), isSel('net', prefix) ? 'sel' : '']"
          :transform="`translate(${boxes[prefix]!.x},${boxes[prefix]!.y})`"
          data-hit
          @click="emit('select', { kind: 'net', id: prefix })"
        >
          <title>{{ prefix }} · offered by {{ by.map((x: { node: MapNode }) => x.node.name).join(', ') }}</title>
          <rect :width="boxes[prefix]!.w" :height="BOX_H" rx="7" />
          <text :x="boxes[prefix]!.w / 2" y="16.5">{{ prefix }}</text>
        </g>
      </template>
    </g>

    <g v-if="sessions" class="users">
      <template v-for="s in sessions" :key="userId(s)">
        <circle v-if="users[userId(s)]" :cx="users[userId(s)]!.x" :cy="users[userId(s)]!.y" r="6" class="mu" :class="{ sel: isSel('user', userId(s)) }" data-hit @click="emit('select', { kind: 'user', id: userId(s) })">
          <title>{{ s.user }} · {{ s.proto }} · {{ s.addr }}</title>
        </circle>
      </template>
    </g>

    <g class="nodes">
      <g
        v-for="n in map.nodes"
        :key="n.key"
        class="mn"
        :class="[n.self ? 'self' : n.reachable ? 'ok' : 'bad', isSel('node', n.key) ? 'sel' : '', fixed ? '' : 'drag']"
        :transform="`translate(${placed[n.key]?.x ?? 0},${placed[n.key]?.y ?? 0})`"
        data-hit
        @pointerdown="down($event, n.key)"
      >
        <title>{{ n.name }}{{ n.sessions ? ` · ${n.sessions} session(s)` : '' }}{{ n.exit ? ' · internet exit' : '' }}</title>
        <circle :r="R" class="disc" />
        <text y="6" class="count">{{ n.sessions || '' }}</text>
        <text :y="R + 21" class="name">{{ n.name }}</text>
        <g v-if="n.exit" class="badge" :transform="`translate(${R - 4},${-R + 4})`">
          <circle r="10" />
          <path d="M0 -5.5L4.5 0H1.5V5H-1.5V0H-4.5Z" />
        </g>
        <text :y="R + 38" class="sub">{{ nodeSub(n) }}</text>
      </g>
    </g>

    <g v-if="labels.length" class="seen">
      <text v-for="(l, i) in labels" :key="i" :x="l.at.x" :y="l.at.y" class="seen-lbl">{{ l.text }}</text>
    </g>
  </svg>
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
}
.dark .mesh-map {
  --off: var(--color-slate-500);
  --way: var(--color-sky-400);
  --fg: var(--color-slate-100);
  --bg: var(--color-slate-900);
  --bg2: var(--color-slate-800);
}
</style>

<style scoped>
.ml .wire {
  stroke: var(--ok);
  stroke-linecap: round;
  transition: stroke-width 0.4s;
}
.ml.warn .wire {
  stroke: var(--warn);
}
.ml.bad .wire {
  stroke: var(--bad);
}
.ml.off .wire {
  stroke: var(--off);
}
.ml.dash .wire {
  stroke-dasharray: 8 7;
  stroke-width: 2;
}
.ml .hit {
  stroke: transparent;
  stroke-width: 18;
  cursor: pointer;
}
.ml.sel .wire {
  stroke: var(--way);
  filter: drop-shadow(0 0 5px var(--way));
}
.lbl {
  fill: var(--fg2);
  font-size: 14px;
  text-anchor: middle;
  pointer-events: none;
  paint-order: stroke;
  stroke: var(--bg);
  stroke-width: 4px;
}
.seen-lbl {
  fill: var(--way);
  font-size: 13px;
  font-family: ui-monospace, monospace;
  font-weight: 600;
  text-anchor: middle;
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
.paths .exit-ring {
  fill: none;
  stroke: var(--way);
  stroke-width: 2.5;
  pointer-events: none;
}
.paths .exit-ring.backup {
  stroke: var(--fg2);
  stroke-dasharray: 4 5;
}
.paths .exit-ring.start {
  stroke: var(--warn);
  stroke-width: 2;
  stroke-dasharray: 3 4;
}
.mn {
  cursor: pointer;
}
.mn.drag {
  cursor: grab;
}
.mn .disc {
  fill: var(--bg2);
  stroke: var(--ok);
  stroke-width: 3;
}
.mn.bad .disc {
  stroke: var(--bad);
}
.mn.self .disc {
  stroke: var(--way);
  stroke-width: 4;
}
.mn.sel .disc {
  filter: drop-shadow(0 0 8px var(--way));
}
.mn .count {
  fill: var(--fg);
  font-size: 19px;
  font-weight: 700;
  text-anchor: middle;
  pointer-events: none;
}
.mn .name {
  fill: var(--fg);
  font-size: 17px;
  font-weight: 600;
  text-anchor: middle;
  pointer-events: none;
  paint-order: stroke;
  stroke: var(--bg);
  stroke-width: 4px;
}
.mn .sub {
  fill: var(--fg2);
  font-size: 13.5px;
  text-anchor: middle;
  pointer-events: none;
}
.mn .badge circle {
  fill: var(--color-sky-600);
}
.mn .badge path {
  fill: #fff;
  pointer-events: none;
}
.users .mu {
  fill: var(--way);
  stroke: var(--bg);
  stroke-width: 2;
  cursor: pointer;
}
.users .mu.sel {
  fill: var(--warn);
}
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
.tie.dash {
  stroke: var(--fg2);
  stroke-dasharray: 6 5;
}
.tie.bad.dash {
  stroke: var(--bad);
}
.tie.dot {
  stroke-dasharray: 1.5 5;
  stroke-linecap: round;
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
</style>

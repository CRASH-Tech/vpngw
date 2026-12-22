<script setup lang="ts">
import { computed, onBeforeUnmount, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import MeshMap, { type Selection } from '@/components/MeshMap.vue'
import Spark from '@/components/Spark.vue'
import WayList from '@/components/WayList.vue'
import { access, type MeshSession, type TrafficBucket, type UserTraffic } from '@/api/access'
import { isDefault, linkState, mesh, roleInfo, usedRole, type LinkHistory, type MapNode, type MeshMap as Map, type UserPaths } from '@/api/mesh'
import { session } from '@/api/session'
import { ago, brate, bytes, ms, pct, plural, proto } from '@/lib/format'
import { countryName, flag } from '@/lib/geo'
import { useStream } from '@/lib/live'
import { contains, load, networks } from '@/lib/meshmap'
import { notify } from '@/lib/notify'

// The map: the mesh as this node sees it, live. Nodes, links, networks and
// users; what is selected is told beside it, its ways drawn on the map.
const route = useRoute()
const router = useRouter()
const live = useStream<Map>('/api/mesh/map/stream', 'map')
const m = computed(() => live.data)

// Toggles, kept in this browser.
const stored = (k: string, def: boolean) => {
  const v = localStorage.getItem(`mesh.${k}`)
  return v == null ? def : v === '1'
}
const showNets = ref(stored('nets', true))
const showUsers = ref(stored('users', false))
watch(showNets, (v) => localStorage.setItem('mesh.nets', v ? '1' : '0'))
watch(showUsers, (v) => localStorage.setItem('mesh.users', v ? '1' : '0'))

// The selection is in the address: ?sel=node:<key>, link:<a|b>, net:<prefix>, user:<node|addr>.
const selected = computed<Selection | null>(() => {
  const s = String(route.query.sel ?? '')
  const i = s.indexOf(':')
  if (i < 0) return null
  const kind = s.slice(0, i) as Selection['kind']
  return ['node', 'link', 'net', 'user'].includes(kind) ? ({ kind, id: s.slice(i + 1) } as Selection) : null
})
const select = (s: Selection | null) => void router.replace({ query: { ...route.query, sel: s ? `${s.kind}:${s.id}` : undefined } })
// A user asked for in the address shows the users.
if (selected.value?.kind === 'user') showUsers.value = true

// Users of every node, while they are shown.
const sessions = ref<MeshSession[] | null>(null)
const sessionErrors = ref<Record<string, string>>({})
let timer: ReturnType<typeof setInterval> | undefined
async function loadSessions() {
  try {
    const r = await access.meshSessions()
    sessions.value = r.sessions
    sessionErrors.value = r.errors
  } catch {
    /* keep the last list */
  }
}
watch(
  showUsers,
  (on) => {
    clearInterval(timer)
    if (on) {
      void loadSessions()
      timer = setInterval(loadSessions, 10_000)
    } else {
      sessions.value = null
      if (selected.value?.kind === 'user') select(null)
    }
  },
  { immediate: true },
)
onBeforeUnmount(() => clearInterval(timer))

async function moved(key: string, pos: { x: number; y: number }) {
  try {
    await mesh.savePositions({ [key]: pos })
  } catch (err) {
    notify(`Position not saved: ${err instanceof Error ? err.message : String(err)}`, true)
  }
}

const node = (k: string) => m.value?.nodes.find((n) => n.key === k)
const nodeByName = (name: string) => m.value?.nodes.find((n) => n.name.toLowerCase() === name.toLowerCase())
const self = computed(() => m.value?.nodes.find((n) => n.self))
const pathText = (n: MapNode) => (n.self ? '' : !n.reachable ? 'none: its traffic is dropped' : n.hops === 1 ? 'direct link' : [self.value?.name, ...(n.path ?? [])].join(' → '))

const selNode = computed(() => (selected.value?.kind === 'node' ? node(selected.value.id) : undefined))
const selLink = computed(() => (selected.value?.kind === 'link' ? m.value?.links.find((l) => `${l.a}|${l.b}` === selected.value!.id) : undefined))
const selNet = computed(() => (selected.value?.kind === 'net' && m.value ? networks(m.value).get(selected.value.id) : undefined))
const selUser = computed(() => (selected.value?.kind === 'user' ? sessions.value?.find((s) => `${s.node}|${s.addr}` === selected.value!.id) : undefined))
const nodeLinks = computed(() => (selNode.value ? (m.value?.links ?? []).filter((l) => l.a === selNode.value!.key || l.b === selNode.value!.key) : []))
const nodeUsers = computed(() => (selNode.value ? (sessions.value ?? []).filter((s) => s.node === selNode.value!.name) : []))

// A link's last hour, from the node at one of its ends (this one if it can).
const history = ref<{ id: string; data?: LinkHistory; owner?: string; error?: string } | null>(null)
watch(
  () => selLink.value && `${selLink.value.a}|${selLink.value.b}`,
  async (id) => {
    history.value = null
    const l = selLink.value
    if (!id || !l || !m.value) return
    const owner = l.a === m.value.self || l.b === m.value.self ? m.value.self : l.a
    const other = owner === l.a ? l.b : l.a
    try {
      const r = await mesh.history(owner)
      if (selected.value?.id === id) history.value = { id, data: r.links.find((x) => x.key === other), owner: node(owner)?.name }
    } catch (err) {
      if (selected.value?.id === id) history.value = { id, error: err instanceof Error ? err.message : String(err) }
    }
  },
  { immediate: true },
)
const charts = computed(() => {
  const ss = history.value?.data?.samples ?? []
  if (ss.length < 2) return null
  const tp = []
  for (let i = 1; i < ss.length; i++) {
    const dt = ss[i]!.t - ss[i - 1]!.t
    const d = ss[i]!.rx + ss[i]!.tx - ss[i - 1]!.rx - ss[i - 1]!.tx
    tp.push({ t: ss[i]!.t, v: dt > 0 && d >= 0 ? d / dt : 0 })
  }
  return {
    rtt: ss.map((s) => ({ t: s.t, v: s.up ? (s.rtt ?? 0) : null })),
    loss: ss.map((s) => ({ t: s.t, v: s.up ? (s.loss ?? 0) : null })),
    traffic: tp,
  }
})

// A user's ways, from the node they are connected to.
const paths = ref<{ id: string; data?: UserPaths; error?: string } | null>(null)
async function loadPaths() {
  const s = selUser.value
  const id = selected.value?.id
  const n = s && nodeByName(s.node)
  if (!s || !n || !id) return
  try {
    const data = await mesh.paths(n.key, s.addr)
    if (selected.value?.id === id) paths.value = { id, data }
  } catch (err) {
    if (selected.value?.id === id) paths.value = { id, error: err instanceof Error ? err.message : String(err) }
  }
}
watch(
  () => selected.value?.kind === 'user' && selected.value.id,
  () => {
    paths.value = null
    void loadPaths()
  },
)
watch(sessions, () => selected.value?.kind === 'user' && void loadPaths())
const userPaths = computed(() => (paths.value && paths.value.id === selected.value?.id ? (paths.value.data ?? null) : null))

// A user's traffic history from every node that counted some, renewed
// every minute while they are selected (the nodes write it once a minute).
const traffic = ref<{ id: string; data?: UserTraffic; error?: string } | null>(null)
const trafficKey = computed(() => (selected.value?.kind === 'user' && selUser.value ? `${selected.value.id}|${selUser.value.user}` : ''))
async function loadTraffic() {
  const key = trafficKey.value
  const s = selUser.value
  if (!key || !s) return
  try {
    const data = await access.userTraffic(s.user)
    if (trafficKey.value === key) traffic.value = { id: key, data }
  } catch (err) {
    if (trafficKey.value === key) traffic.value = { id: key, error: err instanceof Error ? err.message : String(err) }
  }
}
let trafficTimer: ReturnType<typeof setInterval> | undefined
watch(
  trafficKey,
  (key) => {
    traffic.value = null
    clearInterval(trafficTimer)
    if (!key) return
    void loadTraffic()
    trafficTimer = setInterval(loadTraffic, 60_000)
  },
  { immediate: true },
)
onBeforeUnmount(() => clearInterval(trafficTimer))
const total = (bs: TrafficBucket[]) => bs.reduce((a, b) => ({ in: a.in + b.in, out: a.out + b.out }), { in: 0, out: 0 })
const userTraffic = computed(() => {
  const t = traffic.value?.data
  if (!t) return null
  const at = (b: TrafficBucket) => Date.parse(b.ts) / 1000
  return {
    down: t.minutes.map((b) => ({ t: at(b), v: b.out / 60 })),
    up: t.minutes.map((b) => ({ t: at(b), v: b.in / 60 })),
    day: total(t.hours.slice(-24)),
    month: total(t.days),
    nodes: t.nodes.map((n) => ({ node: n.node, month: total(n.days) })).filter((n) => n.month.in + n.month.out > 0),
    errors: Object.entries(t.errors),
  }
})

const netHead = computed(() => {
  const by = selNet.value ?? []
  if (by.some((x) => x.exp.role === 'here')) return { state: 'ok' as const, text: 'offered here' }
  if (by.some((x) => usedRole(x.exp.role))) return { state: 'ok' as const, text: 'reachable' }
  if (by.some((x) => x.exp.role === 'backup')) return { state: 'warn' as const, text: 'backups only' }
  return { state: '' as const, text: 'not used here' }
})
const netVia = computed(() =>
  (selNet.value ?? [])
    .filter((x) => usedRole(x.exp.role) && x.exp.role !== 'here')
    .map((x) => (!x.node.reachable ? `${x.node.name} (unreachable)` : x.node.hops === 1 ? `${x.node.name} (direct link)` : [self.value?.name, ...(x.node.path ?? [])].join(' → '))),
)
// Where the countries come from, credited when one is shown.
const anyFlag = computed(() => !!m.value?.nodes.some((n) => n.cc && !n.cc_set) || !!sessions.value?.some((s) => s.cc))
// A link each way: from, to, traffic, capacity and load.
const linkDirs = computed(() => {
  const l = selLink.value
  if (!l) return []
  const a = node(l.a)?.name ?? '?'
  const b = node(l.b)?.name ?? '?'
  return [
    { from: a, to: b, rate: l.ab ?? 0, cap: l.cap_ab, load: load(l.ab ?? 0, l.cap_ab) },
    { from: b, to: a, rate: l.ba ?? 0, cap: l.cap_ba, load: load(l.ba ?? 0, l.cap_ba) },
  ]
})
const loadText = (x: number | null) => (x == null ? '' : `${Math.round(x * 100)}%`)
const loadChip = (x: number | null) => (x == null ? '' : x >= 0.9 ? 'bad' : x >= 0.7 ? 'warn' : 'ok')
// The networks of the mesh a user may reach, and the rest of what they may.
const userNets = computed(() => {
  const u = selUser.value
  if (!u || !m.value) return { nets: [] as string[], other: [] as string[] }
  const all = [...networks(m.value).keys()]
  const allow = u.allow ?? []
  return {
    nets: all.filter((p) => allow.some((a) => contains(a, p) || contains(p, a))),
    other: allow.filter((a) => isDefault(a) || !all.some((p) => contains(a, p) || contains(p, a))),
  }
})
const upCount = computed(() => m.value?.nodes.filter((n) => n.self || n.reachable).length ?? 0)
</script>

<template>
  <PageHeader title="Map" :subtitle="`The mesh as ${session.info?.node ?? 'this node'} sees it, live. Drag nodes to place them; select a node, a link, a network or a user.`">
    <template #chips>
      <StateChip v-if="m" :state="upCount === m.nodes.length ? 'ok' : 'warn'">{{ upCount }} / {{ plural(m.nodes.length, 'node') }} up</StateChip>
      <StateChip v-if="live.error" state="warn">{{ live.error }}</StateChip>
    </template>
    <template #actions>
      <label class="flex items-center gap-1.5 text-sm"><input v-model="showNets" type="checkbox" /> Networks</label>
      <label class="flex items-center gap-1.5 text-sm"><input v-model="showUsers" type="checkbox" /> Users</label>
      <RouterLink :to="{ name: 'trace' }" class="btn-secondary">Trace</RouterLink>
      <RouterLink :to="{ name: 'links', hash: '#add' }" class="btn-primary">Add node</RouterLink>
    </template>
  </PageHeader>

  <p v-if="!m" class="text-sm text-slate-500">Loading…</p>
  <div v-else class="grid items-start gap-4 xl:grid-cols-[minmax(0,1fr)_22rem]">
    <section class="card p-2">
      <MeshMap :map="m" :nets="showNets" :sessions="showUsers ? (sessions ?? []) : null" :selected="selected" :paths="userPaths" @select="select" @moved="moved" />
      <div class="flex flex-wrap gap-x-4 gap-y-1 px-2 pt-1 pb-1 text-xs text-slate-500">
        <span><i class="lg bg-emerald-500" /> up</span>
        <span><i class="lg bg-amber-500" /> degraded or losing packets</span>
        <span><i class="lg dashed border-red-600" /> down</span>
        <span><i class="lg dashed border-slate-400" /> disabled</span>
        <span>network: solid in use, dashed backup, dotted not used here</span>
        <span>a lane each way: width and flow by traffic, amber from 70 % of the capacity, red from 90 %</span>
        <span v-if="anyFlag && m.geo?.source === 'db-ip'"><a href="https://db-ip.com" target="_blank" rel="noopener" class="hover:underline">IP geolocation by DB-IP</a></span>
        <span v-else-if="m.geo?.error && m.geo.source !== 'off'" :title="m.geo.error">no countries: {{ m.geo.error }}</span>
        <span class="ml-auto">updated {{ new Date(m.time).toLocaleTimeString() }}</span>
      </div>
    </section>

    <aside class="card p-4 text-sm" aria-live="polite">
      <p v-if="!selected" class="text-slate-500">Select a node, a link, a network or a user.</p>

      <!-- a node -->
      <template v-else-if="selNode">
        <h2 class="mb-3 flex flex-wrap items-center gap-2 text-base font-semibold">
          {{ selNode.name }}
          <StateChip :state="selNode.self ? '' : selNode.reachable ? 'ok' : 'bad'">{{ selNode.self ? 'this node' : selNode.reachable ? 'reachable' : 'unreachable' }}</StateChip>
        </h2>
        <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1.5">
          <template v-if="!selNode.self">
            <dt class="text-slate-500">Path</dt>
            <dd>{{ pathText(selNode) }}</dd>
          </template>
          <template v-if="selNode.cc">
            <dt class="text-slate-500">Country</dt>
            <dd>
              <span class="flag">{{ flag(selNode.cc) }}</span> {{ countryName(selNode.cc) }}
              <span class="text-xs text-slate-500">{{ selNode.cc_set ? '(NODE_COUNTRY)' : '(from its address)' }}</span>
            </dd>
          </template>
          <dt class="text-slate-500">Seen from</dt>
          <dd class="font-mono text-xs">{{ selNode.seen || '—' }}</dd>
          <dt class="text-slate-500">Reached at</dt>
          <dd class="font-mono text-xs">
            <template v-if="selNode.public?.length">
              <div v-for="e in selNode.public" :key="e">{{ e }}</div>
            </template>
            <template v-else>—</template>
          </dd>
          <template v-if="selNode.bw">
            <dt class="text-slate-500">Uplink</dt>
            <dd>↓ {{ brate(selNode.bw.down / 8) }} · ↑ {{ brate(selNode.bw.up / 8) }}</dd>
          </template>
          <dt class="text-slate-500">Overlay address</dt>
          <dd class="font-mono text-xs">{{ selNode.addr || '—' }}</dd>
          <template v-if="selNode.iface">
            <dt class="text-slate-500">Interface</dt>
            <dd class="font-mono text-xs">{{ selNode.iface }}</dd>
          </template>
          <dt class="text-slate-500">Version</dt>
          <dd>{{ selNode.version || '—' }}</dd>
          <dt class="text-slate-500">VPN sessions</dt>
          <dd>{{ selNode.sessions }}</dd>
          <template v-if="!selNode.self">
            <dt class="text-slate-500">Traffic with it</dt>
            <dd>↓ {{ bytes(selNode.rx ?? 0) }} · ↑ {{ bytes(selNode.tx ?? 0) }}</dd>
            <dt class="text-slate-500">Record</dt>
            <dd>{{ ago(selNode.updated) || '—' }}</dd>
          </template>
        </dl>
        <h3 class="mt-4 mb-1 font-medium">Offers</h3>
        <p v-if="!selNode.exports?.length" class="text-slate-500">nothing</p>
        <div v-for="e in selNode.exports" :key="e.prefix" class="mt-1 flex flex-wrap items-center gap-1.5">
          <button v-if="!isDefault(e.prefix)" type="button" class="font-mono text-xs hover:underline" @click="select({ kind: 'net', id: e.prefix })">{{ e.prefix }}</button>
          <span v-else class="font-mono text-xs">internet</span>
          <StateChip :state="roleInfo[e.role]?.state" :title="e.rule ? `rule: ${e.rule}` : undefined">{{ roleInfo[e.role]?.text ?? e.role }}</StateChip>
        </div>
        <p v-if="!selNode.allows_us" class="mt-2 text-xs text-slate-500">Its TUNNEL_EXPORT_ACL does not name this node.</p>
        <template v-if="selNode.pools?.length || selNode.transit?.length || selNode.routed?.length">
          <h3 class="mt-4 mb-1 font-medium">Behind it</h3>
          <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1.5">
            <template v-if="selNode.pools?.length">
              <dt class="text-slate-500">VPN clients</dt>
              <dd class="font-mono text-xs">{{ selNode.pools.join(', ') }}</dd>
            </template>
            <template v-if="selNode.transit?.length">
              <dt class="text-slate-500">Routed hosts</dt>
              <dd class="font-mono text-xs">{{ selNode.transit.join(', ') }}</dd>
            </template>
            <template v-if="selNode.routed?.length">
              <dt class="text-slate-500" title="ROUTED_SOURCES: these reach its networks with their own addresses">Takes untranslated</dt>
              <dd class="font-mono text-xs">{{ selNode.routed.join(', ') }}</dd>
            </template>
          </dl>
        </template>
        <h3 class="mt-4 mb-1 font-medium">Links</h3>
        <p v-if="!nodeLinks.length" class="text-slate-500">none known</p>
        <div v-for="l in nodeLinks" :key="`${l.a}|${l.b}`" class="mt-1 flex flex-wrap items-center gap-1.5">
          <button type="button" class="hover:underline" @click="select({ kind: 'link', id: `${l.a}|${l.b}` })">{{ node(l.a === selNode.key ? l.b : l.a)?.name ?? '?' }}</button>
          <StateChip :state="linkState(l)">{{ l.state }}</StateChip>
          <span class="text-xs text-slate-500">{{ ms(l.rtt) }} · {{ brate(l.rate) }}</span>
        </div>
        <template v-if="showUsers">
          <h3 class="mt-4 mb-1 font-medium">Users</h3>
          <p v-if="sessionErrors[selNode.name]" class="text-slate-500">not available: {{ sessionErrors[selNode.name] }}</p>
          <p v-else-if="!nodeUsers.length" class="text-slate-500">nobody connected</p>
          <div v-for="s in nodeUsers" :key="s.addr" class="mt-1">
            <button type="button" class="hover:underline" @click="select({ kind: 'user', id: `${s.node}|${s.addr}` })">{{ s.user }}</button>
            <span class="text-xs text-slate-500"> {{ proto(s.proto) }} · {{ s.addr }}</span>
          </div>
        </template>
        <RouterLink :to="{ name: 'node', params: { name: selNode.name } }" class="btn-secondary mt-4">Node page</RouterLink>
      </template>

      <!-- a link -->
      <template v-else-if="selLink">
        <h2 class="mb-3 text-base font-semibold">{{ node(selLink.a)?.name ?? '?' }} — {{ node(selLink.b)?.name ?? '?' }}</h2>
        <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1.5">
          <dt class="text-slate-500">State</dt>
          <dd><StateChip :state="linkState(selLink)">{{ selLink.state }}</StateChip></dd>
          <dt class="text-slate-500">Round trip</dt>
          <dd>{{ ms(selLink.rtt) }}</dd>
          <dt class="text-slate-500">Loss</dt>
          <dd>{{ pct(selLink.loss) }}</dd>
          <template v-if="selLink.mtu">
            <dt class="text-slate-500">MTU</dt>
            <dd>{{ selLink.mtu }}</dd>
          </template>
          <template v-for="x in linkDirs" :key="x.from">
            <dt class="text-slate-500">{{ x.from }} → {{ x.to }}</dt>
            <dd>
              {{ brate(x.rate) }}
              <template v-if="x.cap">
                of {{ brate(x.cap / 8) }} <StateChip :state="loadChip(x.load)">{{ loadText(x.load) }}</StateChip>
              </template>
            </dd>
          </template>
          <template v-if="!selLink.cap_ab && !selLink.cap_ba">
            <dt class="text-slate-500">Capacity</dt>
            <dd class="text-xs text-slate-500">not known: TUNNEL_BANDWIDTH on either node gives it</dd>
          </template>
          <dt class="text-slate-500">Values</dt>
          <dd>{{ selLink.own ? 'live (a link of this node)' : "from the nodes' records (every 30 s)" }}</dd>
        </dl>
        <h3 class="mt-4 mb-1 font-medium">Last hour</h3>
        <p v-if="!history" class="text-slate-500">Loading…</p>
        <p v-else-if="history.error" class="text-slate-500">not available: {{ history.error }}</p>
        <p v-else-if="!charts" class="text-slate-500">no history yet (a sample every 15 s)</p>
        <div v-else class="space-y-3">
          <Spark title="Round trip" :points="charts.rtt" :format="ms" />
          <Spark title="Loss" :points="charts.loss" :format="pct" />
          <Spark title="Traffic" :points="charts.traffic" :format="brate" />
          <p class="text-xs text-slate-500">as {{ history.owner }} measures it; gaps: link down</p>
        </div>
        <RouterLink v-if="selLink.own" :to="{ name: 'links' }" class="btn-secondary mt-4">Links of this node</RouterLink>
      </template>

      <!-- a network -->
      <template v-else-if="selNet && selected.kind === 'net'">
        <h2 class="mb-3 flex flex-wrap items-center gap-2 text-base font-semibold">
          <span class="font-mono">{{ selected.id }}</span>
          <StateChip :state="netHead.state">{{ netHead.text }}</StateChip>
        </h2>
        <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1.5">
          <dt class="text-slate-500">From here</dt>
          <dd>
            {{
              selNet.some((x) => x.exp.role === 'here')
                ? "this node's own network"
                : netVia.length
                  ? netVia.join('; ')
                  : `not through the mesh: ${selNet.every((x) => x.exp.role === 'host') ? "this node's own routes" : 'no node offering it is in use'}`
            }}
          </dd>
          <template v-if="selNet.filter((x) => usedRole(x.exp.role)).length > 1">
            <dt class="text-slate-500">Clients</dt>
            <dd>
              shared over
              {{
                selNet
                  .filter((x) => usedRole(x.exp.role))
                  .map((x) => x.node.name)
                  .join(', ')
              }}
              (each client stays on one)
            </dd>
          </template>
          <template v-if="selNet.find((x) => x.exp.rule)">
            <dt class="text-slate-500">Rule</dt>
            <dd class="font-mono text-xs">{{ selNet.find((x) => x.exp.rule)?.exp.rule }}</dd>
          </template>
        </dl>
        <h3 class="mt-4 mb-1 font-medium">Offered by</h3>
        <div v-for="x in selNet" :key="x.node.key" class="mt-1 flex flex-wrap items-center gap-1.5">
          <button type="button" class="hover:underline" @click="select({ kind: 'node', id: x.node.key })">{{ x.node.name }}</button>
          <StateChip :state="roleInfo[x.exp.role]?.state">{{ roleInfo[x.exp.role]?.text ?? x.exp.role }}</StateChip>
          <span v-if="!x.node.self" class="text-xs text-slate-500">{{ x.node.reachable ? (x.node.hops === 1 ? 'direct' : `${x.node.hops} hops`) : 'unreachable' }}</span>
        </div>
        <div class="mt-4 flex flex-wrap gap-2">
          <RouterLink :to="{ name: 'trace', query: { node: session.info?.node, dst: selected.id } }" class="btn-secondary">Trace to it</RouterLink>
          <RouterLink :to="{ name: 'networks', query: { q: selected.id } }" class="btn-secondary">Networks</RouterLink>
        </div>
      </template>

      <!-- a user -->
      <template v-else-if="selUser">
        <h2 class="mb-3 text-base font-semibold">{{ selUser.user }}</h2>
        <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1.5">
          <dt class="text-slate-500">Connected to</dt>
          <dd>{{ selUser.node }}</dd>
          <template v-if="selUser.login && selUser.login !== selUser.user">
            <dt class="text-slate-500">Login</dt>
            <dd>{{ selUser.login }}</dd>
          </template>
          <template v-if="selUser.group">
            <dt class="text-slate-500">Group</dt>
            <dd>{{ selUser.group }}</dd>
          </template>
          <dt class="text-slate-500">Protocol</dt>
          <dd>{{ proto(selUser.proto) }}</dd>
          <dt class="text-slate-500">VPN address</dt>
          <dd class="font-mono text-xs">{{ selUser.addr }}</dd>
          <dt class="text-slate-500">From</dt>
          <dd>
            <span class="font-mono text-xs">{{ selUser.from || '—' }}</span>
            <span v-if="selUser.cc" class="ml-1.5 whitespace-nowrap"><span class="flag">{{ flag(selUser.cc) }}</span> {{ countryName(selUser.cc) }}</span>
          </dd>
          <dt class="text-slate-500">Since</dt>
          <dd>{{ ago(selUser.since) }}</dd>
          <dt class="text-slate-500">Traffic now</dt>
          <dd>↓ {{ brate(selUser.rate_out) }} · ↑ {{ brate(selUser.rate_in) }}</dd>
          <dt class="text-slate-500">This session</dt>
          <dd>↓ {{ bytes(selUser.out) }} · ↑ {{ bytes(selUser.in) }}</dd>
        </dl>
        <h3 class="mt-4 mb-1 font-medium">Traffic history</h3>
        <p v-if="!traffic" class="text-slate-500">Loading…</p>
        <p v-else-if="traffic.error" class="text-slate-500">not available: {{ traffic.error }}</p>
        <template v-else-if="userTraffic">
          <Spark title="Last hour, by minute" :points="userTraffic.down" :also="userTraffic.up" :names="['↓', '↑']" :format="brate" />
          <dl class="mt-2 grid grid-cols-[8rem_1fr] gap-x-3 gap-y-1.5">
            <dt class="text-slate-500">24 hours</dt>
            <dd>↓ {{ bytes(userTraffic.day.out) }} · ↑ {{ bytes(userTraffic.day.in) }}</dd>
            <dt class="text-slate-500">30 days</dt>
            <dd>↓ {{ bytes(userTraffic.month.out) }} · ↑ {{ bytes(userTraffic.month.in) }}</dd>
            <template v-if="userTraffic.nodes.length > 1">
              <template v-for="n in userTraffic.nodes" :key="n.node">
                <dt class="text-slate-500">{{ n.node }}, 30 days</dt>
                <dd>↓ {{ bytes(n.month.out) }} · ↑ {{ bytes(n.month.in) }}</dd>
              </template>
            </template>
          </dl>
          <p v-for="[n, e] in userTraffic.errors" :key="n" class="mt-1 text-xs text-slate-500">{{ n }}: {{ e }}</p>
          <p class="mt-1 text-xs text-slate-500">from every node of the mesh, kept by the node the sessions ran on</p>
        </template>
        <h3 class="mt-4 mb-1 font-medium">May reach</h3>
        <p v-if="!selUser.allow?.length" class="text-slate-500">nothing (no vpnRoutes)</p>
        <div v-else class="flex flex-wrap gap-1.5">
          <button v-for="p in userNets.nets" :key="p" type="button" class="font-mono text-xs hover:underline" @click="select({ kind: 'net', id: p })">{{ p }}</button>
          <span v-for="p in userNets.other" :key="p" class="font-mono text-xs text-slate-500">{{ isDefault(p) ? 'internet' : p }}</span>
        </div>
        <h3 class="mt-4 mb-1 font-medium">Ways</h3>
        <p v-if="!paths" class="text-slate-500">asking {{ selUser.node }}…</p>
        <p v-else-if="paths.error" class="text-slate-500">not available: {{ paths.error }}</p>
        <template v-else-if="paths.data">
          <WayList :ways="paths.data" />
          <h3 class="mt-4 mb-1 font-medium">Traffic by exit</h3>
          <p v-if="paths.data.usage_error" class="text-slate-500">not counted: {{ paths.data.usage_error }}</p>
          <div v-for="e in paths.data.exits" :key="e.node" class="mt-1">
            {{ e.node }}
            <span class="text-xs text-slate-500">{{ e.iface ? ` ${e.iface}` : '' }} · ↓ {{ bytes(e.in) }} · ↑ {{ bytes(e.out) }}</span>
          </div>
          <p class="mt-2 text-xs text-slate-500">counted at {{ paths.data.node }} since the session started</p>
        </template>
        <div class="mt-4 flex flex-wrap gap-2">
          <RouterLink :to="{ name: 'trace', query: { node: selUser.node, client: selUser.login || selUser.user } }" class="btn-secondary">Trace</RouterLink>
          <RouterLink v-if="selUser.node === session.info?.node" :to="{ name: 'session', params: { ip: selUser.addr } }" class="btn-secondary">Session</RouterLink>
          <RouterLink :to="{ name: 'user', params: { name: selUser.user }, query: { tab: 'traffic' } }" class="btn-secondary">User</RouterLink>
        </div>
      </template>

      <p v-else class="text-slate-500">{{ selected.kind === 'user' && !sessions ? 'Loading the users…' : 'It is gone from the mesh.' }}</p>
    </aside>
  </div>
</template>

<style scoped>
.lg {
  display: inline-block;
  width: 18px;
  height: 3px;
  margin-right: 4px;
  vertical-align: middle;
  border-radius: 2px;
}
.lg.dashed {
  height: 0;
  border-top: 2px dashed;
}
</style>

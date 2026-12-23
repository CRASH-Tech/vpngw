<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import SessionRows, { type SessionRow } from '@/components/SessionRows.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import { access, type LiveSessions, type MeshSessions } from '@/api/access'
import { session } from '@/api/session'
import { act } from '@/lib/actions'
import { proto, rate } from '@/lib/format'
import { usePoll, useStream } from '@/lib/live'
import { liveRow, meshRow } from '@/lib/sessions'
import { useTab } from '@/lib/tabs'

// Sessions of this node, live, and of every node of the mesh, with the
// settings each connected with.
const route = useRoute()
const router = useRouter()
const live = useStream<LiveSessions>('/api/sessions/stream', 'sessions')
const tabs = computed(() => [
  { id: 'node', title: 'This node', count: live.data?.totals.count },
  ...(session.info?.mesh ? [{ id: 'mesh', title: 'Mesh', count: mesh.state.data?.sessions.length }] : []),
])
const { active } = useTab(() => tabs.value.map((t) => t.id))
// The mesh is asked only while its tab is open.
let meshLast: MeshSessions | null = null
const mesh = usePoll<MeshSessions | null>(async () => (active.value === 'mesh' ? (meshLast = await access.meshSessions()) : meshLast), 10_000)
watch(active, (t) => t === 'mesh' && void mesh.reload())

// The filters are in the address: ?q= (user, login, address, network),
// ?proto=, ?node= (the mesh).
const filter = (key: string) =>
  computed({
    get: () => String(route.query[key] ?? ''),
    set: (v: string) => void router.replace({ query: { ...route.query, [key]: v || undefined } }),
  })
const q = filter('q')
const protoFilter = filter('proto')
const nodeFilter = filter('node')

const matches = (r: SessionRow) => {
  const text = `${r.user} ${r.login} ${r.addr} ${r.from ?? ''} ${r.view.exit ?? ''} ${r.view.networks.join(' ')}`.toLowerCase()
  return (!q.value || text.includes(q.value.trim().toLowerCase())) && (!protoFilter.value || r.proto === protoFilter.value) && (!nodeFilter.value || r.node === nodeFilter.value)
}
const rows = computed(() => (live.data?.sessions ?? []).map(liveRow).filter(matches))
const meshRows = computed(() => (mesh.state.data?.sessions ?? []).map((s) => meshRow(s, session.info?.site)).filter(matches))
const meshNodes = computed(() => [...new Set((mesh.state.data?.sessions ?? []).map((s) => s.node))].sort())
const meshErrors = computed(() => Object.entries(mesh.state.data?.errors ?? {}))
// DB-IP's licence asks for its name wherever its countries are shown.
const dbip = computed(() => {
  const d = active.value === 'mesh' ? mesh.state.data : live.data
  return d?.geo === 'db-ip' && d.sessions.some((s) => s.cc)
})

const disconnect = (r: SessionRow) =>
  act({ title: `Disconnect ${r.addr}?`, detail: `The ${proto(r.proto)} session of ${r.login}. The client may connect again.`, action: 'Disconnect', danger: true }, () => access.disconnect(r.addr))
</script>

<template>
  <PageHeader title="Sessions">
    <template #chips>
      <StateChip v-if="live.data">{{ live.data.totals.count }} here</StateChip>
      <StateChip v-if="mesh.state.data">{{ mesh.state.data.sessions.length }} in the mesh</StateChip>
      <StateChip v-if="live.data && live.data.totals.count" title="↓ to the clients, ↑ from them">↓{{ rate(live.data.totals.rate_out) }} ↑{{ rate(live.data.totals.rate_in) }}</StateChip>
    </template>
  </PageHeader>
  <TabBar :tabs="tabs" />

  <div class="mb-3 flex flex-wrap gap-2">
    <input v-model.lazy="q" class="input max-w-xs" placeholder="Login, address or network" aria-label="Filter" @keyup.enter="($event.target as HTMLInputElement).blur()" />
    <select v-model="protoFilter" class="input max-w-40" :class="protoFilter ? '' : 'select-empty'" aria-label="Protocol">
      <option value="">All protocols</option>
      <option v-for="p in ['anyconnect', 'openvpn', 'ikev2']" :key="p" :value="p">{{ proto(p) }}</option>
    </select>
    <select v-if="active === 'mesh'" v-model="nodeFilter" class="input max-w-40" :class="nodeFilter ? '' : 'select-empty'" aria-label="Node">
      <option value="">All nodes</option>
      <option v-for="n in meshNodes" :key="n" :value="n">{{ n }}</option>
    </select>
  </div>

  <template v-if="active === 'node'">
    <p v-if="live.error" class="mb-3 text-sm text-amber-700 dark:text-amber-300">{{ live.error }}</p>
    <p v-if="!live.data" class="text-sm text-slate-500">Loading…</p>
    <div v-else class="md:card md:overflow-x-auto">
      <SessionRows :rows="rows" :empty="live.data.sessions.length ? 'None matches.' : 'None.'" @disconnect="disconnect" />
    </div>
  </template>

  <template v-else>
    <p v-if="mesh.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ mesh.state.error }}</p>
    <p v-for="[node, err] in meshErrors" :key="node" class="mb-2 text-sm text-amber-700 dark:text-amber-300">{{ node }}: {{ err }}</p>
    <p v-if="!mesh.state.data" class="text-sm text-slate-500">Loading…</p>
    <div v-else class="md:card md:overflow-x-auto">
      <SessionRows :rows="meshRows" :empty="mesh.state.data.sessions.length ? 'None matches.' : 'None.'" @disconnect="disconnect" />
    </div>
  </template>
  <p v-if="dbip" class="mt-2 text-xs text-slate-500"><a href="https://db-ip.com" target="_blank" rel="noopener" class="hover:underline">IP geolocation by DB-IP</a></p>
</template>

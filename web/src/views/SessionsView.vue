<script setup lang="ts">
import { computed, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import SortTh from '@/components/SortTh.vue'
import { access, type LiveSession, type LiveSessions, type MeshSession, type MeshSessions } from '@/api/access'
import { session } from '@/api/session'
import { act } from '@/lib/actions'
import { ago, bytes, proto, rate, utc, when } from '@/lib/format'
import { countryName, flag } from '@/lib/geo'
import { usePoll, useStream } from '@/lib/live'
import { useSort } from '@/lib/sort'
import { useTab } from '@/lib/tabs'

// Sessions: this node's, live, with what an admin does with them; and the
// sessions of every node of the mesh.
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

// The filters are in the address: ?q= (user, e-mail, login, address), ?proto=.
const q = computed({
  get: () => String(route.query.q ?? ''),
  set: (v) => void router.replace({ query: { ...route.query, q: v || undefined } }),
})
const protoFilter = computed({
  get: () => String(route.query.proto ?? ''),
  set: (v) => void router.replace({ query: { ...route.query, proto: v || undefined } }),
})
const matches = (text: string, p: string) => (!q.value || text.toLowerCase().includes(q.value.trim().toLowerCase())) && (!protoFilter.value || p === protoFilter.value)

const rows = computed(() => (live.data?.sessions ?? []).filter((s) => matches(`${s.user} ${s.email ?? ''} ${s.login} ${s.addr} ${s.from}`, s.proto)))
const totals = computed(() =>
  rows.value.reduce((t, s) => ({ in: t.in + s.in, out: t.out + s.out, rate_in: t.rate_in + s.rate_in, rate_out: t.rate_out + s.rate_out }), { in: 0, out: 0, rate_in: 0, rate_out: 0 }),
)
const sort = useSort(
  () => rows.value,
  { user: (s: LiveSession) => s.user, proto: (s) => s.proto, from: (s) => s.from, addr: (s) => s.addr, since: (s) => (s.since ? Date.parse(s.since) : 0), in: (s) => s.in, out: (s) => s.out, profile: (s) => s.profile },
  'since',
  true,
  ['since', 'in', 'out'],
)

const meshRows = computed(() => (mesh.state.data?.sessions ?? []).filter((s) => matches(`${s.node} ${s.user} ${s.login ?? ''} ${s.addr} ${s.from ?? ''}`, s.proto)))
const meshSort = useSort(
  () => meshRows.value,
  { node: (s: MeshSession) => s.node, user: (s) => s.user, proto: (s) => s.proto, addr: (s) => s.addr, since: (s) => Date.parse(s.since), in: (s) => s.in, out: (s) => s.out },
  'node',
)
// DB-IP's licence asks for its name wherever its countries are shown.
const dbip = (geo: string | undefined, list: { cc?: string }[] | undefined) => geo === 'db-ip' && !!list?.some((s) => s.cc)
const meshErrors = computed(() => Object.entries(mesh.state.data?.errors ?? {}))

const disconnect = (s: LiveSession) =>
  act({ title: `Disconnect ${s.addr}?`, detail: `The ${proto(s.proto)} session of ${s.user}. The client may connect again.`, action: 'Disconnect', danger: true }, () => access.disconnect(s.addr))
const revoke = (s: LiveSession) =>
  act(
    { title: `Disconnect ${s.user} everywhere?`, detail: 'Every session of the user ends and the VPN password is revoked; a new one comes with the next portal sign-in.', action: 'Disconnect user', danger: true },
    () => access.revoke(s.user),
  )
</script>

<template>
  <PageHeader title="Sessions" subtitle="VPN clients connected to this node and to the rest of the mesh">
    <template #chips>
      <StateChip v-if="live.data">{{ live.data.totals.count }} here</StateChip>
      <StateChip v-if="live.data && live.data.totals.count">{{ rate(live.data.totals.rate_in) }} in · {{ rate(live.data.totals.rate_out) }} out</StateChip>
    </template>
  </PageHeader>
  <TabBar :tabs="tabs" />

  <div class="mb-3 flex flex-wrap gap-2">
    <input v-model.lazy="q" class="input max-w-xs" placeholder="User, e-mail, login or address" aria-label="Filter by user or address" @keyup.enter="($event.target as HTMLInputElement).blur()" />
    <select v-model="protoFilter" class="input max-w-40" :class="protoFilter ? '' : 'select-empty'" aria-label="Protocol">
      <option value="">All protocols</option>
      <option v-for="p in ['anyconnect', 'openvpn', 'ikev2']" :key="p" :value="p">{{ proto(p) }}</option>
    </select>
  </div>

  <template v-if="active === 'node'">
    <p v-if="live.error" class="mb-3 text-sm text-amber-700 dark:text-amber-300">{{ live.error }}</p>
    <p v-if="!live.data" class="text-sm text-slate-500">Loading…</p>
    <div v-else class="card overflow-x-auto">
      <table class="data-table">
        <thead>
          <tr>
            <SortTh title="User" col="user" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Protocol" col="proto" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="From" col="from" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Address" col="addr" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Connected" col="since" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Received" col="in" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Sent" col="out" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Profile" col="profile" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in sort.sorted.value" :key="s.addr">
            <td>
              <RouterLink v-if="!s.emergency" :to="{ name: 'user', params: { name: s.user } }" class="font-medium hover:underline">{{ s.user }}</RouterLink>
              <span v-else class="font-medium">{{ s.user }}</span>
              <span v-if="s.emergency" class="chip ml-1 !bg-amber-100 dark:!bg-amber-900/50">emergency</span>
              <p class="text-xs text-slate-500">{{ s.login !== s.user ? s.login : s.email }}</p>
            </td>
            <td>{{ proto(s.proto) }}</td>
            <td class="font-mono text-xs whitespace-nowrap">
              <span v-if="s.cc" class="flag mr-1.5 font-sans text-sm" :title="countryName(s.cc)">{{ flag(s.cc) }}</span>{{ s.from }}
            </td>
            <td class="font-mono text-xs">
              <RouterLink :to="{ name: 'session', params: { ip: s.addr } }" class="hover:underline">{{ s.addr }}</RouterLink>
            </td>
            <td class="whitespace-nowrap">
              <template v-if="s.since">
                <span :title="utc(s.since)">{{ when(s.since) }}</span>
                <p class="text-xs text-slate-500">{{ ago(s.since) }}</p>
              </template>
              <span v-else class="chip !bg-amber-100 dark:!bg-amber-900/50">connecting</span>
            </td>
            <td class="text-right whitespace-nowrap">
              {{ bytes(s.in) }}
              <p class="text-xs text-slate-500">{{ rate(s.rate_in) }}</p>
            </td>
            <td class="text-right whitespace-nowrap">
              {{ bytes(s.out) }}
              <p class="text-xs text-slate-500">{{ rate(s.rate_out) }}</p>
            </td>
            <td>
              <span class="chip !inline-block max-w-36 truncate font-mono" :title="`${s.profile}: ${s.full_tunnel ? 'all traffic' : s.networks.join(', ')}`">{{ s.profile }}</span>
              <p v-if="s.group" class="text-xs text-slate-500">{{ s.group }}</p>
              <p v-if="s.gateway" class="text-xs text-slate-500">via {{ s.gateway }}</p>
              <p v-if="s.routed" class="text-xs text-amber-700 dark:text-amber-300" title="The client's routes are older than its rules or groups: new routes after a reconnect">rules changed since</p>
            </td>
            <td>
              <div class="flex justify-end gap-1.5 whitespace-nowrap">
                <RouterLink :to="{ name: 'session', params: { ip: s.addr } }" class="btn-secondary !px-2 !py-1 !text-xs">Check</RouterLink>
                <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="disconnect(s)">Disconnect</button>
                <button v-if="!s.emergency" type="button" class="btn-danger !px-2 !py-1 !text-xs" @click="revoke(s)">Disconnect user</button>
              </div>
            </td>
          </tr>
          <tr v-if="!rows.length">
            <td colspan="9" class="py-8 text-center text-slate-500">{{ live.data.sessions.length ? 'No session matches the filter.' : 'No VPN clients on this node.' }}</td>
          </tr>
        </tbody>
        <tfoot v-if="rows.length" class="border-t border-slate-200 text-sm dark:border-slate-800">
          <tr>
            <td colspan="5" class="px-3 py-2 text-slate-500">{{ rows.length }} of {{ live.data.sessions.length }}</td>
            <td class="px-3 py-2 text-right whitespace-nowrap">
              {{ bytes(totals.in) }}
              <p class="text-xs text-slate-500">{{ rate(totals.rate_in) }}</p>
            </td>
            <td class="px-3 py-2 text-right whitespace-nowrap">
              {{ bytes(totals.out) }}
              <p class="text-xs text-slate-500">{{ rate(totals.rate_out) }}</p>
            </td>
            <td colspan="2" />
          </tr>
        </tfoot>
      </table>
    </div>
    <p class="mt-2 text-xs text-slate-500">
      Received: from the client · Sent: to the client. Updated every 5 seconds.
      <template v-if="dbip(live.data?.geo, live.data?.sessions)">· <a href="https://db-ip.com" target="_blank" rel="noopener" class="hover:underline">IP geolocation by DB-IP</a></template>
    </p>
  </template>

  <template v-else>
    <p v-if="mesh.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ mesh.state.error }}</p>
    <p v-for="[node, err] in meshErrors" :key="node" class="mb-2 text-sm text-amber-700 dark:text-amber-300">Node {{ node }} did not tell its sessions: {{ err }}</p>
    <p v-if="!mesh.state.data" class="text-sm text-slate-500">Asking the nodes…</p>
    <div v-else class="card overflow-x-auto">
      <table class="data-table">
        <thead>
          <tr>
            <SortTh title="Node" col="node" :sort-key="meshSort.key.value" :desc="meshSort.desc.value" @sort="meshSort.toggle" />
            <SortTh title="User" col="user" :sort-key="meshSort.key.value" :desc="meshSort.desc.value" @sort="meshSort.toggle" />
            <SortTh title="Protocol" col="proto" :sort-key="meshSort.key.value" :desc="meshSort.desc.value" @sort="meshSort.toggle" />
            <th>From</th>
            <SortTh title="Address" col="addr" :sort-key="meshSort.key.value" :desc="meshSort.desc.value" @sort="meshSort.toggle" />
            <SortTh title="Connected" col="since" :sort-key="meshSort.key.value" :desc="meshSort.desc.value" @sort="meshSort.toggle" />
            <SortTh title="Received" col="in" num :sort-key="meshSort.key.value" :desc="meshSort.desc.value" @sort="meshSort.toggle" />
            <SortTh title="Sent" col="out" num :sort-key="meshSort.key.value" :desc="meshSort.desc.value" @sort="meshSort.toggle" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="s in meshSort.sorted.value" :key="`${s.node} ${s.addr}`">
            <td class="font-medium">
              {{ s.node }}
              <span v-if="s.node === session.info?.site" class="chip ml-1">this node</span>
            </td>
            <td>
              {{ s.user }}
              <p v-if="s.login && s.login !== s.user" class="text-xs text-slate-500">{{ s.login }}</p>
            </td>
            <td>{{ proto(s.proto) }}</td>
            <td class="font-mono text-xs whitespace-nowrap">
              <span v-if="s.cc" class="flag mr-1.5 font-sans text-sm" :title="countryName(s.cc)">{{ flag(s.cc) }}</span>{{ s.from }}
            </td>
            <td class="font-mono text-xs">
              <RouterLink v-if="s.node === session.info?.site" :to="{ name: 'session', params: { ip: s.addr } }" class="hover:underline">{{ s.addr }}</RouterLink>
              <template v-else>{{ s.addr }}</template>
            </td>
            <td :title="utc(s.since)">{{ ago(s.since) }}</td>
            <td class="text-right whitespace-nowrap">
              {{ bytes(s.in) }}
              <p class="text-xs text-slate-500">{{ rate(s.rate_in) }}</p>
            </td>
            <td class="text-right whitespace-nowrap">
              {{ bytes(s.out) }}
              <p class="text-xs text-slate-500">{{ rate(s.rate_out) }}</p>
            </td>
          </tr>
          <tr v-if="!meshRows.length">
            <td colspan="8" class="py-8 text-center text-slate-500">{{ mesh.state.data.sessions.length ? 'No session matches the filter.' : 'No VPN clients in the mesh.' }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p class="mt-2 text-xs text-slate-500">
      Asked from every reachable node every 10 seconds; a session is managed in the panel of its node.
      <template v-if="dbip(mesh.state.data?.geo, mesh.state.data?.sessions)">· <a href="https://db-ip.com" target="_blank" rel="noopener" class="hover:underline">IP geolocation by DB-IP</a></template>
    </p>
  </template>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import SortTh from '@/components/SortTh.vue'
import { isDefault, mesh, type MeshNode } from '@/api/mesh'
import { ago, bytes } from '@/lib/format'
import { usePoll } from '@/lib/live'
import { useSort } from '@/lib/sort'

// Nodes: every node of the mesh, this one included, from the records they send.
const nodes = usePoll(() => mesh.nodes(), 10_000)
const list = computed(() => nodes.state.data ?? [])
const up = computed(() => list.value.filter((n) => n.self || n.reachable).length)
const sort = useSort(
  () => list.value,
  {
    name: (n: MeshNode) => `${n.self ? 0 : 1}${n.name}`,
    path: (n) => (n.self ? -1 : n.reachable ? (n.hops ?? 0) : 999),
    addr: (n) => n.addr ?? '',
    sessions: (n) => n.sessions,
    version: (n) => n.version ?? '',
    traffic: (n) => n.rx + n.tx,
  },
  'name',
)
const path = (n: MeshNode) => (n.self ? '' : !n.reachable ? 'unreachable' : n.hops === 1 ? 'direct' : `${n.hops} hops via ${n.via}`)
const nets = (n: MeshNode) => n.exports.filter((e) => !isDefault(e.prefix))
</script>

<template>
  <PageHeader title="Nodes">
    <template #chips>
      <StateChip v-if="nodes.state.data" :state="up === list.length ? 'ok' : 'warn'">{{ up }} / {{ list.length }} up</StateChip>
    </template>
    <template #actions>
      <RouterLink :to="{ name: 'map' }" class="btn-secondary">Map</RouterLink>
      <RouterLink :to="{ name: 'links', hash: '#add' }" class="btn-primary">Add node</RouterLink>
    </template>
  </PageHeader>

  <p v-if="nodes.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ nodes.state.error }}</p>
  <p v-if="!nodes.state.data && !nodes.state.error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="nodes.state.data">
    <div class="card hidden overflow-x-auto md:block">
      <table class="data-table">
        <thead>
          <tr>
            <SortTh title="Node" col="name" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Path" col="path" :sort-key="sort.key.value" :desc="sort.desc.value" hint="The cheapest way from this node" @sort="sort.toggle" />
            <SortTh title="Overlay" col="addr" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <th>Offers</th>
            <SortTh title="Sessions" col="sessions" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Version" col="version" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Traffic" col="traffic" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="n in sort.sorted.value" :key="n.key">
            <td class="whitespace-nowrap" :title="n.iface ? `${n.iface}${n.mtu ? ` · MTU ${n.mtu}` : ''}` : undefined">
              <RouterLink :to="{ name: 'node', params: { name: n.name } }" class="font-medium hover:underline">{{ n.name }}</RouterLink>
              <span v-if="n.self" class="chip ml-1">this node</span>
            </td>
            <td class="whitespace-nowrap" :title="n.reachable && !n.self ? `cost ${n.cost}` : undefined">
              <span v-if="n.self" class="text-slate-500">—</span>
              <StateChip v-else :state="n.reachable ? 'ok' : 'bad'">{{ path(n) }}</StateChip>
            </td>
            <td class="font-mono text-xs">{{ n.addr || '—' }}</td>
            <td>
              <div class="flex max-w-md flex-wrap gap-1">
                <span v-if="n.exit" class="chip !bg-sky-100 dark:!bg-sky-900/50">internet</span>
                <span v-for="e in nets(n)" :key="e.prefix" class="chip font-mono">{{ e.prefix }}</span>
                <span v-if="!n.exports.length" class="text-slate-500">—</span>
              </div>
            </td>
            <td class="text-right">{{ n.sessions || '' }}</td>
            <td class="whitespace-nowrap" :title="!n.self && n.updated ? `record ${ago(n.updated)}` : undefined">{{ n.version || '—' }}</td>
            <td class="text-right font-mono text-xs whitespace-nowrap" title="↓ from it, ↑ to it">
              <template v-if="!n.self">↓{{ bytes(n.rx) }} ↑{{ bytes(n.tx) }}</template>
            </td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="space-y-3 md:hidden">
      <RouterLink v-for="n in sort.sorted.value" :key="n.key" :to="{ name: 'node', params: { name: n.name } }" class="block rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
        <p class="flex flex-wrap items-center gap-1.5 font-medium">
          {{ n.name }}
          <span v-if="n.self" class="chip">this node</span>
          <StateChip v-else :state="n.reachable ? 'ok' : 'bad'">{{ path(n) }}</StateChip>
        </p>
        <dl class="mt-2 grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 gap-y-1">
          <dt class="text-slate-500">Overlay</dt>
          <dd class="font-mono text-xs">{{ n.addr || '—' }}</dd>
          <dt class="text-slate-500">Offers</dt>
          <dd class="flex flex-wrap gap-1">
            <span v-if="n.exit" class="chip !bg-sky-100 dark:!bg-sky-900/50">internet</span>
            <span v-for="e in nets(n)" :key="e.prefix" class="chip font-mono">{{ e.prefix }}</span>
            <span v-if="!n.exports.length" class="text-slate-500">—</span>
          </dd>
          <dt class="text-slate-500">Sessions</dt>
          <dd>{{ n.sessions }}</dd>
          <dt class="text-slate-500">Version</dt>
          <dd>{{ n.version || '—' }}</dd>
        </dl>
      </RouterLink>
    </div>
  </template>
</template>

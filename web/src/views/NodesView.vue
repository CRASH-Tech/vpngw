<script setup lang="ts">
import { computed } from 'vue'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import SortTh from '@/components/SortTh.vue'
import { isDefault, mesh, type MeshNode } from '@/api/mesh'
import { ago, bytes, plural } from '@/lib/format'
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
const nets = (n: MeshNode) => n.exports.filter((e) => !isDefault(e.prefix))
</script>

<template>
  <PageHeader title="Nodes" subtitle="Every node of the mesh, this one included, from the records they send every 30 seconds">
    <template #chips>
      <StateChip v-if="nodes.state.data" :state="up === list.length ? 'ok' : 'warn'">{{ up }} / {{ plural(list.length, 'node') }} up</StateChip>
    </template>
    <template #actions>
      <RouterLink :to="{ name: 'map' }" class="btn-secondary">Map</RouterLink>
      <RouterLink :to="{ name: 'links', hash: '#add' }" class="btn-primary">Add node</RouterLink>
    </template>
  </PageHeader>

  <p v-if="nodes.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ nodes.state.error }}</p>
  <p v-if="!nodes.state.data && !nodes.state.error" class="text-sm text-slate-500">Loading…</p>
  <div v-if="nodes.state.data" class="card overflow-x-auto">
    <table class="data-table">
      <thead>
        <tr>
          <SortTh title="Node" col="name" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="Path" col="path" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="Overlay address" col="addr" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <th>Offers</th>
          <SortTh title="Sessions" col="sessions" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="Version" col="version" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="Traffic with it" col="traffic" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
        </tr>
      </thead>
      <tbody>
        <tr v-for="n in sort.sorted.value" :key="n.key">
          <td>
            <RouterLink :to="{ name: 'node', params: { name: n.name } }" class="font-medium hover:underline">{{ n.name }}</RouterLink>
            <span v-if="n.self" class="chip ml-1">this node</span>
            <p v-if="n.iface" class="font-mono text-xs text-slate-500">{{ n.iface }}{{ n.mtu ? ` · mtu ${n.mtu}` : '' }}</p>
          </td>
          <td class="whitespace-nowrap">
            <span v-if="n.self" class="text-slate-500">—</span>
            <template v-else-if="n.reachable">
              <StateChip state="ok">{{ n.hops === 1 ? 'direct' : `${n.hops} hops` }}</StateChip>
              <p class="text-xs text-slate-500">{{ (n.hops ?? 0) > 1 ? `via ${n.via} · ` : '' }}cost {{ n.cost }}</p>
            </template>
            <template v-else>
              <StateChip state="bad">unreachable</StateChip>
              <p class="text-xs text-slate-500">its traffic is dropped</p>
            </template>
          </td>
          <td class="font-mono text-xs">{{ n.addr || '—' }}</td>
          <td>
            <div class="flex max-w-md flex-wrap gap-1">
              <span v-if="n.exit" class="chip !bg-sky-100 dark:!bg-sky-900/50">internet exit</span>
              <span v-for="e in nets(n)" :key="e.prefix" class="chip font-mono">{{ e.prefix }}</span>
              <span v-if="!n.exports.length" class="text-slate-500">—</span>
            </div>
            <p v-if="!n.self && n.exports.length && !n.allows_us" class="mt-1 text-xs text-amber-700 dark:text-amber-300">not offered to this node</p>
          </td>
          <td class="text-right">{{ n.sessions }}</td>
          <td>
            {{ n.version || '—' }}
            <p v-if="!n.self && n.updated" class="text-xs text-slate-500">record {{ ago(n.updated) }}</p>
          </td>
          <td class="text-right whitespace-nowrap">
            <template v-if="!n.self">
              ↓ {{ bytes(n.rx) }}
              <p class="text-xs text-slate-500">↑ {{ bytes(n.tx) }}</p>
            </template>
          </td>
        </tr>
      </tbody>
    </table>
  </div>
  <p class="mt-2 text-xs text-slate-500">Path: the cheapest way from this node (round-trip time and loss of each link). Traffic: end to end between this node and it.</p>
</template>

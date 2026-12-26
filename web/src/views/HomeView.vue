<script setup lang="ts">
import { computed } from 'vue'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TrafficChart from '@/components/TrafficChart.vue'
import { summary } from '@/api/summary'
import { session } from '@/api/session'
import { access } from '@/api/access'
import { navItems } from '@/lib/nav'
import { plural, rate } from '@/lib/format'
import { usePoll } from '@/lib/live'

// Home: this node at a glance: health, sessions and traffic, the nodes of
// the mesh, pools, what needs a look.
const s = computed(() => summary.data)
const errors = computed(() => s.value?.problems.filter((p) => p.severity === 'error').length ?? 0)
const warnings = computed(() => (s.value?.problems.length ?? 0) - errors.value)
const top = computed(() => [...(s.value?.problems ?? [])].sort((a, b) => (a.severity === b.severity ? 0 : a.severity === 'error' ? -1 : 1)).slice(0, 5))
const pct = (used: number, size: number) => (size ? Math.round((used * 100) / size) : 0)
const traffic = usePoll(() => access.traffic(), 60_000)
const pageOf = (page: string) => navItems.find((i) => i.route === page)
const nodes = computed(() => [...(s.value?.node_list ?? [])].sort((a, b) => Number(!!b.self) - Number(!!a.self) || a.name.localeCompare(b.name)))
</script>

<template>
  <PageHeader :title="session.info?.site || session.info?.node || 'vpngw'">
    <template #chips>
      <StateChip v-if="s" :state="errors ? 'bad' : warnings ? 'warn' : 'ok'">{{ errors ? plural(errors, 'error') : warnings ? plural(warnings, 'warning') : 'healthy' }}</StateChip>
      <StateChip v-if="session.info?.version">{{ session.info.version }}</StateChip>
    </template>
  </PageHeader>

  <p v-if="!s" class="text-sm text-slate-500">Loading…</p>
  <template v-else>
    <div class="grid gap-4 sm:grid-cols-2 xl:grid-cols-4">
      <RouterLink :to="{ name: 'sessions' }" class="card block p-4 hover:border-slate-300 dark:hover:border-slate-700">
        <p class="text-xs font-medium tracking-wider text-slate-500 uppercase">Sessions</p>
        <p class="mt-1 text-2xl font-semibold">{{ s.sessions }}</p>
        <p class="text-xs text-slate-500" title="↓ to the clients, ↑ from them">{{ s.sessions ? `↓${rate(s.rate_out)} ↑${rate(s.rate_in)}` : 'here' }}</p>
      </RouterLink>
      <RouterLink :to="{ name: 'nodes' }" class="card block p-4 hover:border-slate-300 dark:hover:border-slate-700">
        <p class="text-xs font-medium tracking-wider text-slate-500 uppercase">Nodes</p>
        <p class="mt-1 text-2xl font-semibold">
          {{ s.nodes.up }}<span class="text-base font-normal text-slate-500"> / {{ s.nodes.total }} up</span>
        </p>
        <p class="text-xs text-slate-500">in the mesh</p>
      </RouterLink>
      <RouterLink :to="{ name: 'links' }" class="card block p-4 hover:border-slate-300 dark:hover:border-slate-700">
        <p class="text-xs font-medium tracking-wider text-slate-500 uppercase">Links</p>
        <p class="mt-1 text-2xl font-semibold">{{ s.links.up }}<span class="text-base font-normal text-slate-500"> up</span></p>
        <p class="text-xs" :class="s.links.down ? 'text-red-600 dark:text-red-400' : s.links.degraded ? 'text-amber-600 dark:text-amber-400' : 'text-slate-500'">
          {{ s.links.down || s.links.degraded ? [s.links.down ? `${s.links.down} down` : '', s.links.degraded ? `${s.links.degraded} degraded` : ''].filter(Boolean).join(', ') : 'all up' }}
        </p>
      </RouterLink>
      <RouterLink :to="{ name: 'problems' }" class="card block p-4 hover:border-slate-300 dark:hover:border-slate-700">
        <p class="text-xs font-medium tracking-wider text-slate-500 uppercase">Problems</p>
        <p class="mt-1 text-2xl font-semibold" :class="errors ? 'text-red-600 dark:text-red-400' : ''">{{ s.problems.length }}</p>
        <p class="text-xs text-slate-500">{{ plural(errors, 'error') }}, {{ plural(warnings, 'warning') }}</p>
      </RouterLink>
    </div>

    <div class="mt-4 grid items-start gap-4 xl:grid-cols-[2fr_1fr]">
      <div class="space-y-4">
        <TrafficChart v-if="traffic.state.data" title="Traffic, 48 h" :buckets="traffic.state.data.hours" />
        <p v-else-if="traffic.state.error" class="card p-4 text-sm text-red-700 dark:text-red-300">{{ traffic.state.error }}</p>

        <section v-if="top.length" class="card overflow-hidden">
          <div class="flex items-center justify-between p-4 pb-2">
            <h2 class="text-sm font-semibold">Problems</h2>
            <RouterLink :to="{ name: 'problems' }" class="text-xs text-slate-500 hover:underline">All {{ s.problems.length }}</RouterLink>
          </div>
          <ul class="divide-y divide-slate-200 dark:divide-slate-800">
            <li v-for="(p, i) in top" :key="i" class="flex items-start gap-3 px-4 py-2.5">
              <span class="mt-1.5 h-2 w-2 shrink-0 rounded-full" :class="p.severity === 'error' ? 'bg-red-600' : 'bg-amber-500'" />
              <div class="min-w-0 flex-1">
                <p class="text-sm">{{ p.title }}</p>
                <p v-if="p.detail" class="truncate text-xs text-slate-500" :title="p.detail">{{ p.detail }}</p>
              </div>
              <RouterLink v-if="pageOf(p.page)" :to="p.link || { name: p.page }" class="chip shrink-0 hover:underline">{{ pageOf(p.page)?.title }}</RouterLink>
            </li>
          </ul>
        </section>
      </div>

      <div class="space-y-4">
        <section v-if="nodes.length" class="card overflow-hidden">
          <h2 class="p-4 pb-2 text-sm font-semibold">Nodes</h2>
          <ul class="divide-y divide-slate-200 dark:divide-slate-800">
            <li v-for="n in nodes" :key="n.name" class="flex items-center gap-3 px-4 py-2 text-sm">
              <span class="h-2 w-2 shrink-0 rounded-full" :class="n.reachable ? 'bg-emerald-500' : 'bg-red-600'" :title="n.reachable ? 'reachable' : 'unreachable'" />
              <span class="min-w-0 flex-1 truncate">
                <RouterLink :to="{ name: 'node', params: { name: n.name } }" class="hover:underline">{{ n.name }}</RouterLink>
                <span v-if="n.self" class="chip ml-1">this node</span>
              </span>
              <span class="text-xs text-slate-500">{{ n.reachable ? plural(n.sessions, 'session') : 'unreachable' }}</span>
            </li>
          </ul>
        </section>

        <section v-if="s.pools.length" class="card p-4">
          <h2 class="mb-3 text-sm font-semibold">Pools</h2>
          <ul class="space-y-3">
            <li v-for="p in s.pools" :key="p.prefix" class="!bg-transparent text-sm">
              <div class="flex justify-between gap-2">
                <span><span class="font-mono">{{ p.prefix }}</span> <span class="text-slate-500">{{ p.label }}</span></span>
                <span class="text-slate-500">{{ p.used }} / {{ p.size }}</span>
              </div>
              <div class="mt-1 h-1.5 overflow-hidden rounded-full bg-slate-200 dark:bg-slate-800">
                <div class="h-full rounded-full" :class="pct(p.used, p.size) >= 90 ? 'bg-red-600' : 'bg-accent'" :style="{ width: `${Math.max(pct(p.used, p.size), p.used ? 1 : 0)}%` }" />
              </div>
            </li>
          </ul>
        </section>
      </div>
    </div>
  </template>
</template>

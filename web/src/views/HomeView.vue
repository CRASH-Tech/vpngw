<script setup lang="ts">
import { computed } from 'vue'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import { summary } from '@/api/summary'
import { session } from '@/api/session'
import { plural } from '@/lib/format'

// Home: this node at a glance. U1 fills it with sessions and traffic.
const s = computed(() => summary.data)
const errors = computed(() => s.value?.problems.filter((p) => p.severity === 'error').length ?? 0)
const warnings = computed(() => (s.value?.problems.length ?? 0) - errors.value)
const pct = (used: number, size: number) => (size ? Math.round((used * 100) / size) : 0)
</script>

<template>
  <PageHeader :title="session.info?.node ?? 'vpngw'" subtitle="This node and the mesh around it">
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
        <p class="text-xs text-slate-500">VPN clients on this node</p>
      </RouterLink>
      <RouterLink :to="{ name: 'nodes' }" class="card block p-4 hover:border-slate-300 dark:hover:border-slate-700">
        <p class="text-xs font-medium tracking-wider text-slate-500 uppercase">Nodes</p>
        <p class="mt-1 text-2xl font-semibold">
          {{ s.nodes.up }}<span class="text-base font-normal text-slate-500"> / {{ s.nodes.total }} up</span>
        </p>
        <p class="text-xs text-slate-500">in the mesh, this one included</p>
      </RouterLink>
      <RouterLink :to="{ name: 'links' }" class="card block p-4 hover:border-slate-300 dark:hover:border-slate-700">
        <p class="text-xs font-medium tracking-wider text-slate-500 uppercase">Links</p>
        <p class="mt-1 text-2xl font-semibold">{{ s.links.up }}<span class="text-base font-normal text-slate-500"> up</span></p>
        <p class="text-xs" :class="s.links.down ? 'text-red-600 dark:text-red-400' : s.links.degraded ? 'text-amber-600 dark:text-amber-400' : 'text-slate-500'">
          {{ s.links.down || s.links.degraded ? `${s.links.down} down, ${s.links.degraded} degraded` : 'all up' }}
        </p>
      </RouterLink>
      <RouterLink :to="{ name: 'problems' }" class="card block p-4 hover:border-slate-300 dark:hover:border-slate-700">
        <p class="text-xs font-medium tracking-wider text-slate-500 uppercase">Problems</p>
        <p class="mt-1 text-2xl font-semibold" :class="errors ? 'text-red-600 dark:text-red-400' : ''">{{ s.problems.length }}</p>
        <p class="text-xs text-slate-500">{{ plural(errors, 'error') }}, {{ plural(warnings, 'warning') }}</p>
      </RouterLink>
    </div>

    <section v-if="s.pools.length" class="card mt-4 p-4">
      <h2 class="mb-3 text-sm font-semibold">Address pools</h2>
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
  </template>
</template>

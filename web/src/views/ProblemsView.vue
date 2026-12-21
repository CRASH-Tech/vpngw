<script setup lang="ts">
import { computed } from 'vue'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import { summary } from '@/api/summary'
import { navItems } from '@/lib/nav'
import { useTab } from '@/lib/tabs'

// Problems: everything an operator should look at, from every page.
const all = computed(() => summary.data?.problems ?? [])
const errors = computed(() => all.value.filter((p) => p.severity === 'error'))
const warnings = computed(() => all.value.filter((p) => p.severity !== 'error'))
const tabs = computed(() => [
  { id: 'all', title: 'All', count: all.value.length },
  { id: 'errors', title: 'Errors', count: errors.value.length },
  { id: 'warnings', title: 'Warnings', count: warnings.value.length },
])
const { active } = useTab(() => tabs.value.map((t) => t.id))
const shown = computed(() => (active.value === 'errors' ? errors.value : active.value === 'warnings' ? warnings.value : all.value))
const pageOf = (page: string) => navItems.find((i) => i.route === page)
</script>

<template>
  <PageHeader title="Problems" subtitle="What needs a look on this node and its links">
    <template #chips>
      <StateChip v-if="summary.data" :state="errors.length ? 'bad' : warnings.length ? 'warn' : 'ok'">{{ all.length ? `${all.length} open` : 'none' }}</StateChip>
    </template>
  </PageHeader>
  <TabBar :tabs="tabs" />
  <p v-if="!summary.data" class="text-sm text-slate-500">Loading…</p>
  <div v-else-if="!shown.length" class="card p-8 text-center text-sm text-slate-500">Nothing to look at.</div>
  <ul v-else class="card divide-y divide-slate-200 overflow-hidden dark:divide-slate-800">
    <li v-for="(p, i) in shown" :key="i" class="flex items-start gap-3 px-4 py-3">
      <span class="mt-1.5 h-2 w-2 shrink-0 rounded-full" :class="p.severity === 'error' ? 'bg-red-600' : 'bg-amber-500'" />
      <div class="min-w-0 flex-1">
        <p class="text-sm font-medium">{{ p.title }}</p>
        <p v-if="p.detail" class="text-sm wrap-anywhere text-slate-500">{{ p.detail }}</p>
      </div>
      <RouterLink v-if="pageOf(p.page)" :to="{ name: p.page }" class="chip shrink-0 hover:underline">{{ pageOf(p.page)?.title }}</RouterLink>
    </li>
  </ul>
</template>

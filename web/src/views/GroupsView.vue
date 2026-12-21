<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import SortTh from '@/components/SortTh.vue'
import { access, type GroupBrief } from '@/api/access'
import { ago, plural, utc } from '@/lib/format'
import { usePoll } from '@/lib/live'
import { useSort } from '@/lib/sort'

// Groups: the IdP groups with VPN settings this node knows from its users'
// claims (every site may have its own IdP, so they are this node's own).
const route = useRoute()
const router = useRouter()
const groups = usePoll(() => access.groups(), 30_000)
const q = computed({
  get: () => String(route.query.q ?? ''),
  set: (v) => void router.replace({ query: { ...route.query, q: v || undefined } }),
})
const rows = computed(() => {
  const s = q.value.trim().toLowerCase()
  return (groups.state.data ?? []).filter((g) => !s || `${g.name} ${g.pool ?? ''} ${g.gateway ?? ''}`.toLowerCase().includes(s))
})
const sort = useSort(
  () => rows.value,
  { name: (g: GroupBrief) => g.name.toLowerCase(), members: (g) => g.members, sessions: (g) => g.sessions, problems: (g) => g.problems },
  'name',
  false,
  ['members', 'sessions', 'problems'],
)
const withProblems = computed(() => rows.value.filter((g) => g.problems).length)
</script>

<template>
  <PageHeader title="Groups" subtitle="The IdP groups with VPN settings, as this node knows them from its users' claims">
    <template #chips>
      <StateChip v-if="groups.state.data">{{ plural(groups.state.data.length, 'group') }}</StateChip>
      <StateChip v-if="withProblems" state="warn">{{ withProblems }} with problems</StateChip>
    </template>
  </PageHeader>

  <input v-model.lazy="q" class="input mb-3 max-w-xs" placeholder="Group, pool or gateway" aria-label="Find groups" @keyup.enter="($event.target as HTMLInputElement).blur()" />
  <p v-if="groups.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ groups.state.error }}</p>
  <p v-if="!groups.state.data" class="text-sm text-slate-500">Loading…</p>
  <div v-else class="card overflow-x-auto">
    <table class="data-table">
      <thead>
        <tr>
          <SortTh title="Group" col="name" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <th>Networks</th>
          <th>Pool</th>
          <th>Gateway</th>
          <SortTh title="Members" col="members" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="Sessions" col="sessions" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="Problems" col="problems" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <th>Settings from</th>
        </tr>
      </thead>
      <tbody>
        <tr v-for="g in sort.sorted.value" :key="g.name">
          <td>
            <RouterLink :to="{ name: 'group', params: { name: g.name } }" class="font-medium hover:underline">{{ g.name }}</RouterLink>
            <p v-if="g.error" class="max-w-64 text-xs text-red-700 dark:text-red-300">{{ g.error }}</p>
          </td>
          <td>{{ g.networks || '—' }}</td>
          <td class="font-mono text-xs">{{ g.pool ?? '' }}<span v-if="!g.pool" class="font-sans text-slate-500">site pools</span></td>
          <td class="font-mono text-xs">{{ g.gateway ?? '' }}</td>
          <td class="text-right" :title="`${g.active} with a VPN password`">{{ g.members }}</td>
          <td class="text-right">{{ g.sessions || '' }}</td>
          <td class="text-right"><StateChip v-if="g.problems" state="warn">{{ g.problems }}</StateChip></td>
          <td class="text-xs">
            {{ g.from }}
            <span v-if="g.from_at" class="text-slate-500" :title="utc(g.from_at)">· {{ ago(g.from_at) }}</span>
          </td>
        </tr>
        <tr v-if="!rows.length">
          <td colspan="8" class="py-8 text-center text-slate-500">{{ groups.state.data.length ? 'No group matches.' : 'No user of this node has a group with VPN settings.' }}</td>
        </tr>
      </tbody>
    </table>
  </div>
  <p class="mt-2 text-xs text-slate-500">A group's settings come from the newest claims of one of its members (one with a VPN password first), as of their last sign-in or check.</p>
</template>

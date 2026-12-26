<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import SortTh from '@/components/SortTh.vue'
import Icon from '@/components/Icon.vue'
import { access, type User } from '@/api/access'
import { act } from '@/lib/actions'
import { ago, bytes, utc } from '@/lib/format'
import { usePoll } from '@/lib/live'
import { useSort } from '@/lib/sort'

// Users: everyone who signed in to the portal, with their VPN groups, the
// identity provider's checks, sessions and traffic. Disconnecting is on a
// user's page.
const route = useRoute()
const router = useRouter()
const users = usePoll(() => access.users(), 30_000)
const q = computed({
  get: () => String(route.query.q ?? ''),
  set: (v) => void router.replace({ query: { ...route.query, q: v || undefined } }),
})
const rows = computed(() => {
  const s = q.value.trim().toLowerCase()
  return (users.state.data?.users ?? []).filter((u) => !s || `${u.name} ${u.email ?? ''} ${u.full_name ?? ''} ${u.groups.join(' ')}`.toLowerCase().includes(s))
})
const sort = useSort(
  () => rows.value,
  {
    name: (u: User) => u.name,
    status: (u) => u.status,
    check: (u) => (u.last_check_ok ? Date.parse(u.last_check_ok) : undefined),
    sessions: (u) => u.sessions,
    day: (u) => u.day[0] + u.day[1],
    month: (u) => u.month[0] + u.month[1],
  },
  'name',
  false,
  ['check', 'sessions', 'day', 'month'],
)
const failing = computed(() => rows.value.filter((u) => u.idp_fail_since).length)
const blocked = computed(() => rows.value.filter((u) => u.blocked_until).length)
const online = computed(() => rows.value.filter((u) => u.sessions > 0).length)

const statusText = (u: User) => (u.status === 'none' ? 'no password' : u.status === 'active' ? '' : u.status)
// ↓ to the user, ↑ from them (x: received, sent by the gateway).
const traffic = (x: [number, number]) => (x[0] + x[1] ? `↓${bytes(x[1])} ↑${bytes(x[0])}` : '—')
const revalidate = () => act(null, () => access.revalidate())
</script>

<template>
  <PageHeader title="Users">
    <template #chips>
      <StateChip v-if="users.state.data">{{ users.state.data.users.length }}</StateChip>
      <StateChip v-if="users.state.data" :state="online ? 'ok' : ''">{{ online }} online</StateChip>
      <StateChip v-if="failing" state="warn">{{ failing }} IdP failing</StateChip>
      <StateChip v-if="blocked" state="bad">{{ blocked }} blocked</StateChip>
    </template>
    <template #actions>
      <button type="button" class="btn-secondary" title="Ask the identity provider about every user now" @click="revalidate"><Icon name="refresh" class="!h-4 !w-4" />Check IdP</button>
    </template>
  </PageHeader>

  <input v-model.lazy="q" class="input mb-3 max-w-xs" placeholder="Name, e-mail or group" aria-label="Find users" @keyup.enter="($event.target as HTMLInputElement).blur()" />
  <p v-if="users.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ users.state.error }}</p>
  <p v-if="!users.state.data" class="text-sm text-slate-500">Loading…</p>
  <template v-else>
    <div class="card hidden overflow-x-auto md:block">
      <table class="data-table">
        <thead>
          <tr>
            <SortTh title="User" col="name" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <th>Groups</th>
            <SortTh title="Online" col="sessions" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="Checked" col="check" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="24h" col="day" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
            <SortTh title="30d" col="month" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          </tr>
        </thead>
        <tbody>
          <tr v-for="u in sort.sorted.value" :key="u.name">
            <td>
              <RouterLink :to="{ name: 'user', params: { name: u.name } }" class="font-medium hover:underline">{{ u.name }}</RouterLink>
              <span v-if="u.admin" class="chip ml-1">admin</span>
              <StateChip v-if="u.permanent" state="warn" class="ml-1" title="The password never ends and is not checked with the IdP">permanent</StateChip>
              <StateChip v-if="statusText(u)" :state="u.status === 'revoked' ? 'bad' : 'warn'" class="ml-1">{{ statusText(u) }}</StateChip>
              <StateChip v-if="u.blocked_until" state="bad" class="ml-1" :title="`VPN sign-in blocked until ${utc(u.blocked_until)} after wrong passwords`">blocked</StateChip>
              <p class="text-xs text-slate-500">{{ u.email }}</p>
            </td>
            <td>
              <span class="flex flex-wrap gap-1">
                <span v-for="g in u.groups" :key="g" class="chip">{{ g }}</span>
                <span v-if="!u.groups.length" class="text-slate-500">—</span>
              </span>
            </td>
            <td class="text-right">
              <span v-if="u.sessions" class="inline-flex items-center gap-1.5"><span class="h-2 w-2 rounded-full bg-emerald-500" aria-hidden="true" />{{ u.sessions }}</span>
              <span v-else class="text-slate-500">—</span>
            </td>
            <td :title="u.last_check_error || utc(u.last_check_ok)">
              <span v-if="u.idp_fail_since" class="text-amber-700 dark:text-amber-300">failing {{ ago(u.idp_fail_since) }}</span>
              <template v-else>{{ ago(u.last_check_ok) || 'never' }}</template>
            </td>
            <td class="text-right font-mono text-xs whitespace-nowrap" title="↓ to the user, ↑ from them">{{ traffic(u.day) }}</td>
            <td class="text-right font-mono text-xs whitespace-nowrap" title="↓ to the user, ↑ from them">{{ traffic(u.month) }}</td>
          </tr>
          <tr v-if="!rows.length">
            <td colspan="6" class="py-8 text-center text-slate-500">{{ users.state.data.users.length ? 'Nobody matches.' : 'Nobody yet.' }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="space-y-3 md:hidden">
      <RouterLink v-for="u in sort.sorted.value" :key="u.name" :to="{ name: 'user', params: { name: u.name } }" class="block rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
        <p class="flex items-center gap-1.5 font-medium">
          <span v-if="u.sessions" class="h-2 w-2 rounded-full bg-emerald-500" aria-label="online" />{{ u.name }}
          <StateChip v-if="statusText(u)" :state="u.status === 'revoked' ? 'bad' : 'warn'">{{ statusText(u) }}</StateChip>
          <StateChip v-if="u.permanent" state="warn">permanent</StateChip>
          <StateChip v-if="u.blocked_until" state="bad">blocked</StateChip>
        </p>
        <p class="text-xs text-slate-500">{{ u.email }}</p>
        <dl class="mt-2 grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 gap-y-1">
          <dt class="text-slate-500">Groups</dt>
          <dd>{{ u.groups.join(', ') || '—' }}</dd>
          <dt class="text-slate-500">Checked</dt>
          <dd :class="u.idp_fail_since ? 'text-amber-700 dark:text-amber-300' : ''">{{ u.idp_fail_since ? `failing ${ago(u.idp_fail_since)}` : ago(u.last_check_ok) || 'never' }}</dd>
          <dt class="text-slate-500">30d</dt>
          <dd class="font-mono text-xs">{{ traffic(u.month) }}</dd>
        </dl>
      </RouterLink>
      <p v-if="!rows.length" class="text-sm text-slate-500">{{ users.state.data.users.length ? 'Nobody matches.' : 'Nobody yet.' }}</p>
    </div>
  </template>
</template>

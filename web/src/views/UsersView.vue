<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import SortTh from '@/components/SortTh.vue'
import Icon from '@/components/Icon.vue'
import { access, type User } from '@/api/access'
import { act } from '@/lib/actions'
import { ago, bytes, plural, utc } from '@/lib/format'
import { usePoll } from '@/lib/live'
import { useSort } from '@/lib/sort'

// Users: everyone who signed in to the portal, with their VPN groups, the
// identity provider's checks, sessions and traffic.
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
const online = computed(() => rows.value.filter((u) => u.sessions > 0).length)

const statusChip = (u: User) => (u.status === 'active' ? 'ok' : u.status === 'revoked' ? 'bad' : '')
const statusText = (u: User) => (u.status === 'active' ? 'active' : u.status === 'revoked' ? 'revoked' : 'no password')

const revalidate = () => act(null, () => access.revalidate())
const revoke = async (u: User) => {
  const ok = await act(
    { title: `Disconnect ${u.name} everywhere?`, detail: 'Every session of the user ends and the VPN password is revoked; a new one comes with the next portal sign-in.', action: 'Disconnect user', danger: true },
    () => access.revoke(u.name),
  )
  if (ok) void users.reload()
}
</script>

<template>
  <PageHeader title="Users" subtitle="Everyone who signed in to the portal of this node">
    <template #chips>
      <StateChip v-if="users.state.data">{{ plural(users.state.data.users.length, 'user') }}</StateChip>
      <StateChip v-if="users.state.data" :state="online ? 'ok' : ''">{{ online }} online</StateChip>
      <StateChip v-if="failing" state="warn">{{ failing }} failing IdP checks</StateChip>
    </template>
    <template #actions>
      <button type="button" class="btn-secondary" title="Ask the identity provider about every session now instead of waiting for the next check" @click="revalidate">
        <Icon name="refresh" class="!h-4 !w-4" />Check all with the IdP
      </button>
    </template>
  </PageHeader>

  <input v-model.lazy="q" class="input mb-3 max-w-xs" placeholder="Name, e-mail or group" aria-label="Find users" @keyup.enter="($event.target as HTMLInputElement).blur()" />
  <p v-if="users.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ users.state.error }}</p>
  <p v-if="!users.state.data" class="text-sm text-slate-500">Loading…</p>
  <div v-else class="card overflow-x-auto">
    <table class="data-table">
      <thead>
        <tr>
          <SortTh title="User" col="name" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="Status" col="status" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <th>VPN groups</th>
          <SortTh title="IdP check" col="check" :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="Sessions" col="sessions" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="24 hours" col="day" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <SortTh title="30 days" col="month" num :sort-key="sort.key.value" :desc="sort.desc.value" @sort="sort.toggle" />
          <th />
        </tr>
      </thead>
      <tbody>
        <tr v-for="u in sort.sorted.value" :key="u.name">
          <td>
            <RouterLink :to="{ name: 'user', params: { name: u.name } }" class="font-medium hover:underline">{{ u.name }}</RouterLink>
            <span v-if="u.admin" class="chip ml-1">admin</span>
            <p class="text-xs text-slate-500">{{ u.email }}</p>
          </td>
          <td>
            <StateChip :state="statusChip(u)">{{ statusText(u) }}</StateChip>
            <p v-if="u.idp_fail_since" class="mt-1 text-xs text-amber-700 dark:text-amber-300" :title="utc(u.idp_fail_since)">IdP failing {{ ago(u.idp_fail_since) }}</p>
          </td>
          <td>
            <span class="flex flex-wrap gap-1">
              <span v-for="g in u.groups" :key="g" class="chip">{{ g }}</span>
              <span v-if="!u.groups.length" class="text-slate-500">none</span>
            </span>
          </td>
          <td>
            <span :title="utc(u.last_check_ok)">{{ ago(u.last_check_ok) || 'never' }}</span>
            <p v-if="u.last_check_error" class="max-w-64 text-xs wrap-anywhere text-slate-500">{{ u.last_check_error }}</p>
          </td>
          <td class="text-right">{{ u.sessions || '' }}</td>
          <td class="text-right whitespace-nowrap" :title="`received ${bytes(u.day[0])}, sent ${bytes(u.day[1])}`">{{ bytes(u.day[0]) }} / {{ bytes(u.day[1]) }}</td>
          <td class="text-right whitespace-nowrap" :title="`received ${bytes(u.month[0])}, sent ${bytes(u.month[1])}`">{{ bytes(u.month[0]) }} / {{ bytes(u.month[1]) }}</td>
          <td class="text-right">
            <button v-if="u.status === 'active'" type="button" class="btn-danger !px-2 !py-1 !text-xs whitespace-nowrap" @click="revoke(u)">Disconnect user</button>
          </td>
        </tr>
        <tr v-if="!rows.length">
          <td colspan="8" class="py-8 text-center text-slate-500">{{ users.state.data.users.length ? 'Nobody matches.' : 'Nobody has signed in yet.' }}</td>
        </tr>
      </tbody>
    </table>
  </div>
  <p class="mt-2 text-xs text-slate-500">Traffic: received / sent.</p>
</template>

<script setup lang="ts">
import { computed } from 'vue'
import Icon from './Icon.vue'
import { ago, bytes, proto, utc } from '@/lib/format'
import { countryName, flag } from '@/lib/geo'
import { routing, type LoginView } from '@/lib/rules'
import { useSort } from '@/lib/sort'

// VPN sessions with the settings they connected with: one row each (a card
// on a phone) with the login, where from, the address, the exit, what goes
// via the VPN and what direct, the VPN DNS and how long and how much.
export interface SessionRow {
  key: string
  user: string
  emergency?: boolean // the local administrator: no user page
  login: string
  proto: string
  node?: string // shown with the protocol (the mesh)
  here: boolean // on this node: the address opens the session, it can be disconnected
  addr: string
  from?: string
  cc?: string
  view: LoginView // routing and the exit
  reconnect?: boolean // its routes are older than its rules or groups
  since?: string // none while connecting
  in: number // from the client
  out: number
}
const props = defineProps<{ rows: SessionRow[]; empty: string }>()
const emit = defineEmits<{ disconnect: [row: SessionRow] }>()

const sort = useSort(
  () => props.rows,
  {
    login: (r: SessionRow) => r.login,
    from: (r) => r.from,
    addr: (r) => r.addr,
    exit: (r) => r.view.exit,
    since: (r) => (r.since ? Date.parse(r.since) : 0),
    traffic: (r) => r.in + r.out,
  },
  'since',
  true,
  ['since', 'traffic'],
)
const heads = [
  { title: 'Login', col: 'login' },
  { title: 'From', col: 'from' },
  { title: 'Address', col: 'addr' },
  { title: 'Exit', col: 'exit' },
  { title: 'Via VPN' },
  { title: 'Direct' },
  { title: 'VPN DNS' },
  { title: 'Connected', col: 'since' },
]
const ariaSort = (col: string) => (sort.key.value === col ? (sort.desc.value ? 'descending' : 'ascending') : 'none')
const shown = computed(() => sort.sorted.value.map((r) => ({ r, ...routing(r.view) })))
const cell = 'grid grid-cols-[5.5rem_minmax(0,1fr)] items-start gap-x-3 md:block md:px-3 md:py-2.5'
const label = 'text-slate-500 md:hidden'
</script>

<template>
  <div class="text-sm max-md:space-y-3 md:grid md:grid-cols-[auto_auto_auto_auto_minmax(0,1fr)_minmax(0,1fr)_auto_auto_auto]">
    <div class="hidden border-b border-slate-200 font-medium text-slate-500 md:col-span-full md:grid md:grid-cols-subgrid dark:border-slate-800" role="row">
      <template v-for="h in heads" :key="h.title">
        <button v-if="h.col" type="button" class="inline-flex items-center gap-1 px-3 py-2 text-left hover:text-slate-900 dark:hover:text-white" :aria-sort="ariaSort(h.col)" @click="sort.toggle(h.col)">
          {{ h.title }}<span class="w-2 text-[10px]" aria-hidden="true">{{ sort.key.value === h.col ? (sort.desc.value ? '▼' : '▲') : '' }}</span>
        </button>
        <span v-else class="px-3 py-2">{{ h.title }}</span>
      </template>
      <span />
    </div>

    <div
      v-for="({ r, via, direct, rest, dns }, i) in shown"
      :key="r.key"
      :class="[
        'max-md:space-y-1.5 max-md:rounded-lg max-md:border max-md:border-slate-200 max-md:p-3 md:col-span-full md:grid md:grid-cols-subgrid md:border-b md:border-slate-200 dark:border-slate-800',
        i % 2 ? 'md:bg-[var(--color-row-even)] dark:md:bg-[var(--color-row-even-dark)]' : '',
      ]"
    >
      <div class="md:px-3 md:py-2.5">
        <RouterLink v-if="!r.emergency" :to="{ name: 'user', params: { name: r.user } }" class="font-mono text-xs font-medium whitespace-nowrap hover:underline max-md:text-sm">{{ r.login }}</RouterLink>
        <span v-else class="font-mono text-xs font-medium whitespace-nowrap max-md:text-sm">{{ r.login }} <span class="chip !bg-amber-100 dark:!bg-amber-900/50">emergency</span></span>
        <p class="text-xs whitespace-nowrap text-slate-500">{{ proto(r.proto) }}<template v-if="r.node"> · {{ r.node }}</template></p>
      </div>
      <div :class="cell">
        <span :class="label">From</span>
        <span class="font-mono text-xs whitespace-nowrap"><span v-if="r.cc" class="flag mr-1.5 font-sans text-sm" :title="countryName(r.cc)">{{ flag(r.cc) }}</span>{{ r.from || '—' }}</span>
      </div>
      <div :class="cell">
        <span :class="label">Address</span>
        <RouterLink v-if="r.here" :to="{ name: 'session', params: { ip: r.addr } }" class="font-mono text-xs hover:underline">{{ r.addr }}</RouterLink>
        <span v-else class="font-mono text-xs">{{ r.addr }}</span>
      </div>
      <div :class="cell">
        <span :class="label">Exit</span>
        <span class="whitespace-nowrap"><span v-if="r.view.exit_cc" class="flag mr-1.5" :title="countryName(r.view.exit_cc)">{{ flag(r.view.exit_cc) }}</span>{{ r.view.exit || '—' }}</span>
      </div>
      <div :class="cell">
        <span :class="label">Via VPN</span>
        <span class="flex flex-wrap items-center gap-1">
          <span v-for="v in via" :key="v" class="chip font-mono">{{ v }}</span>
          <span v-if="!via.length" class="text-slate-500">—</span>
          <span v-if="r.reconnect" class="chip !bg-amber-100 dark:!bg-amber-900/50" title="The client's routes are older than its rules or groups: a reconnect takes the new ones">reconnect</span>
        </span>
      </div>
      <div :class="cell">
        <span :class="label">Direct</span>
        <span class="flex flex-wrap items-center gap-1">
          <span v-for="v in direct" :key="v" class="chip font-mono">{{ v }}</span>
          <span v-if="rest" class="text-slate-500">rest</span>
          <span v-else-if="!direct.length" class="text-slate-500">—</span>
        </span>
      </div>
      <div :class="cell">
        <span :class="label">VPN DNS</span>
        <span>{{ dns ? 'Yes' : 'No' }}</span>
      </div>
      <div :class="cell">
        <span :class="label">Connected</span>
        <span class="whitespace-nowrap">
          <span v-if="r.since" :title="utc(r.since)">{{ ago(r.since) }}</span>
          <span v-else class="chip !bg-amber-100 dark:!bg-amber-900/50">connecting</span>
          <span class="block font-mono text-xs text-slate-500" title="↓ to the client, ↑ from it">↓{{ bytes(r.out) }} ↑{{ bytes(r.in) }}</span>
        </span>
      </div>
      <div class="flex items-start justify-end md:px-3 md:py-2.5">
        <button v-if="r.here" type="button" class="btn-secondary !p-1" :aria-label="`Disconnect ${r.addr}`" title="Disconnect" @click="emit('disconnect', r)"><Icon name="close" class="!h-4 !w-4" /></button>
      </div>
    </div>

    <p v-if="!rows.length" class="py-8 text-center text-slate-500 md:col-span-full">{{ empty }}</p>
  </div>
</template>

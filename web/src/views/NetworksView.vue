<script setup lang="ts">
import { computed } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import { backupInUse, mesh, offerInfo, type Network, type Offer } from '@/api/mesh'
import { session } from '@/api/session'
import { plural } from '@/lib/format'
import { contains, parsePrefix } from '@/lib/meshmap'
import { usePoll } from '@/lib/live'
import { useTab } from '@/lib/tabs'
import { chainText, seenState, seenText } from '@/lib/nat'

// Networks: every network of the mesh, who offers it and what it is for this
// node, with which address this node's sources arrive there; the exit order
// of each; the groups' internet exits (vpnGateway).
const route = useRoute()
const router = useRouter()
// ?nat=1: every node says how it delivers this node's sources.
const nets = usePoll(() => mesh.networks(true), 15_000)
const d = computed(() => nets.state.data)
const tabs = computed(() => [
  { id: 'networks', title: 'Networks', count: d.value?.networks.length },
  { id: 'exits', title: 'Exits', count: d.value?.networks.filter((n) => n.exit).length },
  { id: 'gateways', title: 'Group exits', count: d.value?.gateways.length || undefined },
])
const { active } = useTab(() => tabs.value.map((t) => t.id))

// ?q= a prefix or an address: the networks holding it, or matching the text.
const q = computed({
  get: () => String(route.query.q ?? ''),
  set: (v) => void router.replace({ query: { ...route.query, q: v || undefined } }),
})
const matches = (n: Network) => {
  const s = q.value.trim()
  if (!s) return true
  if (parsePrefix(s)) return contains(n.prefix, s) || contains(s, n.prefix)
  return `${n.prefix} ${n.offers.map((o) => o.node).join(' ')}`.toLowerCase().includes(s.toLowerCase())
}
const rows = computed(() => (d.value?.networks ?? []).filter(matches))
const exitRows = computed(() => rows.value.filter((n) => n.exit))

const stateInfo: Record<Network['state'], { state: 'ok' | 'warn' | 'bad' | ''; text: string }> = {
  here: { state: 'ok', text: 'offered here' },
  used: { state: 'ok', text: 'reachable' },
  backup: { state: 'warn', text: 'backups only' },
  down: { state: 'bad', text: 'down' },
  unused: { state: '', text: 'not used here' },
}
const stateText = (n: Network) => stateInfo[n.state].text + (backupInUse(n.offers) ? ' · backup' : '')
const oursInfo: Record<string, { cls: string; text: string; title: string }> = {
  routed: { cls: '!bg-emerald-100 dark:!bg-emerald-900/50', text: 'routed', title: "This node's sources keep their addresses there" },
  partly: { cls: '!bg-amber-100 dark:!bg-amber-900/50', text: 'partly routed', title: "Some of this node's sources keep their addresses there" },
  nat: { cls: '', text: 'NAT', title: "This node's sources arrive as that node's address" },
}
const oursTitle = (o: Offer) => (o.ours ? `${oursInfo[o.ours]?.title}${o.routed.length ? `; kept: ${o.routed.join(', ')}` : ''}` : '')
// the way of one source, for its tooltip
const seenTitle = (x: Offer['seen'][number]) => [chainText(x), ...x.chain.map((c) => `${c.node}: ${c.why}`)].join('\n')
const traceTo = (n: Network) => ({ name: 'trace', query: { node: session.info?.site, dst: n.prefix === '0.0.0.0/0' ? '1.1.1.1' : n.prefix } })
const natErrors = computed(() => (d.value?.nat ?? []).filter((n) => n.error))
const lanRoutes = computed(() => (d.value?.nat ?? []).filter((n) => !n.error && n.lan.length))
const reach = (o: Offer) => (o.self ? '' : !o.reachable ? 'unreachable' : o.hops === 1 ? 'direct' : `${o.hops} hops`)
</script>

<template>
  <PageHeader title="Networks">
    <template #chips>
      <StateChip v-if="d">{{ plural(d.networks.length, 'network') }}</StateChip>
      <StateChip v-if="d?.sources.length" title="This node's VPN pools and routed hosts">sources {{ d.sources.join(', ') }}</StateChip>
    </template>
    <template #actions>
      <RouterLink :to="{ name: 'trace' }" class="btn-secondary">Trace</RouterLink>
    </template>
  </PageHeader>
  <TabBar :tabs="tabs" />

  <p v-if="nets.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ nets.state.error }}</p>
  <p v-if="!d && !nets.state.error" class="text-sm text-slate-500">Loading…</p>

  <template v-if="d && active !== 'gateways'">
    <input v-model.lazy="q" class="input mb-3 max-w-xs" placeholder="Address, network or node" aria-label="Filter networks" @keyup.enter="($event.target as HTMLInputElement).blur()" />
  </template>

  <template v-if="d && active === 'networks'">
    <div class="card hidden overflow-x-auto md:block">
      <table class="data-table">
        <thead>
          <tr>
            <th>Network</th>
            <th title="What it is for this node">Here</th>
            <th title="Under each: the address the network sees for this node's sources">Offered by</th>
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="n in rows" :key="n.prefix">
            <td class="align-top font-mono text-xs whitespace-nowrap" :title="n.internet ? n.prefix : undefined">{{ n.internet ? 'internet' : n.prefix }}</td>
            <td class="align-top whitespace-nowrap">
              <StateChip class="flex-nowrap" :state="stateInfo[n.state].state" :title="n.local && !n.here ? 'Also on this node\'s own routes' : undefined">{{ stateText(n) }}{{ n.local && !n.here ? ' · own route' : '' }}</StateChip>
            </td>
            <td class="align-top">
              <div v-for="o in n.offers" :key="o.node" class="mb-1 flex flex-wrap items-center gap-1.5">
                <RouterLink :to="{ name: 'node', params: { name: o.node } }" class="font-medium hover:underline">{{ o.node }}</RouterLink>
                <StateChip :state="offerInfo(o).state" :title="offerInfo(o).title">{{ offerInfo(o).text }}</StateChip>
                <span v-if="reach(o)" class="text-xs text-slate-500">{{ reach(o) }}</span>
                <span v-if="o.ours" class="chip" :class="oursInfo[o.ours]?.cls" :title="oursTitle(o)">{{ oursInfo[o.ours]?.text }}</span>
                <div v-for="(x, i) in o.seen" :key="i" class="flex w-full flex-wrap items-center gap-1.5 pl-3 text-xs text-slate-500" :title="seenTitle(x)">
                  <span class="font-mono">{{ x.source }}</span>
                  <StateChip :state="seenState(x)">{{ seenText(x) }}</StateChip>
                  <span v-if="x.routed && x.lan" title="The route its LAN needs">LAN route <span class="font-mono">{{ x.lan }}</span></span>
                </div>
              </div>
              <span v-if="!n.offers.length" class="text-xs text-slate-500">nobody</span>
            </td>
            <td class="text-right align-top">
              <RouterLink :to="traceTo(n)" class="btn-secondary !px-2 !py-1 !text-xs">Trace</RouterLink>
            </td>
          </tr>
          <tr v-if="!rows.length">
            <td colspan="4" class="py-8 text-center text-slate-500">{{ d.networks.length ? 'Nothing matches.' : 'No networks.' }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="space-y-3 md:hidden">
      <div v-for="n in rows" :key="n.prefix" class="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
        <p class="flex flex-wrap items-center gap-1.5">
          <span class="font-mono text-xs font-medium">{{ n.internet ? 'internet' : n.prefix }}</span>
          <StateChip :state="stateInfo[n.state].state">{{ stateText(n) }}</StateChip>
          <RouterLink :to="traceTo(n)" class="btn-secondary ml-auto !px-2 !py-1 !text-xs">Trace</RouterLink>
        </p>
        <div v-for="o in n.offers" :key="o.node" class="mt-2 flex flex-wrap items-center gap-1.5">
          <RouterLink :to="{ name: 'node', params: { name: o.node } }" class="font-medium hover:underline">{{ o.node }}</RouterLink>
          <StateChip :state="offerInfo(o).state">{{ offerInfo(o).text }}</StateChip>
          <span v-if="reach(o)" class="text-xs text-slate-500">{{ reach(o) }}</span>
          <span v-if="o.ours" class="chip" :class="oursInfo[o.ours]?.cls">{{ oursInfo[o.ours]?.text }}</span>
          <div v-for="(x, i) in o.seen" :key="i" class="flex w-full flex-wrap items-center gap-1.5 pl-3 text-xs text-slate-500">
            <span class="font-mono">{{ x.source }}</span>
            <StateChip :state="seenState(x)">{{ seenText(x) }}</StateChip>
          </div>
        </div>
        <p v-if="!n.offers.length" class="mt-2 text-xs text-slate-500">nobody</p>
      </div>
      <p v-if="!rows.length" class="py-8 text-center text-slate-500">{{ d.networks.length ? 'Nothing matches.' : 'No networks.' }}</p>
    </div>
    <p v-for="p in d.seen_problems" :key="p" class="mt-2 rounded-md bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">{{ p }}</p>
    <p v-if="natErrors.length" class="mt-2 text-xs text-amber-700 dark:text-amber-300" title="Their lines come from the records">
      No answer: {{ natErrors.map((n) => `${n.node} (${n.error})`).join(', ') }}
    </p>
    <section v-if="lanRoutes.length" class="card mt-4 overflow-x-auto">
      <h2 class="p-4 pb-2 text-sm font-semibold" title="What the routers of a node's networks must route back to it for ROUTED_SOURCES">LAN routes</h2>
      <table class="data-table">
        <thead>
          <tr>
            <th>Node</th>
            <th>Route</th>
            <th>Networks</th>
          </tr>
        </thead>
        <tbody>
          <template v-for="n in lanRoutes" :key="n.node">
            <tr v-for="(l, i) in n.lan" :key="`${n.node}-${i}`">
              <td class="align-top">{{ i === 0 ? n.node : '' }}</td>
              <td class="align-top font-mono text-xs">{{ l.sources.join(', ') }} via {{ l.via }} <span class="font-sans text-slate-500">({{ l.dev }})</span></td>
              <td class="align-top font-mono text-xs">{{ l.networks.join(', ') }}</td>
            </tr>
          </template>
        </tbody>
      </table>
    </section>
  </template>

  <template v-else-if="d && active === 'exits'">
    <div class="card overflow-x-auto">
      <table class="data-table">
        <thead>
          <tr>
            <th>Network</th>
            <th :title="`Best first: the more specific offer, then the nearest, backups last. A higher one back from down takes over after ${d.failback_hold}. The internet leaves here unless a group has vpnGateway.`">Exits</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="n in exitRows" :key="n.prefix">
            <td class="align-top font-mono text-xs whitespace-nowrap">{{ n.internet ? 'internet' : n.prefix }}</td>
            <td class="align-top">
              <div v-for="c in n.exit!.candidates" :key="c.node" class="mb-1 flex flex-wrap items-center gap-1.5">
                <StateChip v-if="c.self" :state="c.in_use ? 'ok' : ''">this gateway</StateChip>
                <StateChip v-else-if="c.up && c.settled" :state="c.in_use ? 'ok' : ''">{{ c.node }}</StateChip>
                <StateChip v-else-if="c.up" state="warn" :title="`Back after it was down: takes its clients back once it has been up for ${d.failback_hold}`">{{ c.node }} · holding</StateChip>
                <StateChip v-else state="bad">{{ c.node }} · down</StateChip>
                <span v-if="c.in_use" class="text-xs text-emerald-700 dark:text-emerald-300">in use</span>
                <span v-if="c.backup" class="chip">backup</span>
                <span v-if="c.hop" class="text-xs text-slate-500" title="Interface or next hop">next hop</span>
                <span v-if="!c.self && c.up && c.cost" class="text-xs text-slate-500" title="Path cost: round-trip time in ms, plus loss">cost {{ c.cost }}</span>
                <span v-if="c.clients" class="text-xs text-slate-500" title="This node's VPN sessions on it">{{ plural(c.clients, 'client') }}</span>
              </div>
              <StateChip v-if="!n.exit!.candidates.length" state="bad">none: dropped</StateChip>
            </td>
          </tr>
          <tr v-if="!exitRows.length">
            <td colspan="2" class="py-8 text-center text-slate-500">No exits.</td>
          </tr>
        </tbody>
      </table>
    </div>
  </template>

  <template v-else-if="d && active === 'gateways'">
    <section class="card overflow-x-auto">
      <table v-if="d.gateways.length" class="data-table">
        <thead>
          <tr>
            <th title="The group's internet leaves through the nearest of these that is up; while none is, through the nearest internet exit in another country; none: dropped">vpnGateway</th>
            <th>Groups</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="g in d.gateways" :key="g.gateway">
            <td class="align-top font-mono text-xs">{{ g.gateway }}</td>
            <td class="align-top">
              {{ g.groups.join(', ') }}
              <p v-for="p in g.problems" :key="p" class="mt-1 text-xs text-amber-700 dark:text-amber-300">{{ p }}</p>
            </td>
          </tr>
        </tbody>
      </table>
      <p v-else class="p-4 text-sm text-slate-500">No group has vpnGateway.</p>
    </section>
  </template>
</template>

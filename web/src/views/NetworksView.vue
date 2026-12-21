<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import { mesh, roleInfo, type Network, type Offer } from '@/api/mesh'
import { session } from '@/api/session'
import { act } from '@/lib/actions'
import { plural } from '@/lib/format'
import { contains, parsePrefix } from '@/lib/meshmap'
import { usePoll } from '@/lib/live'
import { useTab } from '@/lib/tabs'
import { chainText, seenState, seenText } from '@/lib/nat'

// Networks: every network of the mesh, who offers it and what it is for this
// node, whether this node's clients keep their addresses there; the exit
// order of each; the rules that decide it.
const route = useRoute()
const router = useRouter()
// ?nat=1: every node says how it delivers this node's sources.
const nets = usePoll(() => mesh.networks(true), 15_000)
const d = computed(() => nets.state.data)
const tabs = computed(() => [
  { id: 'networks', title: 'Networks', count: d.value?.networks.length },
  { id: 'exits', title: 'Exits', count: d.value?.networks.filter((n) => n.exit).length },
  { id: 'rules', title: 'Rules', count: d.value ? d.value.problems.length + d.value.group_rules.reduce((s, g) => s + g.problems.length, 0) || undefined : undefined },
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
const oursInfo: Record<string, { cls: string; text: string; title: string }> = {
  routed: { cls: '!bg-emerald-100 dark:!bg-emerald-900/50', text: 'routed', title: "This node's clients and routed hosts keep their own addresses there." },
  partly: { cls: '!bg-amber-100 dark:!bg-amber-900/50', text: 'partly routed', title: "Some of this node's ranges keep their addresses there, the rest arrive translated." },
  nat: { cls: '', text: 'NAT', title: "This node's clients and routed hosts arrive there as that node's address." },
}
const natErrors = computed(() => (d.value?.nat ?? []).filter((n) => n.error))
const lanRoutes = computed(() => (d.value?.nat ?? []).filter((n) => !n.error && n.lan.length))
const reach = (o: Offer) => (o.self ? 'this node' : !o.reachable ? 'unreachable' : o.hops === 1 ? 'direct' : `${o.hops} hops`)
const ruleText = (n: Network) => (n.exit?.rule ? `${n.exit.mode}` : n.internet ? 'default' : (n.exit?.candidates.length ?? 0) > 1 ? 'balance (default)' : 'default')

// --- rules ---
// The text follows the gateway's rules until the person edits it.
const policy = ref('')
const edited = ref(false)
watch(
  () => d.value?.policy,
  (p) => {
    if (p !== undefined && !edited.value) policy.value = p
  },
  { immediate: true },
)
const savePolicy = async () => {
  if (await act(null, () => mesh.setPolicy(policy.value))) {
    edited.value = false
    await nets.reload()
  }
}
</script>

<template>
  <PageHeader title="Networks" subtitle="Every network of the mesh: who offers it, where this node's clients leave for it, with which addresses">
    <template #chips>
      <StateChip v-if="d">{{ plural(d.networks.length, 'network') }}</StateChip>
      <StateChip v-if="d?.sources.length">this node's sources: {{ d.sources.join(', ') }}</StateChip>
    </template>
    <template #actions>
      <RouterLink :to="{ name: 'trace' }" class="btn-secondary">Trace</RouterLink>
    </template>
  </PageHeader>
  <TabBar :tabs="tabs" />

  <p v-if="nets.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ nets.state.error }}</p>
  <p v-if="!d && !nets.state.error" class="text-sm text-slate-500">Loading…</p>

  <template v-if="d && active !== 'rules'">
    <input v-model.lazy="q" class="input mb-3 max-w-xs" placeholder="Address, network or node" aria-label="Filter networks" @keyup.enter="($event.target as HTMLInputElement).blur()" />
  </template>

  <template v-if="d && active === 'networks'">
    <div class="card overflow-x-auto">
      <table class="data-table">
        <thead>
          <tr>
            <th>Network</th>
            <th>For this node</th>
            <th>Offered by</th>
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="n in rows" :key="n.prefix">
            <td class="align-top font-mono text-xs whitespace-nowrap">
              {{ n.internet ? 'internet' : n.prefix }}
              <p v-if="n.internet" class="font-sans text-slate-500">{{ n.prefix }}</p>
            </td>
            <td class="align-top">
              <StateChip :state="stateInfo[n.state].state">{{ stateInfo[n.state].text }}</StateChip>
              <p v-if="n.local && !n.here" class="mt-1 text-xs text-slate-500">on this node's own routes</p>
            </td>
            <td class="align-top">
              <div v-for="o in n.offers" :key="o.node" class="mb-1 flex flex-wrap items-center gap-1.5">
                <RouterLink :to="{ name: 'node', params: { name: o.node } }" class="font-medium hover:underline">{{ o.node }}</RouterLink>
                <StateChip :state="roleInfo[o.role]?.state" :title="o.rule ? `rule: ${o.rule}` : undefined">{{ roleInfo[o.role]?.text ?? o.role }}</StateChip>
                <span class="text-xs text-slate-500">{{ reach(o) }}</span>
                <span v-if="o.ours" class="chip" :class="oursInfo[o.ours]?.cls" :title="`${oursInfo[o.ours]?.title}${o.routed.length ? ` It keeps ${o.routed.join(', ')} untranslated.` : ''}`">{{ oursInfo[o.ours]?.text }}</span>
                <div v-for="(x, i) in o.seen" :key="i" class="flex w-full flex-wrap items-center gap-1.5 pl-3 text-xs text-slate-500" :title="x.chain.map((c) => `${c.node}: ${c.why}`).join('\n')">
                  <span class="font-mono">{{ x.source }}</span>
                  <StateChip :state="seenState(x)">{{ seenText(x) }}</StateChip>
                  <span v-if="!x.done || x.chain.length > 1" class="hidden xl:inline">{{ chainText(x) }}</span>
                  <span v-if="x.routed && x.lan" class="w-full pl-2">its LAN needs <span class="font-mono">{{ x.lan }}</span></span>
                </div>
              </div>
              <span v-if="!n.offers.length" class="text-xs text-slate-500">nobody: only this node's rules name it</span>
            </td>
            <td class="text-right align-top">
              <RouterLink :to="{ name: 'trace', query: { node: session.info?.node, dst: n.prefix === '0.0.0.0/0' ? '1.1.1.1' : n.prefix } }" class="btn-secondary !px-2 !py-1 !text-xs">Trace</RouterLink>
            </td>
          </tr>
          <tr v-if="!rows.length">
            <td colspan="4" class="py-8 text-center text-slate-500">{{ d.networks.length ? 'No network matches.' : 'No node offers a network yet.' }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p class="mt-2 text-xs text-slate-500">
      Routed or NAT: whether this node's VPN pools and routed hosts reach a node's networks with their own addresses (that node lists them in ROUTED_SOURCES and its LAN routes them back) or as that node's address. Under each offer: the address the network sees for each of this node's ranges, as that node tells it; hover for the hops. The internet is always translated, and an upstream router may translate it again.
    </p>
    <p v-for="p in d.seen_problems" :key="p" class="mt-2 rounded-md bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">{{ p }}</p>
    <p v-if="natErrors.length" class="mt-2 text-xs text-amber-700 dark:text-amber-300">
      Not asked: {{ natErrors.map((n) => `${n.node} (${n.error})`).join(', ') }} — their lines come from the records.
    </p>
    <section v-if="lanRoutes.length" class="card mt-4 overflow-x-auto">
      <h2 class="p-4 pb-1 text-sm font-semibold">Routes the LANs need</h2>
      <p class="px-4 pb-2 text-sm text-slate-500">For the sources each node keeps as they are (ROUTED_SOURCES): what the routers of its networks must route back to it.</p>
      <table class="data-table">
        <thead>
          <tr>
            <th>Node</th>
            <th>Route</th>
            <th>For its networks</th>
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
            <th>Rule</th>
            <th>Exits, in order</th>
            <th>Left out</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="n in exitRows" :key="n.prefix">
            <td class="align-top font-mono text-xs whitespace-nowrap">{{ n.internet ? 'internet' : n.prefix }}</td>
            <td class="align-top">
              <span :class="n.exit?.rule ? 'chip' : 'text-slate-500'">{{ ruleText(n) }}</span>
              <p v-if="n.exit?.rule" class="mt-1 font-mono text-xs text-slate-500">{{ n.exit.rule }}</p>
            </td>
            <td class="align-top">
              <div v-for="c in n.exit!.candidates" :key="c.node" class="mb-1 flex flex-wrap items-center gap-1.5">
                <StateChip v-if="c.self">this gateway</StateChip>
                <StateChip v-else-if="c.up && c.settled" state="ok">{{ c.node }}</StateChip>
                <StateChip v-else-if="c.up" state="warn" :title="`Back after it was down: takes its clients back once it has been up for ${d.failback_hold}`">{{ c.node }} · holding</StateChip>
                <StateChip v-else state="bad">{{ c.node }} · down</StateChip>
                <span v-if="c.hop" class="text-xs text-slate-500">interface or next hop</span>
                <span v-if="c.clients" class="text-xs text-slate-500">{{ plural(c.clients, 'client') }}</span>
              </div>
              <StateChip v-if="!n.exit!.candidates.length" state="bad">none: dropped</StateChip>
            </td>
            <td class="align-top">
              <span v-for="o in n.exit!.others" :key="o" class="chip mr-1">{{ o }}</span>
              <span v-if="!n.exit!.others.length" class="text-slate-500">—</span>
            </td>
          </tr>
          <tr v-if="!exitRows.length">
            <td colspan="4" class="py-8 text-center text-slate-500">No network leaves through the mesh.</td>
          </tr>
        </tbody>
      </table>
    </div>
    <p class="mt-2 text-xs text-slate-500">
      Without a rule, a network several nodes offer is balanced over them (each client stays on one while it is up) and the internet leaves through this gateway. A node that was down takes its clients back after {{ d.failback_hold }}. Clients: VPN sessions of this node on each exit.
    </p>
  </template>

  <template v-else-if="d && active === 'rules'">
    <div class="grid items-start gap-4 lg:grid-cols-2">
      <section class="card p-4">
        <h2 class="mb-1 text-sm font-semibold">Rules of this gateway</h2>
        <p class="mb-3 text-sm text-slate-500">
          One rule per line: a network (0.0.0.0/0 is the internet, * every network) and <b>pin</b> a node, <b>failover</b> nodes in order, <b>balance</b> nodes, or <b>deny</b> nodes. The most specific network wins. IdP groups override them with vpnPolicy or vpnGateway.
        </p>
        <form class="space-y-2" @submit.prevent="savePolicy">
          <textarea
            v-model="policy"
            rows="6"
            @input="edited = true"
            spellcheck="false"
            class="input font-mono text-xs"
            :disabled="d.policy_from === 'env'"
            aria-label="Exit rules"
            placeholder="0.0.0.0/0 balance lat nl&#10;192.168.1.0/24 pin office-a&#10;10.20.0.0/16 failover dc1 dc2&#10;* deny test-site"
          />
          <p class="text-xs text-slate-500">TUNNEL_POLICY · {{ d.policy_from === 'env' ? 'set in the environment' : d.policy_from === 'admin' ? 'set in the panel' : 'default' }}</p>
          <button type="submit" class="btn-primary" :disabled="d.policy_from === 'env'">Apply</button>
        </form>
        <p v-for="p in d.problems" :key="p" class="mt-2 rounded-md bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">{{ p }}</p>
      </section>
      <section class="card overflow-x-auto">
        <h2 class="p-4 pb-1 text-sm font-semibold">Rules of groups</h2>
        <p class="px-4 pb-2 text-sm text-slate-500">vpnPolicy and vpnGateway of the groups of users with a VPN password.</p>
        <table v-if="d.group_rules.length" class="data-table">
          <thead>
            <tr>
              <th>Rule</th>
              <th>Groups</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="g in d.group_rules" :key="g.rule">
              <td class="align-top font-mono text-xs">{{ g.rule }}</td>
              <td class="align-top">
                {{ g.groups.join(', ') }}
                <p v-for="p in g.problems" :key="p" class="mt-1 text-xs text-amber-700 dark:text-amber-300">{{ p }}</p>
              </td>
            </tr>
          </tbody>
        </table>
        <p v-else class="px-4 pb-4 text-sm text-slate-500">No group of a user with a password has vpnPolicy or vpnGateway.</p>
      </section>
    </div>
  </template>
</template>

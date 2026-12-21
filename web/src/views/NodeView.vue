<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import CopyButton from '@/components/CopyButton.vue'
import { access, type MeshSession } from '@/api/access'
import { isDefault, linkState, mesh, roleInfo, type KeyChange, type MeshNode, type Origin, type SelfNode } from '@/api/mesh'
import { act } from '@/lib/actions'
import { ago, bytes, ms, pct, proto, when } from '@/lib/format'
import { coverage } from '@/lib/meshmap'
import { usePoll } from '@/lib/live'
import { useTab } from '@/lib/tabs'

// A node of the mesh: what its record says, the networks it offers and what
// they are for this node, its links, its sessions. This node's page also
// holds its settings.
const route = useRoute()
const name = computed(() => String(route.params.name))
const nodes = usePoll(() => mesh.nodes(), 10_000)
const n = computed(() => nodes.state.data?.find((x) => x.name.toLowerCase() === name.value.toLowerCase()))
const selfNode = computed(() => nodes.state.data?.find((x) => x.self))
const missing = computed(() => !!nodes.state.data && !n.value)

const tabs = computed(() => [
  { id: 'overview', title: 'Overview' },
  { id: 'networks', title: 'Networks', count: n.value?.exports.length },
  { id: 'links', title: 'Links', count: n.value?.links.length },
  { id: 'sessions', title: 'Sessions', count: n.value?.sessions || undefined },
  ...(n.value?.self ? [{ id: 'settings', title: 'Settings' }] : []),
])
const { active } = useTab(() => tabs.value.map((t) => t.id))

// This node's own state and settings.
const self = ref<SelfNode | null>(null)
const selfError = ref('')
async function loadSelf() {
  try {
    self.value = await mesh.self()
    selfError.value = ''
    form.value = { exports: self.value.exports.join(' '), acl: self.value.acl.join(' '), routed: self.value.routed.join(' ') }
    transit.value = self.value.transit_gateway ? self.value.transit_gateway.split(',').map((s) => s.trim()) : []
  } catch (err) {
    selfError.value = err instanceof Error ? err.message : String(err)
  }
}
watch(
  () => n.value?.self,
  (is) => is && !self.value && void loadSelf(),
  { immediate: true },
)

// Sessions of the node, asked when the tab is opened.
const sessions = ref<MeshSession[] | null>(null)
const sessionsError = ref('')
watch(
  [active, name],
  async ([t]) => {
    if (t !== 'sessions') return
    try {
      const r = await access.meshSessions()
      sessions.value = r.sessions.filter((s) => s.node.toLowerCase() === name.value.toLowerCase())
      sessionsError.value = r.errors[n.value?.name ?? ''] ?? ''
    } catch (err) {
      sessionsError.value = err instanceof Error ? err.message : String(err)
    }
  },
  { immediate: true },
)

const nodeByKey = (k: string) => nodes.state.data?.find((x) => x.key === k)
const ours = computed(() => [...(selfNode.value?.pools ?? []), ...(selfNode.value?.transit ?? [])])
const arrival = computed(() => (n.value && !n.value.self ? coverage(ours.value, n.value.routed) : ''))
const arrivalText: Record<string, string> = {
  routed: 'with their own addresses',
  partly: 'partly with their own addresses, the rest translated',
}
const originText = (o: Origin) => (o === 'env' ? 'set in the environment' : o === 'admin' ? 'set in the panel' : 'default')

// --- settings of this node ---
const form = ref({ exports: '', acl: '', routed: '' })
const transit = ref<string[]>([])
const saveExports = async () => {
  if (await act(null, () => mesh.setExports(form.value.exports, form.value.acl, form.value.routed))) void loadSelf()
}
const saveTransit = async () => {
  if (await act(null, () => mesh.setTransitGateway(transit.value))) void loadSelf()
}
// A new key: first what it means for each neighbour, then the change.
const keyPlan = ref<KeyChange[] | null>(null)
const keyDone = ref(false)
const checkingKey = ref(false)
const byHand = computed(() => (keyPlan.value ?? []).filter((c) => !c.ok))
const checkNewKey = async () => {
  checkingKey.value = true
  keyDone.value = false
  await act(null, async () => {
    keyPlan.value = (await mesh.checkNewKey()).neighbours
  })
  checkingKey.value = false
}
const newKey = async () => {
  const hand = byHand.value.map((c) => c.name)
  const ok = await act(
    {
      title: 'Give this node a new key?',
      detail: hand.length
        ? `The neighbours with a link take it themselves. ${hand.join(', ')} must be given it by hand: their links stay down until then.`
        : 'Every neighbour takes it over its link; the links reconnect in a few seconds.',
      action: 'New key',
      danger: hand.length > 0,
    },
    async () => {
      const res = await mesh.newKey()
      keyPlan.value = res.neighbours
      keyDone.value = true
      return res
    },
  )
  if (ok) void loadSelf()
}
const restart = () => act({ title: 'Restart the tunnel node?', detail: 'Every link reconnects; traffic through the mesh stops for a few seconds.', action: 'Restart' }, () => mesh.restart())
const panelLink = (x: MeshNode) => x.panel && !x.self ? `${x.panel.replace(/\/$/, '')}/mesh/nodes/${encodeURIComponent(x.name)}` : ''
</script>

<template>
  <PageHeader :title="name" :subtitle="n ? (n.self ? 'This node' : n.reachable ? (n.hops === 1 ? 'A neighbour of this node' : `${n.hops} hops away`) : 'Unreachable from this node') : undefined">
    <template #chips>
      <template v-if="n">
        <StateChip :state="n.self || n.reachable ? 'ok' : 'bad'">{{ n.self ? 'this node' : n.reachable ? 'reachable' : 'unreachable' }}</StateChip>
        <StateChip v-if="n.exit">internet exit</StateChip>
        <StateChip v-if="n.version">{{ n.version }}</StateChip>
        <StateChip v-if="self && n.self && !self.running" state="bad">not running</StateChip>
      </template>
    </template>
    <template #actions>
      <a v-if="n && panelLink(n)" :href="panelLink(n)" class="btn-secondary" target="_blank" rel="noopener">Its panel</a>
      <RouterLink v-if="n" :to="{ name: 'map', query: { sel: `node:${n.key}` } }" class="btn-secondary">On the map</RouterLink>
      <button v-if="n?.self" type="button" class="btn-secondary" @click="restart">Restart node</button>
    </template>
  </PageHeader>

  <p v-if="nodes.state.error" class="card mb-4 p-4 text-sm text-red-700 dark:text-red-300">{{ nodes.state.error }}</p>
  <p v-if="missing" class="card mb-4 p-4 text-sm">
    No node {{ name }} in the mesh.
    <RouterLink :to="{ name: 'nodes' }" class="ml-2 underline">All nodes</RouterLink>
  </p>
  <p v-if="!nodes.state.data && !nodes.state.error" class="text-sm text-slate-500">Loading…</p>

  <template v-if="n">
    <TabBar :tabs="tabs" />

    <!-- overview -->
    <div v-if="active === 'overview'" class="grid items-start gap-4 lg:grid-cols-2">
      <section class="card p-4">
        <h2 class="mb-3 text-sm font-semibold">From its record</h2>
        <dl class="grid grid-cols-[10rem_1fr] gap-x-3 gap-y-2 text-sm">
          <template v-if="!n.self">
            <dt class="text-slate-500">Path</dt>
            <dd>
              <template v-if="!n.reachable">none: its traffic is dropped</template>
              <template v-else>{{ [selfNode?.name, ...n.path].join(' → ') }} <span class="text-slate-500">· cost {{ n.cost }}</span></template>
            </dd>
          </template>
          <dt class="text-slate-500">Overlay address</dt>
          <dd class="font-mono text-xs">{{ n.addr || '—' }}</dd>
          <template v-if="n.iface">
            <dt class="text-slate-500">Interface here</dt>
            <dd class="font-mono text-xs">{{ n.iface }}{{ n.mtu ? ` · mtu ${n.mtu}` : '' }}</dd>
          </template>
          <dt class="text-slate-500">Public key</dt>
          <dd class="flex flex-wrap items-center gap-2">
            <span class="font-mono text-xs wrap-anywhere">{{ n.key }}</span>
            <CopyButton :text="n.key" what="Public key" />
          </dd>
          <dt class="text-slate-500">Reached at</dt>
          <dd class="font-mono text-xs">
            <div v-for="p in n.public" :key="p">{{ p }}</div>
            <span v-if="!n.public.length" class="font-sans text-slate-500">only by the links it makes</span>
          </dd>
          <dt class="text-slate-500">Offers to</dt>
          <dd>{{ n.acl.length ? n.acl.join(', ') : 'every node' }}<span v-if="!n.self && !n.allows_us" class="text-amber-700 dark:text-amber-300"> — not to this node</span></dd>
          <dt class="text-slate-500">VPN pools in use</dt>
          <dd class="font-mono text-xs">{{ n.pools.join(', ') || '—' }}</dd>
          <dt class="text-slate-500">Routed hosts</dt>
          <dd class="font-mono text-xs">{{ n.transit.join(', ') || '—' }}</dd>
          <dt class="text-slate-500">Keeps untranslated</dt>
          <dd class="font-mono text-xs">{{ n.routed.join(', ') || '—' }}</dd>
          <dt class="text-slate-500">VPN sessions</dt>
          <dd>{{ n.sessions }}</dd>
          <template v-if="!n.self">
            <dt class="text-slate-500">Traffic with it</dt>
            <dd>↓ {{ bytes(n.rx) }} · ↑ {{ bytes(n.tx) }}</dd>
            <dt class="text-slate-500">Record</dt>
            <dd>{{ ago(n.updated) || 'none yet' }}</dd>
          </template>
          <template v-if="n.panel">
            <dt class="text-slate-500">Panel</dt>
            <dd class="font-mono text-xs">{{ n.panel }}</dd>
          </template>
        </dl>
      </section>

      <section v-if="n.self" class="card p-4">
        <h2 class="mb-3 text-sm font-semibold">The tunnel node</h2>
        <p v-if="selfError" class="text-sm text-red-700 dark:text-red-300">{{ selfError }}</p>
        <p v-else-if="!self" class="text-sm text-slate-500">Loading…</p>
        <dl v-else class="grid grid-cols-[10rem_1fr] gap-x-3 gap-y-2 text-sm">
          <dt class="text-slate-500">State</dt>
          <dd>
            <StateChip :state="self.running ? 'ok' : 'bad'">{{ self.running ? 'running' : 'stopped' }}</StateChip>
            <span v-if="self.since" class="ml-1 text-slate-500">since {{ when(self.since) }}</span>
            <p v-if="self.error" class="text-xs text-red-700 dark:text-red-300">{{ self.error }}</p>
            <p v-if="self.join_error" class="text-xs text-red-700 dark:text-red-300">joining: {{ self.join_error }}</p>
          </dd>
          <dt class="text-slate-500">Key</dt>
          <dd>{{ self.key_from === 'env' ? 'TUNNEL_PRIVATE_KEY (environment)' : 'generated and kept in the database' }}</dd>
          <dt class="text-slate-500">Overlay address</dt>
          <dd>
            <span class="font-mono text-xs">{{ self.address }}</span>
            <span v-if="self.address_auto" class="chip ml-1">automatic</span>
          </dd>
          <dt class="text-slate-500">Listens on</dt>
          <dd class="font-mono text-xs">
            <div v-for="l in self.listen" :key="l">{{ l }}</div>
            <div v-for="f in self.listen_failed" :key="f" class="font-sans text-amber-600 dark:text-amber-400">{{ f }}</div>
            <span v-if="!self.listen.length && !self.listen_failed.length" class="font-sans text-slate-500">nothing: neighbours cannot connect to it (TUNNEL_LISTEN is off)</span>
          </dd>
          <dt class="text-slate-500">Link MTU</dt>
          <dd>{{ self.mtu }}</dd>
          <dt class="text-slate-500">Transport</dt>
          <dd>{{ self.transport }}</dd>
          <dt class="text-slate-500">Passed on</dt>
          <dd>{{ bytes(self.transit) }} <span class="text-slate-500">for other nodes</span></dd>
          <template v-if="self.dropped">
            <dt class="text-slate-500">Dropped</dt>
            <dd>{{ self.dropped }} frames without a way on</dd>
          </template>
        </dl>
      </section>
    </div>

    <!-- networks -->
    <template v-else-if="active === 'networks'">
      <p v-if="!n.self && ours.length && n.exports.some((e) => !isDefault(e.prefix))" class="mb-3 text-sm">
        This node's clients and routed hosts ({{ ours.join(', ') }}) reach its networks
        <b>{{ arrival === 'nat' ? `as ${n.name}'s address (translated)` : arrivalText[arrival] }}</b>.
        The internet is always translated.
      </p>
      <div class="card overflow-x-auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Network</th>
              <th>For this node</th>
              <th>Rule</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="e in n.exports" :key="e.prefix">
              <td class="font-mono text-xs">
                <RouterLink :to="{ name: 'networks', query: { q: e.prefix } }" class="hover:underline">{{ isDefault(e.prefix) ? 'internet (0.0.0.0/0)' : e.prefix }}</RouterLink>
              </td>
              <td><StateChip :state="roleInfo[e.role]?.state">{{ roleInfo[e.role]?.text ?? e.role }}</StateChip></td>
              <td class="font-mono text-xs">{{ e.rule || '—' }}</td>
            </tr>
            <tr v-if="!n.exports.length">
              <td colspan="3" class="py-8 text-center text-slate-500">It offers nothing to the mesh.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>

    <!-- links -->
    <template v-else-if="active === 'links'">
      <div class="card overflow-x-auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Neighbour</th>
              <th>State</th>
              <th class="text-right">Round trip</th>
              <th class="text-right">Loss</th>
              <th class="text-right">MTU</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="l in n.links" :key="l.key">
              <td>
                <RouterLink v-if="nodeByKey(l.key)" :to="{ name: 'node', params: { name: nodeByKey(l.key)!.name } }" class="font-medium hover:underline">{{ nodeByKey(l.key)!.name }}</RouterLink>
                <span v-else class="font-mono text-xs">{{ l.name || `${l.key.slice(0, 8)}…` }}</span>
              </td>
              <td><StateChip :state="linkState(l)">{{ l.state }}</StateChip></td>
              <td class="text-right">{{ ms(l.rtt) }}</td>
              <td class="text-right">{{ pct(l.loss) }}</td>
              <td class="text-right">{{ l.mtu || '—' }}</td>
            </tr>
            <tr v-if="!n.links.length">
              <td colspan="5" class="py-8 text-center text-slate-500">No links that are up.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="mt-2 text-xs text-slate-500">
        {{ n.self ? 'Live.' : 'As its record tells (every 30 seconds).' }}
        <RouterLink v-if="n.self" :to="{ name: 'links' }" class="underline">Manage the links of this node</RouterLink>
      </p>
    </template>

    <!-- sessions -->
    <template v-else-if="active === 'sessions'">
      <p v-if="sessionsError" class="mb-3 text-sm text-amber-700 dark:text-amber-300">{{ sessionsError }}</p>
      <p v-if="!sessions" class="text-sm text-slate-500">Asking {{ n.name }}…</p>
      <div v-else class="card overflow-x-auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>User</th>
              <th>Protocol</th>
              <th>Address</th>
              <th>From</th>
              <th>Connected</th>
              <th class="text-right">Received</th>
              <th class="text-right">Sent</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="s in sessions" :key="s.addr">
              <td>
                {{ s.user }}
                <p v-if="s.login && s.login !== s.user" class="text-xs text-slate-500">{{ s.login }}</p>
              </td>
              <td>{{ proto(s.proto) }}</td>
              <td class="font-mono text-xs">
                <RouterLink v-if="n.self" :to="{ name: 'session', params: { ip: s.addr } }" class="hover:underline">{{ s.addr }}</RouterLink>
                <template v-else>{{ s.addr }}</template>
              </td>
              <td class="font-mono text-xs">{{ s.from }}</td>
              <td>{{ ago(s.since) }}</td>
              <td class="text-right">{{ bytes(s.in) }}</td>
              <td class="text-right">{{ bytes(s.out) }}</td>
            </tr>
            <tr v-if="!sessions.length">
              <td colspan="7" class="py-8 text-center text-slate-500">No VPN clients on {{ n.name }}.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <RouterLink v-if="!n.self" :to="{ name: 'trace', query: { node: n.name } }" class="btn-secondary mt-3">Trace from {{ n.name }}</RouterLink>
    </template>

    <!-- settings of this node -->
    <template v-else-if="active === 'settings' && self">
      <div class="grid items-start gap-4 lg:grid-cols-2">
        <section class="card p-4">
          <h2 class="mb-3 text-sm font-semibold">Offered to the mesh</h2>
          <form class="space-y-3" @submit.prevent="saveExports">
            <label class="field">
              <span class="font-medium">Networks of this node</span>
              <input v-model="form.exports" class="input font-mono" placeholder="10.1.0.0/16 0.0.0.0/0" :disabled="self.exports_from === 'env'" />
              <span class="text-xs text-slate-500">Other nodes route these here; 0.0.0.0/0 makes this node an internet exit. TUNNEL_EXPORTS · {{ originText(self.exports_from) }}</span>
            </label>
            <label class="field">
              <span class="font-medium">For nodes</span>
              <input v-model="form.acl" class="input" placeholder="every node of the mesh" :disabled="self.acl_from === 'env'" />
              <span class="text-xs text-slate-500">Names or public keys; empty: every node. TUNNEL_EXPORT_ACL · {{ originText(self.acl_from) }}</span>
            </label>
            <label class="field">
              <span class="font-medium">Routed sources (no NAT)</span>
              <input v-model="form.routed" class="input font-mono" placeholder="none: everything is translated" :disabled="self.routed_from === 'env'" />
              <span class="text-xs text-slate-500">
                VPN pools or routed hosts of any node that reach this node's networks with their own addresses; the LAN must route them back here. The internet is always translated.
                ROUTED_SOURCES · {{ originText(self.routed_from) }}
              </span>
            </label>
            <div v-for="l in self.lan_routes" :key="l.dev" class="rounded-md bg-slate-50 p-2 text-xs dark:bg-slate-800/60">
              LAN routers of <span class="font-mono">{{ l.networks.join(', ') }}</span> need:
              <span class="font-mono">{{ l.sources.join(', ') }} via {{ l.via }}</span>
              <span class="text-slate-500"> ({{ l.dev }})</span>
            </div>
            <p v-for="r in self.source_routes" :key="r.prefix" class="font-mono text-xs text-slate-500">{{ r.prefix }} → {{ r.dev }} (node {{ r.node }})</p>
            <p v-for="p in self.routed_problems" :key="p" class="rounded-md bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">{{ p }}</p>
            <button type="submit" class="btn-primary" :disabled="self.exports_from === 'env' && self.acl_from === 'env' && self.routed_from === 'env'">Apply</button>
          </form>
        </section>

        <div class="space-y-4">
          <section class="card p-4">
            <h2 class="mb-1 text-sm font-semibold">Internet for routed hosts</h2>
            <p class="mb-3 text-sm text-slate-500">
              <template v-if="self.transit_sources.length">
                <span class="font-mono text-xs">{{ self.transit_sources.join(', ') }}</span> reach the internet via the nodes chosen here (balanced), or the host's default gateway.
              </template>
              <template v-else>No hosts route through this node (TUNNEL_TRANSIT_SOURCES).</template>
            </p>
            <form class="space-y-2" @submit.prevent="saveTransit">
              <label v-for="x in self.exit_nodes" :key="x" class="flex items-center gap-2 text-sm">
                <input v-model="transit" type="checkbox" :value="x" :disabled="self.transit_gateway_from === 'env'" /> {{ x }}
              </label>
              <p v-if="!self.exit_nodes.length" class="text-sm text-slate-500">No node of the mesh is an internet exit for this one.</p>
              <p v-if="self.transit_gateway_info?.missing" class="rounded-md bg-red-50 p-2 text-xs text-red-800 dark:bg-red-900/30 dark:text-red-200">{{ self.transit_gateway_info.desc }}</p>
              <p class="text-xs text-slate-500">None chosen: the host's default gateway. TUNNEL_TRANSIT_GATEWAY · {{ originText(self.transit_gateway_from) }}</p>
              <button type="submit" class="btn-primary" :disabled="self.transit_gateway_from === 'env'">Apply</button>
            </form>
            <p v-if="self.transit_domains" class="mt-3 text-sm">
              Sites <span v-for="d in self.transit_domains.include" :key="d" class="chip mr-1">{{ d }}</span>
              <template v-if="self.transit_domains.except?.length">
                except <span v-for="d in self.transit_domains.except" :key="d" class="chip mr-1">{{ d }}</span>
              </template>
              via {{ self.transit_domains.via }};
              {{ self.transit_domains.dns ? `the hosts need DNS server ${self.transit_domains.dns}.` : 'VPN_DOMAIN_POOL is not usable: they are not redirected.' }}
            </p>
          </section>

          <section class="card p-4">
            <h2 class="mb-1 text-sm font-semibold">Key</h2>
            <p class="mb-3 text-sm text-slate-500">Neighbours know this node by its public key. A new key is handed to every neighbour with a link over that link; the overlay address stays.</p>
            <div class="flex flex-wrap items-center gap-2">
              <span class="font-mono text-xs wrap-anywhere">{{ self.key }}</span>
              <CopyButton :text="self.key" what="Public key" />
            </div>
            <template v-if="self.key_from !== 'env'">
              <ul v-if="keyPlan" class="mt-3 space-y-1 text-sm">
                <li v-if="!keyPlan.length" class="text-slate-500">No neighbours: nothing to tell.</li>
                <li v-for="c in keyPlan" :key="c.name" class="flex flex-wrap items-baseline gap-2">
                  <StateChip :state="c.ok ? 'ok' : c.down ? 'warn' : 'bad'">{{ c.ok ? (keyDone ? 'took it' : 'takes it') : c.down ? 'down' : 'refuses' }}</StateChip>
                  <RouterLink :to="{ name: 'node', params: { name: c.name } }" class="font-medium hover:underline">{{ c.name }}</RouterLink>
                  <span v-if="!c.ok" class="text-xs text-slate-500">{{ c.why }}{{ c.down ? ': give it the new key by hand, or join again' : '' }}</span>
                </li>
              </ul>
              <div class="mt-3 flex flex-wrap gap-2">
                <button v-if="!keyPlan || keyDone" type="button" class="btn-secondary" :disabled="checkingKey" @click="checkNewKey">New key…</button>
                <template v-else>
                  <button type="button" :class="byHand.length ? 'btn-danger' : 'btn-primary'" @click="newKey">Give this node a new key</button>
                  <button type="button" class="btn-secondary" @click="keyPlan = null">Cancel</button>
                </template>
              </div>
            </template>
            <p v-else class="mt-3 text-xs text-slate-500">Set with TUNNEL_PRIVATE_KEY in the environment.</p>
          </section>
        </div>
      </div>
    </template>
  </template>
</template>

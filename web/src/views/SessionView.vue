<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import Icon from '@/components/Icon.vue'
import SeenList from '@/components/SeenList.vue'
import { access, type SessionCheck } from '@/api/access'
import { session } from '@/api/session'
import { act } from '@/lib/actions'
import { ago, bytes, proto, rate, utc } from '@/lib/format'
import { countryName, flag } from '@/lib/geo'
import { routing } from '@/lib/rules'
import { liveView } from '@/lib/sessions'

// A session of this node, checked: its firewall entry and where its
// traffic goes, with a verdict for each destination. ?dst= checks one more
// address.
const route = useRoute()
const router = useRouter()
const ip = computed(() => String(route.params.ip))
const dst = ref(String(route.query.dst ?? ''))
const check = ref<SessionCheck | null>(null)
const error = ref('')
const loading = ref(false)

async function load() {
  loading.value = true
  try {
    check.value = await access.check(ip.value, String(route.query.dst ?? ''))
    error.value = ''
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  } finally {
    loading.value = false
  }
}
watch(() => [ip.value, route.query.dst], load, { immediate: true })

const s = computed(() => check.value?.session)
const way = computed(() => (s.value ? routing(liveView(s.value)) : { via: [], direct: [], rest: false, dns: false }))
const problems = computed(() => check.value?.dests.filter((d) => !d.ok).length ?? 0)
const ask = () => void router.replace({ query: { ...route.query, dst: dst.value.trim() || undefined } })

async function disconnect() {
  if (!s.value) return
  const ok = await act({ title: `Disconnect ${s.value.addr}?`, detail: `The ${proto(s.value.proto)} session of ${s.value.user}.`, action: 'Disconnect', danger: true }, () =>
    access.disconnect(ip.value),
  )
  if (ok) void router.push({ name: 'sessions' })
}
</script>

<template>
  <PageHeader :title="`Session ${ip}`">
    <template #chips>
      <StateChip v-if="s" :state="s.state === 'active' ? 'ok' : 'warn'" :title="s.state === 'active' ? undefined : 'The address is released after 2 minutes'">{{ s.state === 'active' ? 'connected' : 'connecting' }}</StateChip>
      <StateChip v-if="check" :state="problems ? 'bad' : 'ok'">{{ problems ? `${problems} with a problem` : 'traffic flows' }}</StateChip>
    </template>
    <template #actions>
      <RouterLink v-if="s" :to="{ name: 'trace', query: { node: session.info?.site, client: s.login } }" class="btn-secondary">Trace</RouterLink>
      <button type="button" class="btn-secondary" :disabled="loading" @click="load"><Icon name="refresh" class="!h-4 !w-4" />Refresh</button>
      <button v-if="s" type="button" class="btn-danger" @click="disconnect">Disconnect</button>
    </template>
  </PageHeader>

  <p v-if="error" class="card p-4 text-sm text-red-700 dark:text-red-300">
    {{ error }}
    <RouterLink :to="{ name: 'sessions' }" class="ml-2 underline">All sessions</RouterLink>
  </p>
  <p v-else-if="!check" class="text-sm text-slate-500">Checking…</p>
  <template v-else-if="s">
    <div class="grid items-start gap-4 lg:grid-cols-2">
      <section class="card p-4">
        <h2 class="mb-3 text-sm font-semibold">Session</h2>
        <dl class="grid grid-cols-[7rem_minmax(0,1fr)] gap-x-3 gap-y-2 text-sm">
          <dt class="text-slate-500">Login</dt>
          <dd>
            <RouterLink v-if="!s.emergency" :to="{ name: 'user', params: { name: s.user } }" class="hover:underline">{{ s.login }}</RouterLink>
            <template v-else>{{ s.user }} <span class="chip">emergency</span></template>
            <span class="ml-1 text-xs text-slate-500">{{ proto(s.proto) }}</span>
          </dd>
          <dt class="text-slate-500">From</dt>
          <dd class="font-mono text-xs"><span v-if="s.cc" class="flag mr-1.5 font-sans" :title="countryName(s.cc)">{{ flag(s.cc) }}</span>{{ s.from }}</dd>
          <dt class="text-slate-500">Exit</dt>
          <dd><span v-if="s.exit_cc" class="flag mr-1.5" :title="countryName(s.exit_cc)">{{ flag(s.exit_cc) }}</span>{{ s.exit || check.gateway || '—' }}</dd>
          <dt class="text-slate-500">Via VPN</dt>
          <dd class="flex flex-wrap items-center gap-1">
            <span v-for="v in way.via" :key="v" class="chip font-mono">{{ v }}</span>
            <span v-if="!way.via.length" class="text-slate-500">—</span>
            <span v-if="s.routed || s.widened" class="chip !bg-amber-100 dark:!bg-amber-900/50" title="Its routes are older than its rules or groups: the firewall and DNS follow the new ones, the routes come with a reconnect">reconnect</span>
          </dd>
          <dt class="text-slate-500">Direct</dt>
          <dd class="flex flex-wrap items-center gap-1">
            <span v-for="v in way.direct" :key="v" class="chip font-mono">{{ v }}</span>
            <span v-if="way.rest" class="text-slate-500">rest</span>
            <span v-else-if="!way.direct.length" class="text-slate-500">—</span>
          </dd>
          <template v-if="check.domains">
            <dt class="text-slate-500">Domains</dt>
            <dd :title="`Resolved with ${check.domains.upstream?.join(', ') || 'this gateway\'s resolvers'} through ${check.gateway}`">
              <span class="flex flex-wrap gap-1"><span v-for="d in check.domains.include" :key="d" class="chip font-mono">{{ d }}</span></span>
              <p v-if="check.domains.except?.length" class="mt-1 text-xs text-slate-500">except {{ check.domains.except.join(', ') }}</p>
            </dd>
          </template>
          <dt class="text-slate-500">VPN DNS</dt>
          <dd>
            {{ way.dns ? 'Yes' : 'No' }}
            <span v-if="check.dns.length" class="ml-1 font-mono text-xs text-slate-500">{{ check.dns.join(', ') }}</span>
          </dd>
          <dt class="text-slate-500">Connected</dt>
          <dd>
            <span v-if="s.since" :title="utc(s.since)">{{ ago(s.since) }}</span>
            <span v-else class="text-slate-500">not yet</span>
          </dd>
          <dt class="text-slate-500">Traffic</dt>
          <dd class="font-mono text-xs" title="↓ to the client, ↑ from it. Refresh while the client pings: ↑ grows if its packets arrive, ↓ if replies go back">
            ↓{{ bytes(s.out) }} ({{ rate(s.rate_out) }}) ↑{{ bytes(s.in) }} ({{ rate(s.rate_in) }})
          </dd>
        </dl>
      </section>

      <section class="card p-4">
        <h2 class="mb-3 text-sm font-semibold" title="The drop counters are for the whole gateway: refresh while the client pings and see which one grows">Firewall</h2>
        <dl class="grid grid-cols-[minmax(0,1fr)_auto] gap-x-3 gap-y-2 text-sm sm:grid-cols-[12rem_minmax(0,1fr)]">
          <dt class="text-slate-500">Entry</dt>
          <dd>
            <StateChip :state="check.firewall.present ? 'ok' : 'bad'">{{ check.firewall.present ? 'present' : 'missing' }}</StateChip>
            <span v-if="check.firewall.chain" class="ml-2 hidden font-mono text-xs text-slate-500 sm:inline">{{ check.firewall.chain }}</span>
            <p v-if="check.firewall.error" class="text-xs text-red-700 dark:text-red-300">{{ check.firewall.error }}</p>
          </dd>
          <dt class="text-slate-500">Routing mark</dt>
          <dd class="font-mono">{{ check.firewall.mark || '—' }}</dd>
          <dt class="text-slate-500">Accepted</dt>
          <dd>
            <span :title="check.firewall.accepted ? 'All sessions of this profile' : undefined">{{ check.firewall.accepted || '—' }}</span>
          </dd>
          <template v-for="c in check.counters" :key="c.name">
            <dt class="text-slate-500">{{ c.name }}</dt>
            <dd>{{ c.packets }} packets</dd>
          </template>
        </dl>
      </section>
    </div>

    <section class="card mt-4 overflow-x-auto">
      <div class="flex flex-wrap items-center justify-between gap-2 p-4 pb-2">
        <h2 class="text-sm font-semibold" title="How this gateway forwards the client's packets; hover a route for the kernel's details. Beyond it, the node offering a network must allow them">Destinations</h2>
        <form class="flex gap-2" @submit.prevent="ask">
          <input v-model="dst" class="input w-56 font-mono" placeholder="192.0.2.10" aria-label="Address to check" />
          <button class="btn-secondary">Check</button>
        </form>
      </div>
      <table class="data-table hidden md:table">
        <thead>
          <tr>
            <th>Destination</th>
            <th>Allowed</th>
            <th>Goes</th>
            <th title="The source address the destination sees, asked from the delivering node">Seen as</th>
            <th>Result</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="d in check.dests" :key="d.domain ?? d.net ?? d.addr">
            <td>
              <span class="font-mono" :title="d.net ? `checked with ${d.addr}` : undefined">{{ d.domain || d.net || d.addr }}</span>
              <p class="text-xs text-slate-500">{{ d.label }}</p>
            </td>
            <td><StateChip :state="d.allowed ? 'ok' : 'bad'">{{ d.allowed ? 'yes' : 'no' }}</StateChip></td>
            <td :title="d.tech">
              {{ d.path }}
              <StateChip v-if="d.node" :state="d.node_up ? 'ok' : 'bad'" class="ml-1">{{ d.node_up ? 'up' : 'down' }}</StateChip>
              <p v-if="d.note" class="text-xs text-slate-500">{{ d.note }}</p>
              <p v-if="d.node_rx" class="text-xs text-slate-500" title="Last packet from it">{{ ago(d.node_rx) }}</p>
            </td>
            <td class="min-w-64">
              <SeenList v-if="d.seen_as?.length" :seen="d.seen_as" compact />
              <span v-else class="text-xs text-slate-500">—</span>
            </td>
            <td>
              <StateChip :state="d.ok ? 'ok' : 'bad'">{{ d.ok ? 'ok' : 'problem' }}</StateChip>
              <p v-if="d.verdict" class="text-xs text-red-700 dark:text-red-300">{{ d.verdict }}</p>
            </td>
          </tr>
          <tr v-if="!check.dests.length">
            <td colspan="5" class="py-6 text-center text-slate-500">None.</td>
          </tr>
        </tbody>
      </table>
      <div class="space-y-2 px-4 pb-4 md:hidden">
        <div v-for="d in check.dests" :key="d.domain ?? d.net ?? d.addr" class="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
          <p class="flex flex-wrap items-center gap-1.5">
            <span class="font-mono text-xs font-medium">{{ d.domain || d.net || d.addr }}</span>
            <StateChip :state="d.ok ? 'ok' : 'bad'">{{ d.ok ? 'ok' : 'problem' }}</StateChip>
            <StateChip v-if="!d.allowed" state="bad">not allowed</StateChip>
          </p>
          <p class="mt-1 text-xs text-slate-500">{{ d.label }}</p>
          <p class="mt-1">{{ d.path }}</p>
          <p v-if="d.verdict" class="mt-1 text-xs text-red-700 dark:text-red-300">{{ d.verdict }}</p>
        </div>
        <p v-if="!check.dests.length" class="py-6 text-center text-slate-500">None.</p>
      </div>
    </section>
  </template>
</template>

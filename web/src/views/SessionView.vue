<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import Icon from '@/components/Icon.vue'
import SeenList from '@/components/SeenList.vue'
import RuleSummary from '@/components/RuleSummary.vue'
import type { Profile } from '@/api/access'
import { access, type SessionCheck } from '@/api/access'
import { act } from '@/lib/actions'
import { ago, bytes, proto, rate, utc } from '@/lib/format'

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
// rulesOf: the profile has rules of the user's own.
const rulesOf = (p?: Profile) => !!p && (!!p.names?.length || !!p.excluded?.length || !!p.only)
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
  <PageHeader :title="`Session ${ip}`" :subtitle="s ? `${s.login} · ${proto(s.proto)} · from ${s.from}` : undefined">
    <template #chips>
      <StateChip v-if="s" :state="s.state === 'active' ? 'ok' : 'warn'">{{ s.state === 'active' ? 'connected' : 'connecting' }}</StateChip>
      <StateChip v-if="check" :state="problems ? 'bad' : 'ok'">{{ problems ? `${problems} with a problem` : 'traffic flows' }}</StateChip>
    </template>
    <template #actions>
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
        <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-2 text-sm">
          <dt class="text-slate-500">User</dt>
          <dd>
            <RouterLink v-if="!s.emergency" :to="{ name: 'user', params: { name: s.user } }" class="hover:underline">{{ s.user }}</RouterLink>
            <template v-else>{{ s.user }} <span class="chip">emergency</span></template>
            <span v-if="s.group" class="ml-1 text-slate-500">group {{ s.group }}</span>
          </dd>
          <dt class="text-slate-500">State</dt>
          <dd>
            <template v-if="s.since"><span :title="utc(s.since)">connected {{ ago(s.since) }}</span></template>
            <template v-else>the client has not finished connecting; the address is released after 2 minutes</template>
          </dd>
          <dt class="text-slate-500">Traffic</dt>
          <dd>
            received {{ bytes(s.in) }} ({{ rate(s.rate_in) }}) · sent {{ bytes(s.out) }} ({{ rate(s.rate_out) }})
            <p class="text-xs text-slate-500">Refresh while the client pings: received grows if its packets arrive, sent if replies go back.</p>
          </dd>
          <dt class="text-slate-500">Networks</dt>
          <dd class="flex flex-wrap gap-1">
            <span v-if="s.full_tunnel" class="chip">all traffic</span>
            <template v-else-if="s.current?.internet">
              <span class="chip">the internet</span>
              <span class="text-slate-500">less</span>
              <span v-for="n in s.current.excluded" :key="n" class="chip font-mono">{{ n }}</span>
              <span class="text-xs text-slate-500" :title="s.networks.join(', ')">({{ s.networks.length }} networks)</span>
            </template>
            <span v-for="n in s.networks" v-else :key="n" class="chip font-mono">{{ n }}</span>
            <span v-if="!s.full_tunnel && !s.networks.length" class="text-slate-500">none</span>
          </dd>
          <template v-if="check.domains">
            <dt class="text-slate-500">Domains</dt>
            <dd>
              <span class="flex flex-wrap gap-1"><span v-for="d in check.domains.include" :key="d" class="chip font-mono">{{ d }}</span></span>
              <p v-if="check.domains.except?.length" class="mt-1 text-xs text-slate-500">except {{ check.domains.except.join(', ') }}</p>
              <p class="text-xs text-slate-500">resolved with {{ check.domains.upstream?.join(', ') || "this gateway's resolvers" }} through {{ check.gateway }}</p>
            </dd>
          </template>
          <dt class="text-slate-500">Internet via</dt>
          <dd>{{ check.gateway }}</dd>
          <dt class="text-slate-500">DNS</dt>
          <dd>
            <span v-if="check.dns.length" class="font-mono">{{ check.dns.join(', ') }}</span>
            <span v-else class="text-slate-500">none (the client keeps its own)</span>
          </dd>
          <template v-if="rulesOf(s.routed ?? s.current)">
            <dt class="text-slate-500">Own rules</dt>
            <dd>
              <RuleSummary :p="(s.routed ?? s.current)!" />
              <p class="text-xs text-slate-500">as the client connected (its routes)</p>
            </dd>
          </template>
          <template v-if="s.routed">
            <dt class="text-slate-500">Rules changed</dt>
            <dd>
              <p class="text-amber-700 dark:text-amber-300">since the client connected: the firewall and the DNS server follow the new ones, the routes come with a reconnect</p>
              <RuleSummary v-if="s.current && rulesOf(s.current)" :p="s.current" />
              <p v-else class="text-xs text-slate-500">now: no own rules on this login</p>
            </dd>
          </template>
        </dl>
      </section>

      <section class="card p-4">
        <h2 class="mb-3 text-sm font-semibold">Firewall</h2>
        <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-2 text-sm">
          <dt class="text-slate-500">Entry</dt>
          <dd>
            <StateChip :state="check.firewall.present ? 'ok' : 'bad'">{{ check.firewall.present ? 'present' : 'missing' }}</StateChip>
            <span v-if="check.firewall.chain" class="ml-2 font-mono text-xs text-slate-500">{{ check.firewall.chain }}</span>
            <p v-if="check.firewall.error" class="text-xs text-red-700 dark:text-red-300">{{ check.firewall.error }}</p>
          </dd>
          <dt class="text-slate-500">Routing mark</dt>
          <dd class="font-mono">{{ check.firewall.mark || '—' }}</dd>
          <dt class="text-slate-500">Accepted</dt>
          <dd>
            {{ check.firewall.accepted || '—' }}
            <p v-if="check.firewall.accepted" class="text-xs text-slate-500">all sessions of this profile</p>
          </dd>
          <template v-for="c in check.counters" :key="c.name">
            <dt class="text-slate-500">{{ c.name }}</dt>
            <dd>{{ c.packets }} packets</dd>
          </template>
        </dl>
        <p class="mt-3 text-xs text-slate-500">The drop counters are for the whole gateway: refresh while the client pings and see which one grows.</p>
      </section>
    </div>

    <section class="card mt-4 overflow-x-auto">
      <div class="flex flex-wrap items-center justify-between gap-2 p-4 pb-2">
        <h2 class="text-sm font-semibold">Where its traffic goes</h2>
        <form class="flex gap-2" @submit.prevent="ask">
          <input v-model="dst" class="input w-56 font-mono" placeholder="another address, e.g. 10.4.0.10" aria-label="Address to check" />
          <button class="btn-secondary">Check</button>
        </form>
      </div>
      <table class="data-table">
        <thead>
          <tr>
            <th>Destination</th>
            <th>Allowed</th>
            <th>Goes</th>
            <th>Seen as</th>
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
              <p v-if="d.node_rx" class="text-xs text-slate-500">last packet from it {{ ago(d.node_rx) }}</p>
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
            <td colspan="5" class="py-6 text-center text-slate-500">No networks to check: give an address above.</td>
          </tr>
        </tbody>
      </table>
      <p class="p-4 pt-2 text-xs text-slate-500">How this gateway forwards the client's packets; hover a route for the kernel's details. Beyond it, the node offering a network must allow them. Seen as: the source address the destination sees, asked from the delivering node.</p>
    </section>
  </template>
</template>

<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import LoginsTable from '@/components/LoginsTable.vue'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import TrafficChart from '@/components/TrafficChart.vue'
import { access, type JournalEntry, type PastSession, type TrafficBucket, type UserDetail, type UserTraffic } from '@/api/access'
import { act } from '@/lib/actions'
import { ago, bytes, proto, rate, utc, when } from '@/lib/format'
import type { LoginView } from '@/lib/rules'
import { useTab } from '@/lib/tabs'

// A user: identity, the logins with their networks, traffic, sessions and
// what the journal says about them.
const route = useRoute()
const name = computed(() => String(route.params.name))
const user = ref<UserDetail | null>(null)
const error = ref('')
const traffic = ref<UserTraffic | null>(null)
const history = ref<PastSession[] | null>(null)
const journal = ref<JournalEntry[] | null>(null)

const tabs = computed(() => [
  { id: 'overview', title: 'Overview' },
  { id: 'networks', title: 'Networks', count: user.value?.logins.length },
  { id: 'traffic', title: 'Traffic' },
  { id: 'sessions', title: 'Sessions', count: user.value?.live.length || undefined },
  { id: 'activity', title: 'Activity' },
])
const { active } = useTab(() => tabs.value.map((t) => t.id))

async function load() {
  try {
    user.value = await access.user(name.value)
    error.value = ''
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  }
}

// A tab's data is fetched when the tab is opened.
async function loadTab(tab: string) {
  try {
    if (tab === 'traffic') traffic.value = await access.userTraffic(name.value)
    if (tab === 'sessions') history.value = (await access.userSessions(name.value)).sessions
    if (tab === 'activity') journal.value = (await access.journal(`user=${encodeURIComponent(name.value)}&limit=30`)).entries
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  }
}
watch(name, () => {
  user.value = traffic.value = history.value = journal.value = null
  void load()
  void loadTab(active.value)
}, { immediate: true })
watch(active, (t) => void loadTab(t))

// Each node's share: the user's traffic counted where their sessions ran.
const sum = (bs: TrafficBucket[]) => bs.reduce((a, b) => ({ in: a.in + b.in, out: a.out + b.out }), { in: 0, out: 0 })
const byNode = computed(() =>
  (traffic.value?.nodes ?? [])
    .map((n) => ({ node: n.node, hour: sum(n.minutes), day: sum(n.hours.slice(-24)), month: sum(n.days) }))
    .filter((n) => n.month.in + n.month.out > 0), // nodes the user signed in to but sent nothing through
)

const u = computed(() => user.value)
const problems = computed(() => (u.value?.logins ?? []).filter((l) => l.error || l.profile?.warnings?.length).length)

async function revoke() {
  if (!u.value) return
  const ok = await act(
    { title: `Disconnect ${u.value.name} everywhere?`, detail: 'Every session of the user ends and the VPN password is revoked; a new one comes with the next portal sign-in.', action: 'Disconnect user', danger: true },
    () => access.revoke(name.value),
  )
  if (ok) void load()
}
const disconnect = async (addr: string) => {
  if (await act({ title: `Disconnect ${addr}?`, action: 'Disconnect', danger: true }, () => access.disconnect(addr))) setTimeout(load, 1000)
}
// The logins as the portal shows them, read-only.
const loginRows = computed<LoginView[]>(() =>
  (u.value?.logins ?? []).map((l) => {
    const p = l.profile
    return {
      login: l.login, group: l.group ?? '', error: l.error, networks: p?.networks ?? [], domains: p?.domains, except: p?.except,
      dns: p?.dns, domain: p?.domain, full_tunnel: p?.full_tunnel, internet: p?.internet, only: p?.only, excluded: p?.excluded,
      names: p?.names, own_dns: p?.own_dns, dns_gateway: p?.dns_gateway, exit: p?.internet || p?.dns_gateway ? p.gateway || l.default : undefined,
      bypass: l.bypass, reconnect: l.reconnect, notes: l.notes, warnings: p?.warnings,
    }
  }),
)
const hasRules = computed(() => !!u.value && (!!u.value.rules.exclude?.length || !!u.value.rules.logins?.length))
async function resetRules() {
  if (!u.value) return
  const ok = await act(
    { title: `Reset ${u.value.name}'s own rules?`, detail: 'Every login gets what its group gives again. Live sessions take it at once; their routes change with a reconnect.', action: 'Reset rules', danger: true },
    () => access.resetRules(name.value),
  )
  if (ok) void load()
}
const levelClass = (l: string) => (l === 'error' ? '!bg-red-100 dark:!bg-red-900/50' : l === 'warn' ? '!bg-amber-100 dark:!bg-amber-900/50' : '')
</script>

<template>
  <PageHeader :title="name" :subtitle="u ? [u.full_name, u.email].filter(Boolean).join(' · ') : undefined">
    <template #chips>
      <template v-if="u">
        <StateChip :state="u.status === 'active' ? 'ok' : u.status === 'revoked' ? 'bad' : ''">{{ u.status === 'active' ? 'password active' : u.status === 'revoked' ? 'revoked' : 'no password' }}</StateChip>
        <StateChip v-if="u.live.length" state="ok">online</StateChip>
        <StateChip v-if="u.admin">admin</StateChip>
        <StateChip v-if="u.idp_fail_since" state="warn">IdP failing</StateChip>
        <StateChip v-if="problems" state="warn">{{ problems }} logins with problems</StateChip>
      </template>
    </template>
    <template #actions>
      <button v-if="u?.status === 'active'" type="button" class="btn-danger" @click="revoke">Disconnect user</button>
    </template>
  </PageHeader>

  <p v-if="error" class="card mb-4 p-4 text-sm text-red-700 dark:text-red-300">
    {{ error }}
    <RouterLink :to="{ name: 'users' }" class="ml-2 underline">All users</RouterLink>
  </p>
  <p v-if="!u && !error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="u">
    <TabBar :tabs="tabs" />

    <template v-if="active === 'overview'">
      <div class="grid items-start gap-4 lg:grid-cols-2">
        <section class="card p-4">
          <h2 class="mb-3 text-sm font-semibold">Identity</h2>
          <dl class="grid grid-cols-[9rem_1fr] gap-x-3 gap-y-2 text-sm">
            <dt class="text-slate-500">Subject</dt>
            <dd class="font-mono text-xs wrap-anywhere">{{ u.sub }}</dd>
            <dt class="text-slate-500">VPN groups</dt>
            <dd class="flex flex-wrap gap-1">
              <RouterLink v-for="g in u.groups" :key="g" :to="{ name: 'group', params: { name: g } }" class="chip hover:underline">{{ g }}</RouterLink>
              <span v-if="!u.groups.length" class="text-slate-500">none</span>
            </dd>
            <dt class="text-slate-500">IdP groups</dt>
            <dd class="flex flex-wrap gap-1">
              <span v-for="g in u.idp_groups" :key="g" class="chip">{{ g }}</span>
              <span v-if="!u.idp_groups.length" class="text-slate-500">none</span>
            </dd>
            <dt class="text-slate-500">Portal sign-in</dt>
            <dd :title="utc(u.last_login)">{{ when(u.last_login) || 'never' }}</dd>
            <dt class="text-slate-500">Password issued</dt>
            <dd :title="utc(u.password_issued)">{{ when(u.password_issued) || '—' }}</dd>
            <dt class="text-slate-500">IdP session ends</dt>
            <dd :title="utc(u.session_ends)">{{ u.session_ends ? `${ago(u.session_ends)} · ${when(u.session_ends)}` : 'unknown' }}</dd>
            <dt class="text-slate-500">IdP check</dt>
            <dd>
              <span :title="utc(u.last_check)">{{ ago(u.last_check) || 'never' }}</span>
              <span v-if="u.last_check_ok && u.last_check_ok !== u.last_check" class="text-slate-500"> · last success {{ ago(u.last_check_ok) }}</span>
              <p v-if="u.last_check_error" class="text-xs text-amber-700 dark:text-amber-300">{{ u.last_check_error }}</p>
              <p v-if="u.idp_fail_since" class="text-xs text-amber-700 dark:text-amber-300">failing since {{ when(u.idp_fail_since) }}</p>
            </dd>
            <dt class="text-slate-500">Traffic</dt>
            <dd>24 hours {{ bytes(u.day[0]) }} / {{ bytes(u.day[1]) }} · 30 days {{ bytes(u.month[0]) }} / {{ bytes(u.month[1]) }}</dd>
          </dl>
        </section>

        <section class="card overflow-x-auto">
          <h2 class="p-4 pb-2 text-sm font-semibold">Connected now</h2>
          <table v-if="u.live.length" class="data-table">
            <thead>
              <tr>
                <th>Login</th>
                <th>Address</th>
                <th>Since</th>
                <th class="text-right">Rate</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in u.live" :key="s.addr">
                <td>
                  {{ s.login }}
                  <p class="text-xs text-slate-500">{{ proto(s.proto) }} from {{ s.from }}</p>
                </td>
                <td class="font-mono text-xs">
                  <RouterLink :to="{ name: 'session', params: { ip: s.addr } }" class="hover:underline">{{ s.addr }}</RouterLink>
                </td>
                <td :title="utc(s.since)">{{ s.since ? ago(s.since) : 'connecting' }}</td>
                <td class="text-right text-xs whitespace-nowrap">{{ rate(s.rate_in) }} in<br />{{ rate(s.rate_out) }} out</td>
                <td class="text-right">
                  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="disconnect(s.addr)">Disconnect</button>
                </td>
              </tr>
            </tbody>
          </table>
          <p v-else class="px-4 pb-4 text-sm text-slate-500">Not connected to this node.</p>
        </section>
      </div>
    </template>

    <template v-else-if="active === 'networks'">
      <p v-if="!u.logins.length" class="card p-6 text-sm text-slate-500">The identity provider gives this user no VPN networks.</p>
      <section class="card mb-4">
        <div class="flex flex-wrap items-start gap-3 p-4 pb-2">
          <div class="flex-1">
            <h2 class="text-sm font-semibold">Logins</h2>
            <p class="text-xs text-slate-500">What each login reaches with the user's own rules (set on the portal).</p>
          </div>
          <button v-if="hasRules" type="button" class="btn-danger !py-1 !text-xs" @click="resetRules">Reset rules</button>
        </div>
        <div v-if="hasRules" class="grid gap-3 px-4 pb-3 text-sm md:grid-cols-2">
          <div>
            <p class="mb-1 text-xs text-slate-500">Not through the VPN, every login</p>
            <span class="flex flex-wrap gap-1">
              <span v-for="x in u.rules.exclude ?? []" :key="x.entry" class="chip font-mono">{{ x.entry }}<template v-if="x.own_dns"> · own DNS</template></span>
              <span v-if="!u.rules.exclude?.length" class="text-slate-500">nothing</span>
            </span>
          </div>
          <div v-for="l in u.rules.logins ?? []" :key="l.group">
            <p class="mb-1 text-xs text-slate-500">Rules of <span class="font-mono">{{ l.group ? `${u.name}@${l.group}` : u.name }}</span></p>
            <span class="flex flex-wrap gap-1"><span v-for="e in l.entries" :key="e" class="chip font-mono">{{ e }}</span></span>
          </div>
        </div>
        <p v-else class="px-4 pb-3 text-sm text-slate-500">No own rules: every login gets what its group gives.</p>
        <LoginsTable :logins="loginRows" :notes="u.rule_notes" />
      </section>
      <h2 class="mb-2 text-sm font-semibold">Each login in detail</h2>
      <div class="grid items-start gap-4 xl:grid-cols-2">
        <section v-for="l in u.logins" :key="l.login" class="card p-4">
          <div class="mb-3 flex flex-wrap items-center gap-2">
            <h2 class="font-mono text-sm font-semibold">{{ l.login }}</h2>
            <span v-if="l.profile" class="chip">{{ l.profile.id }}</span>
            <StateChip v-if="l.error" state="bad">refused</StateChip>
          </div>
          <p v-if="l.error" class="text-sm text-red-700 dark:text-red-300">{{ l.error }}</p>
          <dl v-if="l.profile" class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-2 text-sm">
            <dt class="text-slate-500">Allowed</dt>
            <dd class="flex flex-wrap gap-1">
              <span v-if="l.profile.full_tunnel" class="chip">all traffic</span>
              <template v-else-if="l.profile.internet">
                <span class="chip">the internet</span>
                <span class="text-slate-500">less</span>
                <span v-for="n in l.profile.excluded" :key="n" class="chip font-mono">{{ n }}</span>
                <span class="text-xs text-slate-500" :title="l.profile.networks.join(', ')">({{ l.profile.networks.length }} networks)</span>
              </template>
              <span v-for="n in l.profile.internet && !l.profile.full_tunnel ? [] : l.profile.networks" :key="n" class="chip font-mono">{{ n }}</span>
              <span v-if="!l.profile.full_tunnel && !l.profile.networks.length" class="text-slate-500">nothing</span>
            </dd>
            <template v-if="l.profile.domains?.length">
              <dt class="text-slate-500">Domains</dt>
              <dd>
                <span class="flex flex-wrap gap-1"><span v-for="d in l.profile.domains" :key="d" class="chip font-mono">{{ d }}</span></span>
                <p v-if="l.profile.except?.length" class="mt-1 text-xs text-slate-500">except {{ l.profile.except.join(', ') }}</p>
                <p class="text-xs text-slate-500">
                  via {{ l.default }}; resolved with {{ l.profile.upstream?.join(', ') || "this gateway's resolvers" }}<template v-if="l.profile.domain_pool"> · domain pool {{ l.profile.domain_pool }}</template>
                </p>
              </dd>
            </template>
            <dt class="text-slate-500">Through the mesh</dt>
            <dd>
              <p v-for="v in l.via" :key="v" class="font-mono text-xs">{{ v }}</p>
              <span v-if="!l.via.length" class="text-slate-500">none of its networks is behind another node</span>
            </dd>
            <dt class="text-slate-500">Other traffic</dt>
            <dd>{{ l.default }}</dd>
            <template v-if="l.profile.dns.length && !l.profile.domains?.length">
              <dt class="text-slate-500">DNS</dt>
              <dd>
                <span class="font-mono">{{ l.profile.dns.join(', ') }} {{ l.profile.domain }}</span>
                <p v-if="l.profile.resolvers?.length" class="text-xs text-slate-500">
                  this gateway: excluded names leave from here; other names go to <span class="font-mono">{{ l.profile.resolvers.join(', ') }}</span> through the exit
                </p>
              </dd>
            </template>
            <dt class="text-slate-500">Address pool</dt>
            <dd>
              <span v-if="l.profile.client_pool" class="font-mono">{{ l.profile.client_pool }}</span>
              <span v-else class="text-slate-500">the site's pools</span>
            </dd>
            <template v-for="(n, p) in l.widened" :key="p">
              <dt class="text-slate-500">{{ proto(String(p)) }}</dt>
              <dd class="text-amber-700 dark:text-amber-300">{{ n }} widened {{ p === 'ikev2' ? 'traffic selectors' : 'routes' }} (over the limit); the firewall still enforces the exact networks</dd>
            </template>
            <template v-for="w in l.profile.warnings" :key="w">
              <dt class="text-slate-500">Warning</dt>
              <dd class="text-amber-700 dark:text-amber-300">{{ w }}</dd>
            </template>
          </dl>
        </section>
      </div>
      <details v-if="u.claim" class="card mt-4 p-4">
        <summary class="cursor-pointer text-sm font-semibold">The identity provider's routes claim</summary>
        <pre class="code mt-3 overflow-x-auto">{{ u.claim }}</pre>
      </details>
    </template>

    <template v-else-if="active === 'traffic'">
      <p v-if="!traffic" class="text-sm text-slate-500">Loading…</p>
      <template v-else>
        <div class="grid gap-4 xl:grid-cols-2">
          <TrafficChart title="Last hour" :buckets="traffic.minutes" minutes />
          <TrafficChart title="48 hours" :buckets="traffic.hours" />
          <TrafficChart title="30 days" :buckets="traffic.days" days class="xl:col-span-2" />
        </div>
        <section class="card mt-4 overflow-x-auto">
          <table class="data-table">
            <thead>
              <tr>
                <th>Node</th>
                <th>Last hour</th>
                <th>24 hours</th>
                <th>30 days</th>
              </tr>
            </thead>
            <tbody>
              <tr v-for="n in byNode" :key="n.node">
                <td>{{ n.node }}</td>
                <td v-for="(x, i) in [n.hour, n.day, n.month]" :key="i" class="whitespace-nowrap">↑ {{ bytes(x.in) }} · ↓ {{ bytes(x.out) }}</td>
              </tr>
              <tr v-for="(e, node) in traffic.errors" :key="node">
                <td>{{ node }}</td>
                <td colspan="3" class="text-slate-500">not available: {{ e }}</td>
              </tr>
            </tbody>
          </table>
          <p class="px-4 py-2 text-xs text-slate-500">Each node keeps the traffic of the sessions on it (by minute for two days, by hour for 40 days, by day for 400). ↑ from the user, ↓ to the user.</p>
        </section>
      </template>
    </template>

    <template v-else-if="active === 'sessions'">
      <p v-if="!history" class="text-sm text-slate-500">Loading…</p>
      <div v-else class="card overflow-x-auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Protocol</th>
              <th>Login</th>
              <th>From</th>
              <th>Address</th>
              <th>Start</th>
              <th>End</th>
              <th class="text-right">Received</th>
              <th class="text-right">Sent</th>
              <th>Reason</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="(s, i) in history" :key="i">
              <td>{{ proto(s.proto) }}</td>
              <td class="font-mono text-xs whitespace-nowrap">{{ s.login }}</td>
              <td class="font-mono text-xs">{{ s.from }}</td>
              <td class="font-mono text-xs">{{ s.addr }}</td>
              <td class="whitespace-nowrap" :title="utc(s.start)">{{ when(s.start) }}</td>
              <td class="whitespace-nowrap" :title="utc(s.end)">
                <template v-if="s.end">{{ when(s.end) }}</template>
                <StateChip v-else state="ok">on</StateChip>
              </td>
              <td class="text-right whitespace-nowrap">{{ bytes(s.in) }}</td>
              <td class="text-right whitespace-nowrap">{{ bytes(s.out) }}</td>
              <td class="text-xs text-slate-500">{{ s.reason }}</td>
            </tr>
            <tr v-if="!history.length">
              <td colspan="9" class="py-8 text-center text-slate-500">No sessions yet.</td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>

    <template v-else>
      <p v-if="!journal" class="text-sm text-slate-500">Loading…</p>
      <template v-else>
        <ul class="card divide-y divide-slate-200 overflow-hidden dark:divide-slate-800">
          <li v-for="e in journal" :key="e.id" class="flex flex-wrap items-baseline gap-x-3 gap-y-1 px-4 py-2 text-sm">
            <span class="w-36 shrink-0 text-slate-500" :title="utc(e.time)">{{ when(e.time) }}</span>
            <span class="chip font-mono whitespace-nowrap" :class="levelClass(e.level)">{{ e.event }}</span>
            <span class="min-w-0 flex-1 wrap-anywhere">{{ e.message }}</span>
          </li>
          <li v-if="!journal.length" class="px-4 py-8 text-center text-sm text-slate-500">Nothing in the journal.</li>
        </ul>
        <RouterLink :to="{ name: 'journal', query: { user: name } }" class="btn-secondary mt-3">The whole journal of {{ name }}</RouterLink>
      </template>
    </template>
  </template>
</template>

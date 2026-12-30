<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import LoginsGrid, { type ProfileLink } from '@/components/LoginsGrid.vue'
import PageHeader from '@/components/PageHeader.vue'
import SessionRows, { type SessionRow } from '@/components/SessionRows.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import TrafficChart from '@/components/TrafficChart.vue'
import { gateway, type Block } from '@/api/gateway'
import { access, type JournalEntry, type Login, type PastSession, type TrafficBucket, type UserDetail, type UserTraffic } from '@/api/access'
import { act } from '@/lib/actions'
import { ago, bytes, duration, proto, utc, when } from '@/lib/format'
import type { LoginView } from '@/lib/rules'
import { passwordEnd } from '@/lib/password'
import { liveRow, profileView } from '@/lib/sessions'
import { useTab } from '@/lib/tabs'

// A user: what the identity provider says, the logins with what each
// does and its profiles, sessions, traffic and the journal.
const route = useRoute()
const name = computed(() => String(route.params.name))
const user = ref<UserDetail | null>(null)
const error = ref('')
const traffic = ref<UserTraffic | null>(null)
const history = ref<PastSession[] | null>(null)
const journal = ref<JournalEntry[] | null>(null)

const tabs = computed(() => [
  { id: 'logins', title: 'Logins', count: user.value?.logins.length },
  { id: 'sessions', title: 'Sessions', count: user.value?.live.length || undefined },
  { id: 'traffic', title: 'Traffic' },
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
    { title: `Disconnect ${u.value.name} everywhere?`, detail: 'Every session of the user ends and the VPN password is revoked; a new one comes with the next portal sign-in.', action: 'Disconnect', danger: true },
    () => access.revoke(name.value),
  )
  if (ok) void load()
}
const disconnect = async (r: SessionRow) => {
  if (await act({ title: `Disconnect ${r.addr}?`, action: 'Disconnect', danger: true }, () => access.disconnect(r.addr))) setTimeout(load, 1000)
}

// The logins as the portal shows them, with every profile.
const loginOf = (login: string): Login | undefined => u.value?.logins.find((l) => l.login === login)
const loginRows = computed<LoginView[]>(() =>
  (u.value?.logins ?? []).map((l) => ({
    ...profileView(l.login, l.group ?? '', l.profile),
    error: l.error, exit: l.exit, exit_cc: l.exit_cc, bypass: l.bypass, reconnect: l.reconnect, notes: l.notes,
  })),
)
const kinds: Record<string, [string, string]> = {
  ovpn: ['.ovpn', 'OpenVPN, the login and password saved'],
  mikrotik: ['.rsc', 'MikroTik OpenVPN script (RouterOS 7.17+)'],
  ps1: ['.cmd', 'Windows IKEv2 setup'],
  mobileconfig: ['.mobileconfig', 'macOS and iOS IKEv2 profile'],
  sswan: ['.sswan', 'strongSwan app profile (Android)'],
  swanctl: ['.conf', 'swanctl.conf (Linux)'],
}
const profiles = (l: LoginView): ProfileLink[] =>
  (loginOf(l.login)?.downloads ?? []).map((k) => ({ text: kinds[k]?.[0] ?? k, label: kinds[k]?.[1] ?? k, href: access.downloadURL(name.value, k, l.login) }))
const live = computed(() => (u.value?.live ?? []).map((s) => s.login))
const liveRows = computed(() => (u.value?.live ?? []).map(liveRow))
const rulesOf = (group: string) => u.value?.rules.logins?.find((r) => (r.group ?? '').toLowerCase() === group.toLowerCase())
const hasRules = computed(() => !!u.value?.rules.logins?.length)
async function resetRules() {
  if (!u.value) return
  const ok = await act(
    { title: `Reset ${u.value.name}'s own rules?`, detail: 'Every login gets what its group gives again. Live sessions take it at once; their routes change with a reconnect.', action: 'Reset rules', danger: true },
    () => access.resetRules(name.value),
  )
  if (ok) void load()
}
const levelClass = (l: string) => (l === 'error' ? '!bg-red-100 dark:!bg-red-900/50' : l === 'warn' ? '!bg-amber-100 dark:!bg-amber-900/50' : '')
const pwEnd = computed(() => (u.value ? passwordEnd(u.value.password_expires, u.value.session_ends) : null))
// A block after wrong passwords: the user's own, or an address's that
// also stops the others there.
async function unblock(b: Block) {
  const what = b.key.startsWith('user:') ? name.value : b.key.replace(/^ip:/, '')
  if (await act({ title: `Unblock ${what}?`, detail: 'Its next sign-in is let through; failures count from zero again.', action: 'Unblock' }, () => gateway.unblock(b.key))) void load()
}
const left = (t?: string) => (t ? duration(Date.parse(t) - Date.now()) : '')
</script>

<template>
  <PageHeader :title="name">
    <template #chips>
      <template v-if="u">
        <StateChip v-if="u.live.length" state="ok">online</StateChip>
        <StateChip :state="u.status === 'active' ? '' : u.status === 'revoked' ? 'bad' : 'warn'">{{ u.status === 'active' ? 'password' : u.status === 'none' ? 'no password' : u.status }}</StateChip>
        <StateChip v-if="hasRules">own rules</StateChip>
        <StateChip v-if="u.admin">admin</StateChip>
        <StateChip v-if="u.permanent" state="warn" title="The password never ends and is not checked with the IdP">permanent</StateChip>
        <StateChip v-if="u.blocked_until" state="bad">blocked</StateChip>
        <StateChip v-if="u.idp_fail_since" state="warn">IdP failing</StateChip>
        <StateChip v-if="problems" state="warn">{{ problems }} with problems</StateChip>
      </template>
    </template>
    <template #actions>
      <button v-if="hasRules" type="button" class="btn-secondary" @click="resetRules">Reset rules</button>
      <button v-if="u?.status === 'active'" type="button" class="btn-danger" @click="revoke">Disconnect</button>
    </template>
  </PageHeader>

  <p v-if="error" class="card mb-4 p-4 text-sm text-red-700 dark:text-red-300">
    {{ error }}
    <RouterLink :to="{ name: 'users' }" class="ml-2 underline">All users</RouterLink>
  </p>
  <p v-if="!u && !error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="u">
    <div v-for="b in u.blocks" :key="b.key" class="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-red-300 bg-red-50 p-3 text-sm text-red-900 dark:border-red-800 dark:bg-red-900/30 dark:text-red-100">
      <span class="min-w-0 flex-1" :title="`${b.key}: since ${utc(b.since)}, until ${utc(b.until)}`">
        <template v-if="b.key.startsWith('user:')">VPN sign-in blocked until {{ when(b.until) }} ({{ left(b.until) }} left): {{ b.failures }} wrong passwords<template v-if="b.addrs.length"> from <span class="font-mono">{{ b.addrs.join(', ') }}</span></template>.</template>
        <template v-else>Address <span class="font-mono">{{ b.key.replace(/^ip:/, '') }}</span> blocked until {{ when(b.until) }} ({{ left(b.until) }} left): {{ b.failures }} wrong passwords, logins {{ b.logins.join(', ') }}.</template>
      </span>
      <button type="button" class="btn-secondary" @click="unblock(b)">Unblock</button>
    </div>
    <dl class="card mb-4 grid grid-cols-2 gap-x-4 gap-y-3 p-4 text-sm sm:grid-cols-3 lg:grid-cols-4 xl:grid-cols-9">
      <div v-if="u.full_name || u.email" class="col-span-2 sm:col-span-3 lg:col-span-2">
        <dt class="text-xs text-slate-500">Name</dt>
        <dd class="min-w-0 wrap-anywhere">
          {{ u.full_name }}
          <a v-if="u.email" :href="`mailto:${u.email}`" class="block text-xs text-slate-500 hover:underline">{{ u.email }}</a>
        </dd>
      </div>
      <div class="col-span-2 sm:col-span-3 lg:col-span-2">
        <dt class="text-xs text-slate-500">Groups</dt>
        <dd class="mt-0.5 flex flex-wrap gap-1">
          <RouterLink v-for="g in u.groups" :key="g" :to="{ name: 'group', params: { name: g } }" class="chip hover:underline">{{ g }}</RouterLink>
          <span v-if="!u.groups.length" class="text-slate-500">none</span>
        </dd>
      </div>
      <div>
        <dt class="text-xs text-slate-500">Signed in</dt>
        <dd :title="utc(u.last_login)">{{ u.last_login ? ago(u.last_login) : 'never' }}</dd>
      </div>
      <div>
        <dt class="text-xs text-slate-500">Password</dt>
        <dd :title="pwEnd?.byIdP ? `Issued ${utc(u.password_issued)}; ends with the IdP session` : `Issued ${utc(u.password_issued)}`">
          {{ u.status !== 'active' ? '—' : u.permanent ? 'permanent' : pwEnd ? `${left(new Date(pwEnd.at).toISOString())} left` : u.password_issued ? when(u.password_issued) : '—' }}
        </dd>
      </div>
      <div>
        <dt class="text-xs text-slate-500">IdP check</dt>
        <dd :title="u.last_check_error || utc(u.last_check)" :class="u.last_check_error ? 'text-amber-700 dark:text-amber-300' : ''">
          {{ u.last_check ? ago(u.last_check) : 'never' }}<template v-if="u.idp_fail_since"> · failing</template>
        </dd>
      </div>
      <div class="xl:col-span-2">
        <dt class="text-xs text-slate-500" title="↓ to the user, ↑ from them">24h · 30d</dt>
        <dd class="font-mono text-xs">↓{{ bytes(u.day[1]) }} ↑{{ bytes(u.day[0]) }}<br />↓{{ bytes(u.month[1]) }} ↑{{ bytes(u.month[0]) }}</dd>
      </div>
    </dl>

    <TabBar :tabs="tabs" />

    <template v-if="active === 'logins'">
      <p v-if="!u.logins.length" class="card p-6 text-sm text-slate-500">No VPN groups.</p>
      <div v-else class="md:card md:overflow-x-auto">
        <LoginsGrid :logins="loginRows" :live="live" :profiles="profiles">
          <template #details="{ login }">
            <dl v-if="loginOf(login.login)?.profile" class="grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5 text-sm">
              <template v-for="l in [loginOf(login.login)!]" :key="l.login">
                <dt class="text-slate-500">Profile</dt>
                <dd class="font-mono text-xs">{{ l.profile!.id }}</dd>
                <template v-if="rulesOf(l.group ?? '')">
                  <dt class="text-slate-500">Rules</dt>
                  <dd class="flex flex-wrap gap-1">
                    <span v-for="e in rulesOf(l.group ?? '')!.entries" :key="e" class="chip font-mono">{{ e }}</span>
                    <span v-if="rulesOf(l.group ?? '')!.own_dns" class="chip">no VPN DNS</span>
                  </dd>
                </template>
                <dt class="text-slate-500">Mesh</dt>
                <dd>
                  <p v-for="v in l.via" :key="v" class="font-mono text-xs">{{ v }}</p>
                  <span v-if="!l.via.length" class="text-slate-500">—</span>
                </dd>
                <dt class="text-slate-500">Other</dt>
                <dd>{{ l.default }}</dd>
                <template v-if="l.profile!.domains?.length">
                  <dt class="text-slate-500">Domains</dt>
                  <dd>
                    <span class="flex flex-wrap gap-1"><span v-for="d in l.profile!.domains" :key="d" class="chip font-mono">{{ d }}</span></span>
                    <p v-if="l.profile!.except?.length" class="mt-1 text-xs text-slate-500">except {{ l.profile!.except.join(', ') }}</p>
                    <p v-if="l.profile!.upstream?.length || l.profile!.domain_pool" class="text-xs text-slate-500">
                      <template v-if="l.profile!.upstream?.length">resolved with {{ l.profile!.upstream.join(', ') }}</template>
                      <template v-if="l.profile!.domain_pool"> · pool {{ l.profile!.domain_pool }}</template>
                    </p>
                  </dd>
                </template>
                <template v-if="l.profile!.dns.length">
                  <dt class="text-slate-500">DNS</dt>
                  <dd class="font-mono text-xs">
                    {{ l.profile!.dns.join(', ') }} {{ l.profile!.domain }}
                    <span v-if="l.profile!.resolvers?.length" class="text-slate-500" title="Names this gateway does not decide go to these through the exit"> · {{ l.profile!.resolvers.join(', ') }}</span>
                  </dd>
                </template>
                <dt class="text-slate-500">Pool</dt>
                <dd :class="l.profile!.client_pool ? 'font-mono text-xs' : 'text-slate-500'">{{ l.profile!.client_pool || 'site' }}</dd>
                <template v-for="(n, p) in l.widened" :key="p">
                  <dt class="text-slate-500">{{ proto(String(p)) }}</dt>
                  <dd class="text-amber-700 dark:text-amber-300" title="Over the protocol's limit; the firewall still enforces the exact networks">{{ n }} widened {{ p === 'ikev2' ? 'selectors' : 'routes' }}</dd>
                </template>
                <template v-if="l.bypass?.length">
                  <dt class="text-slate-500" title="Addresses of excluded names leaving around the exit now">Bypass</dt>
                  <dd class="font-mono text-xs">{{ l.bypass.join(', ') }}</dd>
                </template>
              </template>
            </dl>
            <p v-else class="text-sm text-slate-500">No profile.</p>
          </template>
        </LoginsGrid>
      </div>
      <details class="card mt-4 p-4 text-sm">
        <summary class="cursor-pointer font-semibold">IdP</summary>
        <dl class="mt-3 grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-1.5">
          <dt class="text-slate-500">Subject</dt>
          <dd class="font-mono text-xs wrap-anywhere">{{ u.sub }}</dd>
          <dt class="text-slate-500">Groups</dt>
          <dd class="flex flex-wrap gap-1">
            <span v-for="g in u.idp_groups" :key="g" class="chip">{{ g }}</span>
            <span v-if="!u.idp_groups.length" class="text-slate-500">none</span>
          </dd>
          <template v-if="u.last_check_error">
            <dt class="text-slate-500">Error</dt>
            <dd class="text-amber-700 dark:text-amber-300">{{ u.last_check_error }}</dd>
          </template>
          <template v-if="u.claim">
            <dt class="text-slate-500">Claim</dt>
            <dd><pre class="code overflow-x-auto">{{ u.claim }}</pre></dd>
          </template>
        </dl>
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
        </section>
      </template>
    </template>

    <template v-else-if="active === 'sessions'">
      <template v-if="u.live.length">
        <h2 class="mb-2 text-sm font-semibold">Now</h2>
        <div class="mb-4 md:card md:overflow-x-auto">
          <SessionRows :rows="liveRows" empty="None." @disconnect="disconnect" />
        </div>
        <h2 class="mb-2 text-sm font-semibold">History</h2>
      </template>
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
        <RouterLink :to="{ name: 'journal', query: { user: name } }" class="btn-secondary mt-3">Journal</RouterLink>
      </template>
    </template>
  </template>
</template>

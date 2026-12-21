<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import SeenList from '@/components/SeenList.vue'
import Icon from '@/components/Icon.vue'
import { access, type GroupDetail } from '@/api/access'
import { isDefault, mesh, type Trace } from '@/api/mesh'
import { session } from '@/api/session'
import { ago, plural, proto, utc } from '@/lib/format'
import { useTab } from '@/lib/tabs'

// A group: its VPN settings here (from its members' claims), its networks
// with their exit and how its clients are seen there, its members, and a
// what-if: may user@group (or the group alone) reach a destination, through
// which exit, seen as which address.
const route = useRoute()
const name = computed(() => String(route.params.name))
const g = ref<GroupDetail | null>(null)
const error = ref('')
const loading = ref(false)
async function load() {
  loading.value = true
  try {
    g.value = await access.group(name.value)
    error.value = ''
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  } finally {
    loading.value = false
  }
}
watch(name, load, { immediate: true })

const tabs = computed(() => [
  { id: 'overview', title: 'Overview', count: g.value?.problems.length || undefined },
  { id: 'networks', title: 'Networks', count: g.value?.routes.length },
  { id: 'members', title: 'Members', count: g.value?.members.length },
  { id: 'whatif', title: 'What if' },
])
const { active, open } = useTab(() => tabs.value.map((t) => t.id))

const node = computed(() => session.info?.node ?? '')
function exitText(t?: Trace): { state: 'ok' | 'warn' | 'bad' | ''; text: string } {
  if (!t) return { state: 'bad', text: 'not traced' }
  if (t.access === 'blocked') return { state: 'bad', text: 'blocked' }
  if (t.kind === 'drop') return { state: 'bad', text: 'dropped' }
  if (t.shared?.length) return { state: 'ok', text: `shared: ${t.shared.join(', ')}` }
  if (t.kind === 'host') return { state: 'ok', text: `${t.node}'s own routes` }
  return { state: 'ok', text: t.via ? `via ${t.via}` : `exit ${t.exit}` }
}

// --- what if ---
const who = ref('')
const dst = ref('')
const result = ref<Trace | null>(null)
const askError = ref('')
const asking = ref(false)
const client = computed(() => (who.value ? `${who.value}@${g.value?.name ?? name.value}` : `@${g.value?.name ?? name.value}`))
async function whatIf() {
  if (!dst.value.trim()) return
  asking.value = true
  askError.value = ''
  try {
    result.value = await mesh.trace({ node: '', client: client.value, dst: dst.value })
  } catch (err) {
    result.value = null
    askError.value = err instanceof Error ? err.message : String(err)
  } finally {
    asking.value = false
  }
}
function tryMember(user: string) {
  who.value = user
  open('whatif')
}
</script>

<template>
  <PageHeader :title="`Group ${name}`" :subtitle="g ? `settings from the claims of ${g.from}${g.from_at ? `, ${ago(g.from_at)}` : ''}` : undefined">
    <template #chips>
      <StateChip v-if="g">{{ plural(g.members.length, 'member') }}</StateChip>
      <StateChip v-if="g" :state="g.live.length ? 'ok' : ''">{{ plural(g.live.length, 'session') }}</StateChip>
      <StateChip v-if="g?.problems.length" state="warn">{{ plural(g.problems.length, 'problem') }}</StateChip>
    </template>
    <template #actions>
      <button type="button" class="btn-secondary" :disabled="loading" @click="load"><Icon name="refresh" class="!h-4 !w-4" />Refresh</button>
    </template>
  </PageHeader>

  <p v-if="error" class="card p-4 text-sm text-red-700 dark:text-red-300">
    {{ error }}
    <RouterLink :to="{ name: 'groups' }" class="ml-2 underline">All groups</RouterLink>
  </p>
  <p v-else-if="!g" class="text-sm text-slate-500">Loading…</p>
  <template v-else>
    <TabBar :tabs="tabs" />

    <template v-if="active === 'overview'">
      <div class="grid items-start gap-4 lg:grid-cols-2">
        <section class="card p-4">
          <h2 class="mb-3 text-sm font-semibold">Settings</h2>
          <p v-if="!g.profile" class="text-sm text-red-700 dark:text-red-300">{{ g.error || 'no settings' }}</p>
          <dl v-else class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-2 text-sm">
            <dt class="text-slate-500">Networks</dt>
            <dd class="font-mono text-xs">
              <span v-for="n in g.profile.networks" :key="n" class="mr-2 inline-block">{{ isDefault(n) ? 'internet' : n }}</span>
              <span v-if="g.profile.full_tunnel" class="chip font-sans">full tunnel</span>
              <p class="font-sans text-slate-500">vpnRoutes</p>
            </dd>
            <dt class="text-slate-500">Addresses</dt>
            <dd>
              <span v-for="s in g.pool_sources" :key="s.prefix + (s.proto ?? '')" class="mr-2 inline-block font-mono text-xs">{{ s.prefix }}<span v-if="s.proto" class="font-sans text-slate-500"> {{ proto(s.proto) }}</span></span>
              <p class="text-xs text-slate-500">{{ g.pool ? 'the group\'s vpnPool' : 'the site\'s pools (no vpnPool)' }}</p>
              <p v-if="g.pool_error" class="text-xs text-red-700 dark:text-red-300">{{ g.pool_error }}</p>
            </dd>
            <dt class="text-slate-500">DNS</dt>
            <dd class="font-mono text-xs">{{ g.profile.dns.join(', ') || '—' }}<span v-if="g.profile.domain" class="font-sans text-slate-500"> · search {{ g.profile.domain }}</span></dd>
            <dt class="text-slate-500">Gateway</dt>
            <dd class="font-mono text-xs">{{ g.profile.gateway || '—' }} <span class="font-sans text-slate-500">vpnGateway</span></dd>
            <dt class="text-slate-500">Exit rules</dt>
            <dd>
              <template v-for="r in g.rules" :key="r">
                <p class="font-mono text-xs">{{ r }}</p>
                <p v-for="p in g.rule_problems[r] ?? []" :key="p" class="text-xs text-amber-700 dark:text-amber-300">{{ p }}</p>
              </template>
              <span v-if="!g.rules.length" class="text-slate-500">none: the gateway's rules</span>
            </dd>
            <template v-if="g.profile.domains?.length">
              <dt class="text-slate-500">Domains</dt>
              <dd class="text-xs">
                <span class="font-mono">{{ g.profile.domains.join(', ') }}</span>
                <span v-if="g.profile.except?.length" class="text-slate-500"> · except {{ g.profile.except.join(', ') }}</span>
                <p class="text-slate-500">vpnDomains, through the domain proxy</p>
              </dd>
            </template>
          </dl>
          <p v-for="w in g.profile?.warnings ?? []" :key="w" class="mt-2 text-xs text-amber-700 dark:text-amber-300">{{ w }}</p>
        </section>
        <div class="space-y-4">
          <section class="card p-4">
            <h2 class="mb-2 text-sm font-semibold">Problems</h2>
            <p v-for="p in g.problems" :key="p" class="mb-1 rounded-md bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">{{ p }}</p>
            <p v-if="!g.problems.length" class="text-sm text-slate-500">None.</p>
          </section>
          <section class="card overflow-x-auto">
            <h2 class="p-4 pb-2 text-sm font-semibold">Sessions here</h2>
            <table v-if="g.live.length" class="data-table">
              <tbody>
                <tr v-for="s in g.live" :key="s.addr">
                  <td><RouterLink :to="{ name: 'session', params: { ip: s.addr } }" class="font-mono hover:underline">{{ s.addr }}</RouterLink></td>
                  <td>{{ s.user }}</td>
                  <td>{{ proto(s.proto) }}</td>
                  <td :title="utc(s.since)">{{ ago(s.since) }}</td>
                </tr>
              </tbody>
            </table>
            <p v-else class="px-4 pb-4 text-sm text-slate-500">No session of the group on this node.</p>
          </section>
        </div>
      </div>
    </template>

    <template v-else-if="active === 'networks'">
      <div class="card overflow-x-auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Network</th>
              <th>Exit</th>
              <th>Its clients are seen as</th>
              <th />
            </tr>
          </thead>
          <tbody>
            <tr v-for="r in g.routes" :key="r.network">
              <td class="align-top font-mono text-xs whitespace-nowrap">{{ isDefault(r.network) ? 'internet' : r.network }}</td>
              <td class="align-top">
                <StateChip :state="exitText(r.trace).state">{{ exitText(r.trace).text }}</StateChip>
                <p v-if="r.error" class="text-xs text-red-700 dark:text-red-300">{{ r.error }}</p>
                <p v-if="r.trace?.rule" class="mt-1 font-mono text-xs text-slate-500">{{ r.trace.rule }}</p>
              </td>
              <td class="min-w-72 align-top">
                <SeenList v-if="r.trace?.seen_as?.length" :seen="r.trace.seen_as" :exits="(r.trace.shared?.length ?? 0) > 1" compact />
                <span v-else class="text-xs text-slate-500">—</span>
              </td>
              <td class="text-right align-top">
                <RouterLink :to="{ name: 'trace', query: { node, client: `@${g.name}`, dst: isDefault(r.network) ? '1.1.1.1' : r.network } }" class="btn-secondary !px-2 !py-1 !text-xs">Trace</RouterLink>
              </td>
            </tr>
            <tr v-if="!g.routes.length">
              <td colspan="4" class="py-8 text-center text-slate-500">The group has no networks.</td>
            </tr>
          </tbody>
        </table>
      </div>
      <p class="mt-2 text-xs text-slate-500">Each network traced with its first address for a client of the group without a session: its address is one of the pool's; hover a hop for why it is translated or kept.</p>
    </template>

    <template v-else-if="active === 'members'">
      <div class="card overflow-x-auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>User</th>
              <th>VPN password</th>
              <th>Sessions</th>
              <th>user@{{ g.name }}</th>
              <th />
            </tr>
          </thead>
          <tbody>
            <tr v-for="m in g.members" :key="m.user">
              <td><RouterLink :to="{ name: 'user', params: { name: m.user } }" class="font-medium hover:underline">{{ m.user }}</RouterLink></td>
              <td><StateChip :state="m.active ? 'ok' : ''">{{ m.active ? 'active' : 'none' }}</StateChip></td>
              <td>{{ m.sessions || '' }}</td>
              <td class="text-xs">
                <span v-if="m.error" class="text-red-700 dark:text-red-300">{{ m.error }}</span>
                <span v-else class="text-slate-500">works</span>
              </td>
              <td class="text-right"><button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="tryMember(m.user)">What if</button></td>
            </tr>
          </tbody>
        </table>
      </div>
    </template>

    <template v-else-if="active === 'whatif'">
      <div class="grid items-start gap-4 xl:grid-cols-[24rem_minmax(0,1fr)]">
        <section class="card p-4">
          <form class="space-y-3" @submit.prevent="whatIf">
            <label class="field">
              <span class="font-medium">As</span>
              <select v-model="who" class="input">
                <option value="">the group alone (no particular user)</option>
                <option v-for="m in g.members" :key="m.user" :value="m.user">{{ m.user }}@{{ g.name }}</option>
              </select>
              <span class="text-xs text-slate-500">a user's live session gives its own address; otherwise the pool's</span>
            </label>
            <label class="field">
              <span class="font-medium">Destination</span>
              <input v-model="dst" class="input" placeholder="address, network or host name" autocomplete="off" spellcheck="false" />
            </label>
            <button type="submit" class="btn-primary" :disabled="asking || !dst.trim()">{{ asking ? 'Asking…' : 'What if' }}</button>
          </form>
        </section>
        <section v-if="result || askError" class="card p-4 text-sm" aria-live="polite">
          <p v-if="askError" class="text-red-700 dark:text-red-300">{{ askError }}</p>
          <template v-else-if="result">
            <div class="mb-3 flex flex-wrap items-center gap-1.5">
              <span class="font-mono">{{ result.dst }}</span>
              <span v-if="result.name" class="text-xs text-slate-500">{{ result.name }}</span>
              <StateChip v-if="result.access" :state="result.access === 'allowed' ? 'ok' : 'bad'">{{ result.access === 'allowed' ? `allowed by ${result.network}` : 'not in its vpnRoutes' }}</StateChip>
              <StateChip :state="exitText(result).state">{{ exitText(result).text }}</StateChip>
              <RouterLink :to="{ name: 'trace', query: { node, client, dst: result.dst } }" class="ml-auto text-xs hover:underline">open in Trace</RouterLink>
            </div>
            <p v-if="result.about" class="mb-2 text-xs text-slate-500">{{ result.about }}</p>
            <template v-if="result.seen_as?.length">
              <h3 class="mb-1 font-medium">Seen as</h3>
              <SeenList :seen="result.seen_as" :exits="(result.shared?.length ?? 0) > 1" />
            </template>
            <h3 class="mt-3 mb-1 font-medium">How {{ result.node }} decides</h3>
            <ol class="list-decimal space-y-1 pl-5 text-xs">
              <li v-for="(st, i) in result.steps" :key="i">{{ st }}</li>
            </ol>
          </template>
        </section>
      </div>
    </template>
  </template>
</template>

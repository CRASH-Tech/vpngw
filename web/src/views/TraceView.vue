<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import MeshMap from '@/components/MeshMap.vue'
import WayList from '@/components/WayList.vue'
import SeenList from '@/components/SeenList.vue'
import { isDefault, mesh, type MeshMap as Map, type Subjects, type Trace } from '@/api/mesh'
import { useStream } from '@/lib/live'

// Trace: where a client's traffic to a destination goes and why, as its
// ingress node decides it and as the exits say they deliver it. The query is
// in the address: ?node=<name>&client=<login or host>&dst=<address or name>.
const route = useRoute()
const router = useRouter()
const live = useStream<Map>('/api/mesh/map/stream', 'map')
const nodes = computed(() =>
  (live.data?.nodes ?? []).filter((n) => n.self || n.reachable).sort((a, b) => (a.self ? -1 : b.self ? 1 : a.name.localeCompare(b.name))),
)

const asked = computed(() => ({ node: String(route.query.node ?? ''), client: String(route.query.client ?? ''), dst: String(route.query.dst ?? '') }))
const form = ref({ ...asked.value })
watch(asked, (a) => (form.value = { ...a }))
watch(nodes, (ns) => {
  if (!form.value.node && ns.length) form.value.node = ns[0]!.name
}, { immediate: true })
const submit = () => void router.replace({ query: { node: form.value.node || undefined, client: form.value.client.trim() || undefined, dst: form.value.dst.trim() || undefined } })

// Who can be traced at the chosen node: its logins and routed hosts.
const subjects = ref<Record<string, Subjects | { error: string }>>({})
const keyOf = (name: string) => live.data?.nodes.find((n) => n.name.toLowerCase() === name.toLowerCase())?.key
watch(
  () => [form.value.node, live.data !== null] as const,
  async ([name]) => {
    const key = keyOf(name)
    if (!key || subjects.value[name]) return
    try {
      subjects.value = { ...subjects.value, [name]: await mesh.subjects(key) }
    } catch (err) {
      subjects.value = { ...subjects.value, [name]: { error: err instanceof Error ? err.message : String(err) } }
    }
  },
  { immediate: true },
)
const subj = computed(() => subjects.value[form.value.node])
const subjHint = computed(() => {
  const s = subj.value
  if (!s) return 'a VPN login of that node, or the address of a host routed through it'
  if ('error' in s) return `its logins are not available: ${s.error}`
  return `${s.logins.length ? `${s.logins.length} VPN login${s.logins.length > 1 ? 's' : ''}` : 'no VPN logins'}${s.groups?.length ? `; a group alone as @group (what-if)` : ''}${s.sources.length ? `; routed hosts: ${s.sources.join(', ')}` : ''} · empty: a client without group rules`
})

// The trace runs whenever the address asks for one.
const result = ref<Trace | null>(null)
const error = ref('')
const busy = ref(false)
watch(
  () => [asked.value.node, asked.value.client, asked.value.dst, live.data !== null] as const,
  async ([name, client, dst]) => {
    if (!name || (!client && !dst)) {
      result.value = null
      return
    }
    const key = keyOf(name)
    if (!key) {
      if (live.data) error.value = `no node ${name} that this node can reach`
      return
    }
    busy.value = true
    error.value = ''
    try {
      result.value = await mesh.trace({ node: key, client, dst })
    } catch (err) {
      result.value = null
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      busy.value = false
    }
  },
  { immediate: true },
)

const t = computed(() => result.value)
const verdict = computed(() => {
  const r = t.value
  if (!r) return null
  if (r.kind === 'drop') return { state: 'bad' as const, text: 'dropped' }
  if (r.shared?.length) return { state: 'ok' as const, text: `shared: ${r.shared.join(', ')}` }
  if (r.kind === 'host') return { state: 'ok' as const, text: `${r.node}'s own routes` }
  if (r.kind === 'node') return { state: 'ok' as const, text: `node ${r.exit}` }
  return { state: 'ok' as const, text: r.via ? `via ${r.via}` : `exit ${r.exit}` }
})
const inUse = computed(() => t.value?.exits.find((e) => e.role === 'in use'))
const roles: Record<string, { state: 'ok' | 'warn' | 'bad' | ''; text: string }> = {
  'in use': { state: 'ok', text: 'in use' },
  shares: { state: 'ok', text: 'shares the clients' },
  backup: { state: '', text: 'backup' },
  waiting: { state: 'warn', text: 'back, waiting out the failback hold' },
  down: { state: 'bad', text: 'down' },
  bypassed: { state: '', text: 'not used: a host route wins' },
}
const exitWay = (e: Trace['exits'][number]) =>
  e.self ? 'this node' : e.hop ? `of ${t.value?.node}'s host` : !e.reachable ? 'unreachable' : (e.path ?? []).length > 1 ? `${e.path!.length} hops` : 'direct'
function deliveryNote(dl: NonNullable<Trace['delivery']>[number]): string {
  if (dl.error) return dl.error
  let note = !dl.accepts ? (dl.reason ?? '') : dl.export ? `offers ${isDefault(dl.export) ? 'the internet' : dl.export}` : ''
  const r = dl.route ?? {}
  const where = r.error ? (r.prefix ? `route ${r.prefix} is ${r.error}` : `no route: ${r.error}`) : `sends it ${r.via ? `via ${r.via} ` : ''}on ${r.dev} (${r.prefix})`
  note = note ? `${note} · ${where}` : where
  return note
}
</script>

<template>
  <PageHeader title="Trace" subtitle="Where a client's traffic to a destination goes and why, as its node decides it and as the exits deliver it" />

  <div class="grid items-start gap-4 xl:grid-cols-[24rem_minmax(0,1fr)]">
    <div class="space-y-4">
      <section class="card p-4">
        <form class="space-y-3" @submit.prevent="submit">
          <label class="field">
            <span class="font-medium">From node</span>
            <select v-model="form.node" class="input">
              <option v-for="n in nodes" :key="n.key" :value="n.name">{{ n.name }}{{ n.self ? ' (this node)' : '' }}</option>
            </select>
            <span class="text-xs text-slate-500">where the client is connected or routed to</span>
          </label>
          <label class="field">
            <span class="font-medium">Client</span>
            <input v-model="form.client" class="input" list="trace-clients" placeholder="any client without group rules" autocomplete="off" spellcheck="false" />
            <datalist id="trace-clients">
              <option v-for="l in subj && 'logins' in subj ? subj.logins : []" :key="l" :value="l" />
              <option v-for="g in subj && 'groups' in subj ? (subj.groups ?? []) : []" :key="`@${g}`" :value="`@${g}`">group {{ g }}, no particular user</option>
            </datalist>
            <span class="text-xs text-slate-500">{{ subjHint }}</span>
          </label>
          <label class="field">
            <span class="font-medium">Destination</span>
            <input v-model="form.dst" class="input" placeholder="address, network or host name" autocomplete="off" spellcheck="false" />
            <span class="text-xs text-slate-500">empty: every way of the client</span>
          </label>
          <button type="submit" class="btn-primary" :disabled="busy || !form.node || (!form.client.trim() && !form.dst.trim())">{{ busy ? 'Tracing…' : 'Trace' }}</button>
        </form>
      </section>

      <section v-if="error || t || busy" class="card p-4 text-sm" aria-live="polite">
        <p v-if="busy" class="text-slate-500">Asking {{ asked.node }}…</p>
        <p v-else-if="error" class="text-red-700 dark:text-red-300">Not traced: {{ error }}</p>
        <template v-else-if="t && t.ways">
          <h2 class="mb-2 font-semibold">Every way of {{ t.subject }} from {{ t.node }}</h2>
          <p v-if="t.about" class="mb-2 text-xs text-slate-500">{{ t.about }}</p>
          <WayList :ways="t.ways" />
        </template>
        <template v-else-if="t">
          <div class="mb-3 flex flex-wrap items-center gap-1.5">
            <span class="font-mono">{{ t.dst }}</span>
            <span v-if="t.name" class="text-xs text-slate-500">{{ t.name }}</span>
            <StateChip v-if="t.access === 'blocked'" state="bad" title="not in the client's vpnRoutes">blocked</StateChip>
            <StateChip v-if="verdict" :state="verdict.state">{{ verdict.text }}</StateChip>
          </div>
          <dl class="grid grid-cols-[6rem_1fr] gap-x-3 gap-y-1.5">
            <dt class="text-slate-500">Client</dt>
            <dd>
              {{ t.subject }}
              <span v-if="t.about" class="block text-xs text-slate-500">{{ t.about }}</span>
            </dd>
            <template v-if="t.access">
              <dt class="text-slate-500">Access</dt>
              <dd>{{ t.access === 'allowed' ? `allowed by ${t.network}` : 'blocked: in none of its networks' }}</dd>
            </template>
            <template v-if="t.prefix || t.kind === 'host'">
              <dt class="text-slate-500">Network</dt>
              <dd class="font-mono text-xs">
                <template v-if="!t.prefix">none of the mesh</template>
                <template v-else-if="isDefault(t.prefix)">internet</template>
                <RouterLink v-else :to="{ name: 'networks', query: { q: t.prefix } }" class="hover:underline">{{ t.prefix }}</RouterLink>
              </dd>
            </template>
            <template v-if="t.rule || ['mesh', 'internet', 'drop'].includes(t.kind ?? '')">
              <dt class="text-slate-500">Rule</dt>
              <dd>
                <template v-if="t.rule">
                  <span class="font-mono text-xs">{{ t.rule }}</span>
                  <span class="text-xs text-slate-500"> {{ t.rule_from === 'gateway' ? 'TUNNEL_POLICY' : t.rule_from }}</span>
                </template>
                <template v-else>none (default)</template>
              </dd>
            </template>
            <template v-if="inUse && !inUse.self && !inUse.hop">
              <dt class="text-slate-500">Path</dt>
              <dd>{{ inUse.reachable ? [t.node, ...(inUse.path ?? [])].join(' → ') : 'none now' }}</dd>
            </template>
            <template v-if="t.denied?.length">
              <dt class="text-slate-500">Never</dt>
              <dd>{{ t.denied.join(', ') }}</dd>
            </template>
          </dl>
          <template v-if="t.exits.length">
            <h3 class="mt-4 mb-1 font-medium">Exits</h3>
            <div v-for="e in t.exits" :key="e.node" class="mt-1 flex flex-wrap items-center gap-1.5">
              <RouterLink v-if="!e.self && !e.hop" :to="{ name: 'node', params: { name: e.node } }" class="hover:underline">{{ e.node }}</RouterLink>
              <span v-else>{{ e.node }}</span>
              <StateChip :state="roles[e.role]?.state">{{ roles[e.role]?.text ?? e.role }}</StateChip>
              <span class="text-xs text-slate-500">{{ exitWay(e) }}</span>
            </div>
          </template>
          <template v-if="t.seen_as?.length">
            <h3 class="mt-4 mb-1 font-medium">Seen as</h3>
            <p class="mb-1 text-xs text-slate-500">the source address {{ t.dst }} sees, hop by hop (hover a hop for why)</p>
            <SeenList :seen="t.seen_as" :exits="(t.shared?.length ?? 0) > 1" />
          </template>
          <h3 class="mt-4 mb-1 font-medium">How {{ t.node }} decides</h3>
          <ol class="list-decimal space-y-1 pl-5 text-xs">
            <li v-for="(st, i) in t.steps" :key="i">{{ st }}</li>
          </ol>
          <template v-if="t.delivery?.length">
            <h3 class="mt-4 mb-1 font-medium">At the exit</h3>
            <div v-for="dl in t.delivery" :key="dl.node" class="mt-2">
              <div class="flex flex-wrap items-center gap-1.5">
                {{ dl.node }}
                <StateChip :state="dl.error ? 'warn' : dl.accepts ? 'ok' : 'bad'">{{ dl.error ? 'not asked' : dl.accepts ? 'takes it' : 'refuses it' }}</StateChip>
              </div>
              <p class="text-xs text-slate-500">{{ deliveryNote(dl) }}</p>
            </div>
          </template>
        </template>
      </section>
    </div>

    <section v-if="live.data" class="card p-2">
      <MeshMap :map="live.data" nets fixed :trace="t" @select="() => {}" />
      <p class="px-2 pb-1 text-xs text-slate-500">The way in use dotted, backups dashed; the client's node ringed.</p>
    </section>
  </div>
</template>

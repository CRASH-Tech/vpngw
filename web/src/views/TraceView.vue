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
import { session } from '@/api/session'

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
// The form names nodes as the mesh does: none or this node's host name is
// this node.
const meshName = (name: string) =>
  !name || name.toLowerCase() === session.info?.node.toLowerCase() ? (nodes.value.find((n) => n.self)?.name ?? name) : name
const form = ref({ ...asked.value })
watch(asked, (a) => (form.value = { ...a, node: meshName(a.node) }))
watch(nodes, () => (form.value.node = meshName(form.value.node)), { immediate: true })
// Trace again on the same query too (the address does not change).
const again = ref(0)
function submit() {
  const query = { node: form.value.node || undefined, client: form.value.client.trim() || undefined, dst: form.value.dst.trim() || undefined }
  if (query.node === (route.query.node ?? undefined) && query.client === (route.query.client ?? undefined) && query.dst === (route.query.dst ?? undefined)) again.value++
  else void router.replace({ query })
}

// Who can be traced at the chosen node: its logins and routed hosts.
const subjects = ref<Record<string, Subjects | { error: string }>>({})
// A node by its mesh name; this node also by its host name (older links).
const keyOf = (name: string) =>
  live.data?.nodes.find((n) => n.name.toLowerCase() === name.toLowerCase() || (n.self && name.toLowerCase() === session.info?.node.toLowerCase()))?.key
watch(
  [() => form.value.node, () => live.data !== null] as const,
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
  if (!s) return 'A VPN login of that node, or a host routed through it'
  if ('error' in s) return `Its logins are not available: ${s.error}`
  return `${s.logins.length ? `${s.logins.length} VPN login${s.logins.length > 1 ? 's' : ''}` : 'No VPN logins'}${s.groups?.length ? '; @group: a group alone' : ''}${s.sources.length ? `; routed hosts: ${s.sources.join(', ')}` : ''}; empty: a client without group rules`
})

// The trace runs when the address asks for one, or the button again. Each
// value is watched by itself: a getter of an array would change with every
// update of the map, and trace again each time.
const result = ref<Trace | null>(null)
const error = ref('')
const busy = ref(false)
let last = 0 // the newest question: an answer to an older one is dropped
watch(
  [() => asked.value.node, () => asked.value.client, () => asked.value.dst, () => live.data !== null, again] as const,
  async ([name, client, dst, , n], [, , , , before]) => {
    const id = ++last
    busy.value = false
    error.value = ''
    if (n === before) result.value = null // another question; the same one keeps its answer until the new one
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
    try {
      const r = await mesh.trace({ node: key, client, dst })
      if (id === last) result.value = r
    } catch (err) {
      if (id !== last) return
      result.value = null
      error.value = err instanceof Error ? err.message : String(err)
    } finally {
      if (id === last) busy.value = false
    }
  },
  { immediate: true },
)

const t = computed(() => result.value)
const verdict = computed(() => {
  const r = t.value
  if (!r) return null
  if (r.kind === 'drop') return { state: 'bad' as const, text: 'dropped' }
  if (r.kind === 'host') return { state: 'ok' as const, text: `${r.node}'s own routes` }
  if (r.kind === 'node') return { state: 'ok' as const, text: `node ${r.exit}` }
  return { state: 'ok' as const, text: r.via ? `via ${r.via}` : `exit ${r.exit}` }
})
const inUse = computed(() => t.value?.exits.find((e) => e.role === 'in use'))
const roles: Record<string, { state: 'ok' | 'warn' | 'bad' | ''; text: string }> = {
  'in use': { state: 'ok', text: 'in use' },
  backup: { state: '', text: 'backup' },
  waiting: { state: 'warn', text: 'holding' },
  down: { state: 'bad', text: 'down' },
  bypassed: { state: '', text: 'not used' },
}
const roleTitles: Record<string, string> = { waiting: 'Back after it was down, waits out the failback hold', bypassed: 'A host route wins' }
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
  <PageHeader title="Trace" />

  <div class="grid items-start gap-4 xl:grid-cols-[24rem_minmax(0,1fr)]">
    <div class="space-y-4">
      <section class="card p-4">
        <form class="space-y-3" @submit.prevent="submit">
          <label class="field" title="Where the client is connected or routed">
            <span class="font-medium">Node</span>
            <select v-model="form.node" class="input">
              <option v-for="n in nodes" :key="n.key" :value="n.name">{{ n.name }}{{ n.self ? ' (this node)' : '' }}</option>
            </select>
          </label>
          <label class="field" :title="subjHint">
            <span class="font-medium">Client</span>
            <input v-model="form.client" class="input" list="trace-clients" placeholder="login, @group or host" autocomplete="off" spellcheck="false" />
            <datalist id="trace-clients">
              <option v-for="l in subj && 'logins' in subj ? subj.logins : []" :key="l" :value="l" />
              <option v-for="g in subj && 'groups' in subj ? (subj.groups ?? []) : []" :key="`@${g}`" :value="`@${g}`">group {{ g }}, no particular user</option>
            </datalist>
          </label>
          <label class="field" title="Empty: every way of the client">
            <span class="font-medium">Destination</span>
            <input v-model="form.dst" class="input" placeholder="192.0.2.10, example.com" autocomplete="off" spellcheck="false" />
          </label>
          <button type="submit" class="btn-primary" :disabled="busy || !form.node || (!form.client.trim() && !form.dst.trim())">{{ busy ? 'Tracing…' : 'Trace' }}</button>
        </form>
      </section>

      <section v-if="error || t || busy" class="card p-4 text-sm" aria-live="polite">
        <p v-if="busy && !t" class="text-slate-500">Asking {{ asked.node }}…</p>
        <p v-else-if="error" class="text-red-700 dark:text-red-300">Not traced: {{ error }}</p>
        <template v-else-if="t && t.ways">
          <h2 class="mb-2 font-semibold">{{ t.subject }} at {{ t.node }}</h2>
          <p v-if="t.about" class="mb-2 text-xs text-slate-500">{{ t.about }}</p>
          <WayList :ways="t.ways" />
        </template>
        <template v-else-if="t">
          <div class="mb-3 flex flex-wrap items-center gap-1.5">
            <span class="font-mono">{{ t.dst }}</span>
            <span v-if="t.name" class="text-xs text-slate-500">{{ t.name }}</span>
            <StateChip v-if="t.access === 'blocked'" state="bad" title="Not in the client's vpnRoutes">blocked</StateChip>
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
              <dd>{{ t.access === 'allowed' ? `allowed by ${t.network}` : 'blocked' }}</dd>
            </template>
            <template v-if="t.prefix || t.kind === 'host'">
              <dt class="text-slate-500">Network</dt>
              <dd class="font-mono text-xs">
                <template v-if="!t.prefix">not in the mesh</template>
                <template v-else-if="isDefault(t.prefix)">internet</template>
                <RouterLink v-else :to="{ name: 'networks', query: { q: t.prefix } }" class="hover:underline">{{ t.prefix }}</RouterLink>
              </dd>
            </template>
            <template v-if="t.gateway">
              <dt class="text-slate-500">vpnGateway</dt>
              <dd>
                <span class="font-mono text-xs">{{ t.gateway }}</span>
                <span v-if="t.gateway_from" class="ml-1.5 text-xs text-slate-500">{{ t.gateway_from }}</span>
                <StateChip v-if="t.fallback" state="warn" class="ml-1" title="It is down: the nearest internet exit in another country carries it">down</StateChip>
              </dd>
            </template>
            <template v-if="inUse && !inUse.self && !inUse.hop">
              <dt class="text-slate-500">Path</dt>
              <dd>{{ inUse.reachable ? [t.node, ...(inUse.path ?? [])].join(' → ') : 'none now' }}</dd>
            </template>
          </dl>
          <template v-if="t.exits.length">
            <h3 class="mt-4 mb-1 font-medium">Exits</h3>
            <div v-for="e in t.exits" :key="e.node" class="mt-1 flex flex-wrap items-center gap-1.5">
              <RouterLink v-if="!e.self && !e.hop" :to="{ name: 'node', params: { name: e.node } }" class="hover:underline">{{ e.node }}</RouterLink>
              <span v-else>{{ e.node }}</span>
              <StateChip :state="roles[e.role]?.state" :title="roleTitles[e.role]">{{ roles[e.role]?.text ?? e.role }}</StateChip>
              <span v-if="e.backup && e.role !== 'backup'" class="chip" title="It offers the network as a backup">backup</span>
              <span class="text-xs text-slate-500">{{ exitWay(e) }}</span>
            </div>
          </template>
          <template v-if="t.seen_as?.length">
            <h3 class="mt-4 mb-1 font-medium" :title="`The source address ${t.dst} sees, hop by hop; hover a hop for why`">Seen as</h3>
            <SeenList :seen="t.seen_as" />
          </template>
          <details class="mt-4">
            <summary class="cursor-pointer font-medium" :title="`How ${t.node} decides`">Steps</summary>
            <ol class="mt-1 list-decimal space-y-1 pl-5 text-xs">
              <li v-for="(st, i) in t.steps" :key="i">{{ st }}</li>
            </ol>
          </details>
          <template v-if="t.delivery?.length">
            <h3 class="mt-4 mb-1 font-medium">At the exit</h3>
            <div v-for="dl in t.delivery" :key="dl.node" class="mt-2">
              <div class="flex flex-wrap items-center gap-1.5">
                {{ dl.node }}
                <StateChip :state="dl.error ? 'warn' : dl.accepts ? 'ok' : 'bad'">{{ dl.error ? 'no answer' : dl.accepts ? 'takes it' : 'refuses it' }}</StateChip>
              </div>
              <p class="text-xs text-slate-500">{{ deliveryNote(dl) }}</p>
            </div>
          </template>
        </template>
      </section>
    </div>

    <section v-if="live.data" class="card p-2">
      <MeshMap :map="live.data" nets fixed :trace="t" @select="() => {}" />
      <p class="px-2 pb-1 text-xs text-slate-500">in use dotted · backup dashed · client's node ringed</p>
    </section>
  </div>
</template>

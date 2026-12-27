<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import CopyButton from '@/components/CopyButton.vue'
import { linkState, mesh, type Link, type LinkForm, type Links } from '@/api/mesh'
import { act } from '@/lib/actions'
import { ago, bytes, duration, ms, plural, pct, when } from '@/lib/format'
import { usePoll } from '@/lib/live'
import { readJoin } from '@/lib/join'

// Links: this node's neighbours with the live state of each link; joining
// the mesh with a join string; refused connections; links by hand.
const links = usePoll(() => mesh.links(), 5_000)
const d = computed<Links | null>(() => links.state.data)
const up = computed(() => d.value?.links.filter((l) => l.state === 'up' || l.state === 'degraded').length ?? 0)

// --- add a node: the Add node buttons (here, Nodes, Map) lead to #add ---
const route = useRoute()
const flash = ref(false)
async function showAdd() {
  await nextTick()
  document.getElementById('add')?.scrollIntoView({ behavior: 'smooth', block: 'start' })
  flash.value = true
  setTimeout(() => (flash.value = false), 1500)
}
watch(
  [() => route.hash, () => !!d.value] as const,
  ([hash, loaded]) => void (hash === '#add' && loaded && showAdd()),
  { immediate: true },
)

// --- join ---
const ttl = ref('1h')
const ttls = [
  { value: '1h', label: '1 hour' },
  { value: '24h', label: '1 day' },
  { value: '168h', label: '7 days' },
]
// Where the new node connects: suggested by the gateway (TUNNEL_PUBLIC_ENDPOINTS
// or VPN_HOSTNAME), set by the operator (behind a load balancer or NAT only
// they know it).
const inviteAddr = ref('')
const inviteAddrTouched = ref(false)
watch(
  () => d.value?.invite_endpoints,
  (v) => {
    if (v !== undefined && !inviteAddrTouched.value) inviteAddr.value = v
  },
  { immediate: true },
)
const created = ref<{ join: string; expires: string; to: string } | null>(null)
async function invite() {
  const to = inviteAddr.value.trim()
  await act(null, async () => {
    const r = await mesh.invite(ttl.value, to)
    created.value = { ...r, to }
    void links.reload()
  })
}
const revokeInvite = (key: string) => act({ title: 'Revoke the join string?', detail: 'Nobody can join with it any more.', action: 'Revoke', danger: true }, async () => {
  const r = await mesh.revokeInvite(key)
  void links.reload()
  return r
})
const joinString = ref('')
const joinInfo = computed(() => readJoin(joinString.value))
// The peer's address: the string's, or another one where this node reaches it.
const joinAddr = ref('')
watch(
  () => joinInfo.value?.endpoints.join(', ') ?? '',
  (v) => (joinAddr.value = v),
)
const joining = ref(false)
async function join() {
  joining.value = true
  const addr = joinAddr.value.trim()
  const own = joinInfo.value?.endpoints.join(', ') ?? ''
  const ok = await act(null, () => mesh.join(joinString.value, addr === own ? '' : addr))
  joining.value = false
  if (ok) {
    joinString.value = ''
    void links.reload()
  }
}

// --- by hand ---
const editing = ref<string | null>(null) // name of the link changed; '' a new one
const advanced = ref(false)
const empty = (): LinkForm & { name: string } => ({ name: '', public_key: '', endpoint: '', transport: '', keepalive: 0, disabled: false })
const form = ref(empty())
function edit(l: Link) {
  form.value = { name: l.name, public_key: l.public_key, endpoint: l.endpoint ?? '', transport: l.transport ?? '', keepalive: l.keepalive ?? 0, disabled: !!l.disabled }
  editing.value = l.name
  advanced.value = true
  setTimeout(() => document.getElementById('by-hand')?.scrollIntoView({ behavior: 'smooth' }))
}
function addKey(key: string) {
  form.value = { ...empty(), public_key: key }
  editing.value = ''
  advanced.value = true
  setTimeout(() => document.getElementById('by-hand')?.scrollIntoView({ behavior: 'smooth' }))
}
async function save() {
  const { name, ...f } = form.value
  if (await act(null, () => mesh.saveLink(name.trim(), { ...f, keepalive: Number(f.keepalive) || 0 }))) {
    form.value = empty()
    editing.value = null
    void links.reload()
  }
}
const toggle = async (l: Link) => {
  const detail = 'Traffic through it moves to other links, if there are any.' + (l.source === 'auto' ? ' The nodes stay apart until it is enabled again.' : '')
  if (await act(l.disabled ? null : { title: `Disable the link to ${l.name}?`, detail, action: 'Disable' }, () => mesh.toggleLink(l.name))) void links.reload()
}
const remove = async (l: Link) => {
  const detail =
    l.source === 'auto'
      ? 'Made by itself: while the node is in the mesh it comes back, so only a node that has left can be deleted. To keep the two nodes apart, disable it.'
      : 'The neighbour keeps its side; join again to link the nodes anew. While both nodes link with every node of the mesh, it comes back by itself.'
  if (await act({ title: `Delete the link to ${l.name}?`, detail, action: 'Delete', danger: true }, () => mesh.deleteLink(l.name))) void links.reload()
}
const remote = ref<{ name: string; config: string } | null>(null)
const showRemote = async (l: Link) => {
  await act(null, async () => {
    remote.value = await mesh.remote(l.name)
  })
}
const since = (t?: string) => (t ? duration(Date.now() - Date.parse(t)) : '')
// stateLine: RTT and how long it is up, or how long down.
function stateLine(l: Link): string {
  if (l.state === 'disabled') return ''
  if (l.connected) return [`RTT ${ms(l.rtt)}`, `loss ${pct(l.loss)}`, `up ${since(l.up_since)}`, l.reconnects ? plural(l.reconnects, 'reconnect') : ''].filter(Boolean).join(' · ')
  if (l.state === 'waiting' && !l.down_since) return 'waits for it'
  return [l.down_since ? `down ${since(l.down_since)}` : '', l.last_up ? `last up ${ago(l.last_up)}` : 'never up'].filter(Boolean).join(' · ')
}
</script>

<template>
  <PageHeader title="Links">
    <template #chips>
      <StateChip v-if="d" :state="up === d.links.length ? 'ok' : 'warn'">{{ up }} / {{ d.links.length }} up</StateChip>
      <StateChip v-if="d && !d.listens" title="TUNNEL_LISTEN is off: only this node connects">not listening</StateChip>
    </template>
    <template #actions>
      <RouterLink :to="{ name: 'map' }" class="btn-secondary">Map</RouterLink>
      <button v-if="d" type="button" class="btn-primary" @click="showAdd">Add node</button>
    </template>
  </PageHeader>

  <p v-if="links.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ links.state.error }}</p>
  <p v-if="!d && !links.state.error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="d">
    <p v-if="d.join_error" class="card mb-4 border-red-300 p-3 text-sm text-red-700 dark:border-red-800 dark:text-red-300">TUNNEL_JOIN failed: {{ d.join_error }}</p>

    <div class="card hidden overflow-x-auto md:block">
      <table class="data-table">
        <thead>
          <tr>
            <th>Neighbour</th>
            <th>State</th>
            <th>Address</th>
            <th class="text-right" title="↓ from it, ↑ to it">Traffic</th>
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="l in d.links" :key="l.name">
            <td class="align-top whitespace-nowrap" :title="`${l.iface}${l.mtu ? ` · MTU ${l.mtu}` : ''}`">
              <RouterLink :to="{ name: 'node', params: { name: l.name } }" class="font-medium hover:underline">{{ l.name }}</RouterLink>
              <span v-if="l.source === 'env'" class="chip ml-1" title="Set in the environment (TUNNEL_PEER_*)">env</span>
              <span v-else-if="l.source === 'auto'" class="chip ml-1" title="Made by itself: every node links with every other; its address follows the node's record">auto</span>
            </td>
            <td class="align-top">
              <div class="flex flex-wrap items-center gap-1.5">
                <StateChip :state="l.state === 'disabled' ? '' : linkState(l)">{{ l.state }}</StateChip>
                <span v-if="l.path_mtu" class="chip" title="Larger packets are lost on the path; found by itself">path MTU {{ l.path_mtu }}</span>
                <StateChip v-if="l.state !== 'disabled' && !l.interface_up && l.connected" state="warn">no interface</StateChip>
              </div>
              <p class="mt-1 text-xs text-slate-500">{{ stateLine(l) }}</p>
              <p v-if="!l.connected && l.state !== 'disabled' && l.last_error" class="mt-1 text-xs" :title="l.last_error.detail">{{ l.last_error.text }}</p>
              <p v-if="l.around?.length" class="mt-1 text-xs text-slate-500" title="No direct link now: the mesh carries the traffic through other nodes">via {{ l.around.slice(0, -1).join(' → ') }}</p>
            </td>
            <td class="align-top">
              <template v-if="l.endpoint">
                <div v-for="e in l.endpoints" :key="e.endpoint" class="font-mono text-xs whitespace-nowrap">
                  <span :class="e.current ? 'text-emerald-600' : 'text-transparent'" :title="e.current ? 'In use' : undefined">●</span> {{ e.endpoint }}
                  <p v-if="e.error" class="pl-4 font-sans text-slate-500" :title="e.error.detail">{{ e.error.text }}</p>
                </div>
                <div v-if="!l.endpoints.length" class="font-mono text-xs">{{ l.endpoint }}</div>
              </template>
              <p v-else-if="l.from" class="font-mono text-xs" title="It connects to this node">from {{ l.from }}</p>
              <p v-else class="text-xs text-slate-500">waits for it</p>
              <p v-if="l.via" class="mt-1 text-xs text-slate-500">{{ l.via }}{{ l.direction === 'in' ? ', it connected' : '' }}</p>
            </td>
            <td class="text-right align-top font-mono text-xs whitespace-nowrap">↓{{ bytes(l.rx) }} ↑{{ bytes(l.tx) }}</td>
            <td class="align-top">
              <div class="flex justify-end gap-1.5 whitespace-nowrap">
                <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" title="Its settings to link with this node by hand" @click="showRemote(l)">Other side</button>
                <template v-if="l.source === 'admin' || l.source === 'auto'">
                  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="edit(l)">Edit</button>
                  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="toggle(l)">{{ l.disabled ? 'Enable' : 'Disable' }}</button>
                  <button type="button" class="btn-danger !px-2 !py-1 !text-xs" @click="remove(l)">Delete</button>
                </template>
              </div>
            </td>
          </tr>
          <tr v-if="!d.links.length">
            <td colspan="5" class="py-8 text-center text-slate-500">No links.</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="space-y-3 md:hidden">
      <div v-for="l in d.links" :key="l.name" class="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
        <p class="flex flex-wrap items-center gap-1.5">
          <RouterLink :to="{ name: 'node', params: { name: l.name } }" class="font-medium hover:underline">{{ l.name }}</RouterLink>
          <span v-if="l.source !== 'admin'" class="chip">{{ l.source }}</span>
          <StateChip :state="l.state === 'disabled' ? '' : linkState(l)">{{ l.state }}</StateChip>
        </p>
        <p class="mt-1 text-xs text-slate-500">{{ stateLine(l) }}</p>
        <p v-if="!l.connected && l.state !== 'disabled' && l.last_error" class="mt-1 text-xs">{{ l.last_error.text }}</p>
        <dl class="mt-2 grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 gap-y-1">
          <dt class="text-slate-500">Address</dt>
          <dd class="font-mono text-xs wrap-anywhere">{{ l.endpoint || (l.from ? `from ${l.from}` : '—') }}</dd>
          <dt class="text-slate-500">Traffic</dt>
          <dd class="font-mono text-xs">↓{{ bytes(l.rx) }} ↑{{ bytes(l.tx) }}</dd>
        </dl>
        <div class="mt-2 flex flex-wrap gap-1.5">
          <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="showRemote(l)">Other side</button>
          <template v-if="l.source === 'admin' || l.source === 'auto'">
            <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="edit(l)">Edit</button>
            <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="toggle(l)">{{ l.disabled ? 'Enable' : 'Disable' }}</button>
            <button type="button" class="btn-danger !px-2 !py-1 !text-xs" @click="remove(l)">Delete</button>
          </template>
        </div>
      </div>
      <p v-if="!d.links.length" class="py-8 text-center text-slate-500">No links.</p>
    </div>

    <section v-if="remote" class="card mt-4 p-4">
      <div class="mb-2 flex items-center justify-between gap-2">
        <h2 class="text-sm font-semibold" title="Environment for it to link with this node by hand; a join string does this by itself">Other side: {{ remote.name }}</h2>
        <div class="flex gap-2">
          <CopyButton :text="remote.config" what="Settings" />
          <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="remote = null">Close</button>
        </div>
      </div>
      <pre class="code overflow-x-auto rounded-md bg-slate-50 p-3 dark:bg-slate-800/60">{{ remote.config }}</pre>
    </section>

    <div id="add" class="mt-4 grid scroll-mt-4 items-start gap-4 lg:grid-cols-2">
      <section class="card p-4 transition-shadow" :class="flash && 'ring-2 ring-accent'">
        <h2 class="mb-3 text-sm font-semibold" title="Paste it on the other vpngw (Links → Join a mesh, or TUNNEL_JOIN). It works once">Invite a node</h2>
        <template v-if="created">
          <p class="mb-2 text-sm text-emerald-700 dark:text-emerald-300" title="It is shown only now">Join string · until {{ when(created.expires) }}</p>
          <pre id="join-string" class="code mb-2 rounded-md bg-slate-50 p-3 wrap-anywhere whitespace-pre-wrap dark:bg-slate-800/60">{{ created.join }}</pre>
          <div class="flex gap-2">
            <CopyButton :text="created.join" what="Join string" />
            <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="created = null">Done</button>
          </div>
        </template>
        <p v-else-if="!d.can_invite" class="text-sm text-amber-700 dark:text-amber-300">Cannot invite: {{ d.cannot_invite }}.</p>
        <form v-else class="space-y-2" @submit.prevent="invite">
          <label class="block text-sm" title="Where the new node reaches this one, as it sees it: host:port, several by commas; tls:// or aead:// for another transport">
            <span class="mb-1 flex items-center gap-2 font-medium">
              Address of this node
              <button v-if="d.invite_endpoints && inviteAddr.trim() !== d.invite_endpoints" type="button" class="text-xs font-normal text-slate-500 underline" @click="(inviteAddr = d.invite_endpoints), (inviteAddrTouched = false)">{{ d.invite_endpoints }}</button>
            </span>
            <input v-model="inviteAddr" required spellcheck="false" autocomplete="off" class="input font-mono" placeholder="vpn.example.com:444" @input="inviteAddrTouched = true" />
          </label>
          <div class="flex gap-2">
            <select v-model="ttl" class="input max-w-48" aria-label="Valid for">
              <option v-for="t in ttls" :key="t.value" :value="t.value">valid {{ t.label }}</option>
            </select>
            <button type="submit" class="btn-primary whitespace-nowrap" :disabled="!inviteAddr.trim()">Create</button>
          </div>
        </form>
        <table v-if="d.invites.length" class="data-table mt-3">
          <tbody>
            <tr v-for="i in d.invites" :key="i.key">
              <td class="whitespace-nowrap">
                {{ ago(i.created_at) }}
                <span v-if="i.created_by" class="text-xs text-slate-500">by {{ i.created_by }}</span>
              </td>
              <td>
                <StateChip :state="i.state === 'pending' ? 'ok' : ''">{{ i.state }}</StateChip>
                <span v-if="i.state === 'pending'" class="ml-1 text-xs text-slate-500">until {{ when(i.expires_at) }}</span>
                <span v-else-if="i.state === 'used'" class="ml-1 text-xs">by <b>{{ i.used_by }}</b> {{ ago(i.used_at) }}</span>
              </td>
              <td class="text-right">
                <button v-if="i.state === 'pending'" type="button" class="btn-danger !px-2 !py-1 !text-xs" @click="revokeInvite(i.key)">Revoke</button>
              </td>
            </tr>
          </tbody>
        </table>
      </section>

      <section class="card p-4">
        <h2 class="mb-3 flex flex-wrap items-baseline gap-x-2 text-sm font-semibold">
          Join a mesh
          <span class="text-xs font-normal text-slate-500" title="NODE_NAME; it must be free in the mesh">as {{ d.node }}</span>
        </h2>
        <form class="space-y-2" @submit.prevent="join">
          <textarea v-model="joinString" rows="3" required spellcheck="false" autocomplete="off" class="input font-mono text-xs" placeholder="vpngw-join:…" aria-label="Join string" />
          <template v-if="joinInfo">
            <p class="text-xs text-slate-500">Through <b>{{ joinInfo.node }}</b> · until {{ when(joinInfo.expires.toISOString()) }}</p>
            <label class="block text-sm" :title="`Where this node reaches ${joinInfo.node}; kept as the link's address`">
              <span class="mb-1 block font-medium">Address of {{ joinInfo.node }}</span>
              <input v-model="joinAddr" required spellcheck="false" autocomplete="off" class="input font-mono" placeholder="host:port" />
            </label>
          </template>
          <button type="submit" class="btn-primary" :disabled="joining || !joinString.trim() || (!!joinInfo && !joinAddr.trim())">{{ joining ? 'Joining…' : 'Join' }}</button>
        </form>
      </section>
    </div>

    <section v-if="d.rejects.length" class="card mt-4 overflow-x-auto">
      <h2 class="p-4 pb-2 text-sm font-semibold" title="Connections this node turned down. “wrong node key”: the other side has another public key for this node">Refused</h2>
      <table class="data-table">
        <thead>
          <tr>
            <th>From</th>
            <th>Reason</th>
            <th>Key</th>
            <th class="text-right">Times</th>
            <th>Last</th>
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="r in d.rejects" :key="`${r.from} ${r.kind} ${r.key}`">
            <td class="font-mono text-xs whitespace-nowrap">{{ r.from }} <span class="text-slate-500">{{ r.transport }}</span></td>
            <td>{{ r.reason }}</td>
            <td class="max-w-56 font-mono text-xs wrap-anywhere">{{ r.key || '—' }}</td>
            <td class="text-right">{{ r.count }}</td>
            <td class="whitespace-nowrap">{{ ago(r.last) }}</td>
            <td class="text-right"><button v-if="r.key" type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="addKey(r.key)">Add as link</button></td>
          </tr>
        </tbody>
      </table>
    </section>

    <details id="by-hand" class="card mt-4 p-4" :open="advanced" @toggle="advanced = ($event.target as HTMLDetailsElement).open">
      <summary class="cursor-pointer text-sm font-semibold" title="Both sides need each other's public key. Also in the environment: TUNNEL_PEER_<NAME>_PUBLIC_KEY, _ENDPOINT, _TRANSPORT, _KEEPALIVE, _DISABLED">Link by hand</summary>
      <p v-if="editing && d.links.find((l) => l.name === editing)?.source === 'auto'" class="mt-3 text-sm text-amber-700 dark:text-amber-400">Saved here, it stops following the address {{ editing }} announces.</p>
      <form class="mt-3 grid gap-3 md:grid-cols-2" @submit.prevent="save">
        <label class="field" title="The neighbour's node name; its interface here is gp-<name>">
          <span class="font-medium">Name</span>
          <input v-model="form.name" class="input" required placeholder="dc1" :readonly="!!editing" />
        </label>
        <label class="field" :title="`host:port this node connects to, several tried in order; empty if it connects here${d.listens ? '' : ' (needs TUNNEL_LISTEN, now off)'}`">
          <span class="font-medium">Address</span>
          <input v-model="form.endpoint" class="input font-mono" placeholder="dc1.example.com:444" />
        </label>
        <label class="field md:col-span-2">
          <span class="font-medium">Public key</span>
          <input v-model="form.public_key" class="input font-mono" required autocomplete="off" spellcheck="false" />
        </label>
        <label class="field">
          <span class="font-medium">Transport</span>
          <select v-model="form.transport" class="input">
            <option value="">default ({{ d.default_transport }})</option>
            <option v-for="t in d.transports" :key="t" :value="t">{{ t }}</option>
          </select>
        </label>
        <label class="field" title="0: the default">
          <span class="font-medium">Keepalive, s</span>
          <input v-model.number="form.keepalive" class="input" type="number" min="0" />
        </label>
        <label class="flex items-center gap-2 self-center text-sm"><input v-model="form.disabled" type="checkbox" /> Disabled</label>
        <div class="flex gap-2 md:col-span-2">
          <button type="submit" class="btn-primary">{{ editing ? `Save ${editing}` : 'Add link' }}</button>
          <button v-if="editing !== null" type="button" class="btn-secondary" @click="(form = empty()), (editing = null)">Cancel</button>
        </div>
      </form>
    </details>
  </template>
</template>

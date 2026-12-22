<script setup lang="ts">
import { computed, nextTick, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import CopyButton from '@/components/CopyButton.vue'
import { linkState, mesh, type Link, type LinkForm, type Links } from '@/api/mesh'
import { session } from '@/api/session'
import { act } from '@/lib/actions'
import { ago, bytes, duration, ms, pct, when } from '@/lib/format'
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
  () => [route.hash, !!d.value] as const,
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
const empty = (): LinkForm & { name: string } => ({ name: '', public_key: '', endpoint: '', transport: '', psk: '', keepalive: 0, disabled: false })
const form = ref(empty())
function edit(l: Link) {
  form.value = { name: l.name, public_key: l.public_key, endpoint: l.endpoint ?? '', transport: l.transport ?? '', psk: '', keepalive: l.keepalive ?? 0, disabled: !!l.disabled }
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
</script>

<template>
  <PageHeader title="Links" subtitle="Tunnels of this node to its neighbours; nodes further away are reached through them">
    <template #chips>
      <StateChip v-if="d" :state="up === d.links.length ? 'ok' : 'warn'">{{ up }} / {{ d.links.length }} up</StateChip>
    </template>
    <template #actions>
      <RouterLink :to="{ name: 'map' }" class="btn-secondary">Map</RouterLink>
      <button v-if="d" type="button" class="btn-primary" @click="showAdd">Add node</button>
    </template>
  </PageHeader>

  <p v-if="links.state.error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ links.state.error }}</p>
  <p v-if="!d && !links.state.error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="d">
    <p v-if="d.join_error" class="card mb-4 border-red-300 p-3 text-sm text-red-700 dark:border-red-800 dark:text-red-300">Joining with TUNNEL_JOIN failed: {{ d.join_error }}</p>

    <div class="card overflow-x-auto">
      <table class="data-table">
        <thead>
          <tr>
            <th>Neighbour</th>
            <th>State</th>
            <th>Connection</th>
            <th class="text-right">Traffic</th>
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="l in d.links" :key="l.name">
            <td class="align-top">
              <RouterLink :to="{ name: 'node', params: { name: l.name } }" class="font-medium hover:underline">{{ l.name }}</RouterLink>
              <span v-if="l.source === 'env'" class="chip ml-1" title="Set in the environment (TUNNEL_PEER_*)">env</span>
              <span
                v-else-if="l.source === 'auto'"
                class="chip ml-1"
                title="Made by itself: every node of the mesh links with every other (TUNNEL_AUTO_LINKS), so no node depends on the one it joined through. Its address follows the node's record."
                >auto</span
              >
              <p class="font-mono text-xs text-slate-500">{{ l.iface }}{{ l.mtu ? ` · mtu ${l.mtu}` : '' }}</p>
            </td>
            <td class="align-top">
              <StateChip :state="l.state === 'disabled' ? '' : linkState(l)">{{ l.state }}</StateChip>
              <template v-if="l.connected">
                <p class="mt-1 text-xs text-slate-500" title="Round-trip time (smoothed) and probes lost over the last 30 s">RTT {{ ms(l.rtt) }} · loss {{ pct(l.loss) }}</p>
                <p v-if="l.path_mtu" class="mt-1">
                  <span class="chip" :title="`Larger packets are lost on the path: the link carries packets up to ${l.path_mtu} bytes, found by itself and kept for the next start.`">path MTU {{ l.path_mtu }} (found)</span>
                </p>
                <p class="mt-1 text-xs text-slate-500">up {{ since(l.up_since) }}{{ l.reconnects ? ` · ${l.reconnects} reconnects` : '' }}</p>
              </template>
              <template v-else-if="l.state !== 'disabled'">
                <p v-if="l.last_error" class="mt-1 text-xs" :title="l.last_error.detail">{{ l.last_error.text }}</p>
                <p v-else-if="l.state === 'waiting'" class="mt-1 text-xs text-slate-500">waits for the neighbour to connect</p>
                <p class="mt-1 text-xs text-slate-500">
                  {{ l.down_since ? `down ${since(l.down_since)}` : '' }}{{ l.last_up ? ` · last up ${ago(l.last_up)}` : ' · never connected' }}
                </p>
              </template>
              <p v-if="l.around?.length" class="mt-1 text-xs text-slate-500" title="No direct link now: the mesh carries the traffic through other nodes">
                reached through {{ l.around.slice(0, -1).join(' → ') }}
              </p>
              <p v-if="l.state !== 'disabled' && !l.interface_up && l.connected" class="mt-1"><StateChip state="warn">no interface</StateChip></p>
            </td>
            <td class="align-top">
              <template v-if="l.endpoint">
                <p class="text-xs text-slate-500">this node connects to</p>
                <div v-for="e in l.endpoints" :key="e.endpoint" class="font-mono text-xs whitespace-nowrap">
                  <span v-if="e.current" class="text-emerald-600" title="in use">●</span> {{ e.endpoint }}
                  <p v-if="e.error" class="font-sans text-slate-500" :title="e.error.detail">{{ e.error.text }}</p>
                </div>
                <div v-if="!l.endpoints.length" class="font-mono text-xs">{{ l.endpoint }}</div>
              </template>
              <template v-else>
                <p class="text-xs text-slate-500">{{ l.from ? 'connects from' : 'waits for the neighbour to connect' }}</p>
                <p v-if="l.from" class="font-mono text-xs">{{ l.from }}</p>
              </template>
              <p v-if="l.via" class="mt-1 text-xs text-slate-500">{{ l.via }}{{ l.direction === 'in' ? ', it connected' : '' }}</p>
            </td>
            <td class="text-right align-top whitespace-nowrap">
              ↓ {{ bytes(l.rx) }}
              <p class="text-xs text-slate-500">↑ {{ bytes(l.tx) }}</p>
            </td>
            <td class="align-top">
              <div class="flex justify-end gap-1.5 whitespace-nowrap">
                <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="showRemote(l)">Other side</button>
                <template v-if="l.source === 'admin' || l.source === 'auto'">
                  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="edit(l)">Edit</button>
                  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="toggle(l)">{{ l.disabled ? 'Enable' : 'Disable' }}</button>
                  <button type="button" class="btn-danger !px-2 !py-1 !text-xs" @click="remove(l)">Delete</button>
                </template>
              </div>
            </td>
          </tr>
          <tr v-if="!d.links.length">
            <td colspan="5" class="py-8 text-center text-slate-500">No links yet: invite a node or join a mesh below.</td>
          </tr>
        </tbody>
      </table>
    </div>

    <section v-if="remote" class="card mt-4 p-4">
      <div class="mb-2 flex items-center justify-between gap-2">
        <h2 class="text-sm font-semibold">Settings for the other side ({{ remote.name }})</h2>
        <div class="flex gap-2">
          <CopyButton :text="remote.config" what="Settings" />
          <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="remote = null">Close</button>
        </div>
      </div>
      <p class="mb-2 text-sm text-slate-500">Environment for {{ remote.name }} to link with this node by hand. A join string does all this by itself.</p>
      <pre class="code overflow-x-auto rounded-md bg-slate-50 p-3 dark:bg-slate-800/60">{{ remote.config }}</pre>
    </section>

    <div id="add" class="mt-4 grid scroll-mt-4 items-start gap-4 lg:grid-cols-2">
      <section class="card p-4 transition-shadow" :class="flash && 'ring-2 ring-accent'">
        <h2 class="mb-1 text-sm font-semibold">Invite a node</h2>
        <p class="mb-3 text-sm text-slate-500">A join string links another vpngw with this node: paste it there (Links → Join a mesh, or TUNNEL_JOIN). It works once; whoever has it can join the mesh until then.</p>
        <template v-if="created">
          <p class="mb-2 text-sm text-emerald-700 dark:text-emerald-300">Join string, valid until {{ when(created.expires) }}. It is shown only now.</p>
          <pre id="join-string" class="code mb-2 rounded-md bg-slate-50 p-3 wrap-anywhere whitespace-pre-wrap dark:bg-slate-800/60">{{ created.join }}</pre>
          <p class="mb-2 text-xs text-slate-500">The new node connects to <span class="font-mono">{{ created.to || d.invite_endpoints }}</span>.</p>
          <div class="flex gap-2">
            <CopyButton :text="created.join" what="Join string" />
            <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="created = null">Done</button>
          </div>
        </template>
        <p v-else-if="!d.can_invite" class="text-sm text-amber-700 dark:text-amber-300">This node cannot invite: {{ d.cannot_invite }}.</p>
        <form v-else class="space-y-2" @submit.prevent="invite">
          <label class="block text-sm">
            <span class="mb-1 block font-medium">Address to connect to</span>
            <input v-model="inviteAddr" required spellcheck="false" autocomplete="off" class="input font-mono" placeholder="host:port" @input="inviteAddrTouched = true" />
            <span class="mt-1 block text-xs text-slate-500">
              Where the new node reaches this one: its address as the other side sees it, e.g. the load balancer's or the public one behind NAT. host:port, several separated by commas; tls:// or aead:// for another transport.
              <template v-if="d.invite_endpoints && inviteAddr.trim() !== d.invite_endpoints">
                <button type="button" class="underline" @click="(inviteAddr = d.invite_endpoints), (inviteAddrTouched = false)">Use {{ d.invite_endpoints }}</button>
              </template>
            </span>
          </label>
          <div class="flex gap-2">
            <select v-model="ttl" class="input max-w-48" aria-label="Valid for">
              <option v-for="t in ttls" :key="t.value" :value="t.value">valid for {{ t.label }}</option>
            </select>
            <button type="submit" class="btn-primary whitespace-nowrap" :disabled="!inviteAddr.trim()">Create join string</button>
          </div>
        </form>
        <table v-if="d.invites.length" class="data-table mt-3">
          <thead>
            <tr>
              <th>Created</th>
              <th>State</th>
              <th />
            </tr>
          </thead>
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
        <h2 class="mb-1 text-sm font-semibold">Join a mesh</h2>
        <p class="mb-3 text-sm text-slate-500">Paste a join string from a node of the mesh (its Links page → Invite a node). This node connects to it and is linked with it; what each side offers is announced in the mesh.</p>
        <form class="space-y-2" @submit.prevent="join">
          <textarea v-model="joinString" rows="3" required spellcheck="false" autocomplete="off" class="input font-mono text-xs" placeholder="vpngw-join:…" aria-label="Join string" />
          <template v-if="joinInfo">
            <p class="text-xs text-slate-500">Joins through <b>{{ joinInfo.node }}</b>; the string is valid until {{ when(joinInfo.expires.toISOString()) }}.</p>
            <label class="block text-sm">
              <span class="mb-1 block font-medium">Peer address</span>
              <input v-model="joinAddr" required spellcheck="false" autocomplete="off" class="input font-mono" placeholder="host:port" />
              <span class="mt-1 block text-xs text-slate-500">Where this node reaches {{ joinInfo.node }}: from the string; change it if {{ joinInfo.node }} is reached here at another address. Kept as the link's address.</span>
            </label>
          </template>
          <button type="submit" class="btn-primary" :disabled="joining || !joinString.trim() || (!!joinInfo && !joinAddr.trim())">{{ joining ? 'Joining…' : 'Join' }}</button>
        </form>
        <p class="mt-2 text-xs text-slate-500">This node joins as <b>{{ d.node }}</b> (NODE_NAME); the name must be free in the mesh.</p>
      </section>
    </div>

    <section v-if="d.rejects.length" class="card mt-4 overflow-x-auto">
      <h2 class="p-4 pb-1 text-sm font-semibold">Refused connections</h2>
      <p class="px-4 pb-2 text-sm text-slate-500">Connection attempts this node turned down. A key unknown here may simply not be added yet; "wrong node key" means the other side has another public key for this node.</p>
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
      <summary class="cursor-pointer text-sm font-semibold">Advanced: a link by hand</summary>
      <p class="mt-2 mb-3 text-sm text-slate-500">
        A join string sets up keys and the PSK by itself; by hand both sides need each other's public key, and the PSK must match (TUNNEL_PSK by default).
        Links can also be declared in the environment: TUNNEL_PEER_&lt;NAME&gt;_PUBLIC_KEY, _ENDPOINT, _TRANSPORT, _PSK, _KEEPALIVE, _DISABLED.
      </p>
      <p v-if="editing && d.links.find((l) => l.name === editing)?.source === 'auto'" class="mb-3 text-sm text-amber-700 dark:text-amber-400">
        {{ editing }} was linked by itself. Saved here, the link is one set by hand: it keeps its key and no longer follows the address the node announces.
      </p>
      <form class="grid gap-3 md:grid-cols-2" @submit.prevent="save">
        <label class="field">
          <span class="font-medium">Name</span>
          <input v-model="form.name" class="input" required placeholder="dc1" :readonly="!!editing" />
          <span class="text-xs text-slate-500">The neighbour's node name; its interface here is gp-&lt;name&gt;.</span>
        </label>
        <label class="field">
          <span class="font-medium">Its address</span>
          <input v-model="form.endpoint" class="input font-mono" placeholder="dc1.example.com:444, tls://dc1-backup.example.com:8444" />
          <span class="text-xs text-slate-500">host:port if this node connects to it; several are tried in order. Empty if it connects here{{ d.listens ? '' : ' (needs TUNNEL_LISTEN, now off)' }}.</span>
        </label>
        <label class="field md:col-span-2">
          <span class="font-medium">Its public key</span>
          <input v-model="form.public_key" class="input font-mono" required autocomplete="off" spellcheck="false" />
        </label>
        <label class="field">
          <span class="font-medium">Transport</span>
          <select v-model="form.transport" class="input">
            <option value="">node default ({{ d.default_transport }})</option>
            <option v-for="t in d.transports" :key="t" :value="t">{{ t }}</option>
          </select>
        </label>
        <label class="field">
          <span class="font-medium">PSK</span>
          <input v-model="form.psk" class="input" type="password" autocomplete="new-password" :placeholder="editing ? 'keep the current one' : 'TUNNEL_PSK'" />
        </label>
        <label class="field">
          <span class="font-medium">Keepalive, seconds</span>
          <input v-model.number="form.keepalive" class="input" type="number" min="0" />
          <span class="text-xs text-slate-500">0: the default.</span>
        </label>
        <label class="flex items-center gap-2 self-center text-sm"><input v-model="form.disabled" type="checkbox" /> disabled</label>
        <div class="flex gap-2 md:col-span-2">
          <button type="submit" class="btn-primary">{{ editing ? `Save ${editing}` : 'Add link' }}</button>
          <button v-if="editing !== null" type="button" class="btn-secondary" @click="(form = empty()), (editing = null)">Cancel</button>
        </div>
      </form>
    </details>
    <p class="mt-2 text-xs text-slate-500">Updated every 5 seconds. {{ session.info?.node }} listens {{ d.listens ? 'for neighbours' : 'for nobody (TUNNEL_LISTEN is off)' }}.</p>
  </template>
</template>

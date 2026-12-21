<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import ConfirmHost from '@/components/ConfirmHost.vue'
import ConnectGuide from '@/components/ConnectGuide.vue'
import CopyButton from '@/components/CopyButton.vue'
import Icon from '@/components/Icon.vue'
import NotifyHost from '@/components/NotifyHost.vue'
import StateChip from '@/components/StateChip.vue'
import { me, type Me } from '@/api/me'
import { session, signOut } from '@/api/session'
import { act } from '@/lib/actions'
import { ago, bytes, duration, proto as protoName, utc } from '@/lib/format'
import { notify } from '@/lib/notify'
import { detectPlatform, platforms, type Platform } from '@/lib/portal'
import { theme } from '@/lib/theme'

// The user portal: the VPN login and password, how to connect with each
// protocol, the user's connections and what each login reaches.
const data = ref<Me | null>(null)
const error = ref('')
async function load() {
  try {
    data.value = await me.get()
    error.value = ''
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  }
}
let timer: ReturnType<typeof setInterval> | undefined
onMounted(() => {
  void load()
  timer = setInterval(load, 15000)
})
onBeforeUnmount(() => clearInterval(timer))

const d = computed(() => data.value)
const protos = computed(() => (['anyconnect', 'openvpn', 'ikev2'] as const).filter((p) => d.value?.protocols[p]))
const proto = ref<'anyconnect' | 'openvpn' | 'ikev2'>('anyconnect')
watch(protos, (ps) => {
  if (ps.length && !ps.includes(proto.value)) proto.value = ps[0]!
}, { immediate: true })
const platform = ref<Platform>(detectPlatform(navigator.userAgent, navigator.maxTouchPoints))
const ep = ref(0)
const host = computed(() => d.value?.endpoints[ep.value]?.host ?? d.value?.endpoints[0]?.host ?? '')

// The password is fetched only when the person shows or copies it.
const password = ref('')
const shown = ref(false)
async function reveal(): Promise<string> {
  if (!password.value) password.value = (await me.password()).password
  return password.value
}
async function toggleShow() {
  if (shown.value) return void (shown.value = false)
  try {
    await reveal()
    shown.value = true
  } catch (err) {
    notify(err instanceof Error ? err.message : String(err), true)
  }
}
async function copyPassword() {
  try {
    await navigator.clipboard.writeText(await reveal())
    notify('Password copied.')
  } catch (err) {
    notify(err instanceof Error ? err.message : 'The browser did not let the page copy.', true)
  }
}
async function reissue() {
  const ok = await act(
    { title: 'Issue a new password?', detail: 'The current password stops working and every VPN session of yours is disconnected; OpenVPN profiles with the saved password stop working too.', action: 'Issue a new password', danger: true },
    () => me.reissue(),
  )
  if (ok) {
    password.value = ''
    shown.value = false
    void load()
  }
}
const disconnect = async (addr: string) => {
  if (await act({ title: `Disconnect ${addr}?`, action: 'Disconnect', danger: true }, () => me.disconnect(addr))) setTimeout(load, 1000)
}
const validity = computed(() => {
  const p = d.value?.password
  if (!p) return ''
  const until = p.session_ends ? `Valid for ${duration(Date.parse(p.session_ends) - Date.now())}; signing in here again extends it` : 'Valid while your company sign-in is active'
  return p.last_ok ? `${until} · checked ${ago(p.last_ok)}` : until
})
const protoTabs = { anyconnect: 'AnyConnect', openvpn: 'OpenVPN', ikev2: 'IKEv2' }
const tabClass = (on: boolean) => ['tab', on ? 'tab-active' : '']
</script>

<template>
  <div class="min-h-screen">
    <header class="border-b border-slate-200 bg-white dark:border-slate-800 dark:bg-[#121317]">
      <div class="mx-auto flex max-w-5xl flex-wrap items-center gap-3 px-4 py-3">
        <img src="/favicon.svg" alt="" class="h-6 w-6" />
        <span class="font-semibold">My VPN</span>
        <span class="text-sm text-slate-500">{{ session.info?.node }}</span>
        <span class="flex-1" />
        <RouterLink v-if="session.info?.admin" :to="{ name: 'home' }" class="btn-secondary !py-1 !text-xs">Admin panel</RouterLink>
        <button type="button" class="btn-secondary !py-1 !text-xs" @click="theme = theme === 'dark' ? 'light' : 'dark'">{{ theme === 'dark' ? 'Light' : 'Dark' }} theme</button>
        <button type="button" class="btn-secondary !py-1 !text-xs" @click="signOut">Sign out</button>
      </div>
    </header>

    <main class="mx-auto max-w-5xl space-y-4 px-4 py-6">
      <p v-if="error" class="card p-4 text-sm text-red-700 dark:text-red-300">{{ error }}</p>
      <p v-if="!d && !error" class="text-sm text-slate-500">Loading…</p>
      <template v-if="d">
        <div>
          <h1 class="text-xl font-semibold">{{ d.username }}</h1>
          <p class="text-sm text-slate-500">
            <template v-if="d.emergency">Local administrator: works without the identity provider.</template>
            <template v-else>{{ d.email }}<template v-if="d.groups.length"> · groups {{ d.groups.join(', ') }}</template></template>
          </p>
        </div>

        <p v-if="d.self_signed" class="rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-900/30 dark:text-amber-100">
          The gateway uses a temporary self-signed certificate: Cisco Secure Client and built-in IKEv2 clients refuse to connect until a trusted certificate is installed.
        </p>
        <p v-if="d.routes_widened" class="rounded-md bg-emerald-50 p-3 text-sm text-emerald-900 dark:bg-emerald-900/30 dark:text-emerald-100">
          Your access grew. Reconnect to get the new routes<template v-if="d.protocols.ikev2"> (with Windows IKEv2, run the setup script again)</template>.
        </p>
        <p v-if="d.no_routes" class="rounded-md bg-red-50 p-3 text-sm text-red-900 dark:bg-red-900/30 dark:text-red-100">None of your groups gives VPN networks. Ask the administrator to add you to a VPN group.</p>
        <p v-if="d.password?.last_error" class="rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-900/30 dark:text-amber-100">The identity provider check failed: {{ d.password.last_error }}</p>

        <section class="card p-4">
          <div class="mb-3 flex flex-wrap items-center justify-between gap-2">
            <h2 class="text-sm font-semibold">Credentials</h2>
            <button v-if="!d.emergency" type="button" class="btn-danger !py-1 !text-xs" @click="reissue">Issue a new password</button>
          </div>
          <div class="grid gap-4 md:grid-cols-2">
            <div>
              <p class="mb-1 text-xs text-slate-500">VPN login</p>
              <div class="flex items-center gap-2">
                <span class="font-mono">{{ d.username }}</span>
                <CopyButton :text="d.username" what="Login" />
              </div>
              <p v-if="!d.emergency" class="mt-1 text-xs text-slate-500">Add <code>@group</code> for one network or for the internet: see <i>My networks</i>.</p>
            </div>
            <div>
              <p class="mb-1 text-xs text-slate-500">Password</p>
              <p v-if="d.emergency" class="text-sm text-slate-500">The local administrator's password (EMERGENCY_PASS).</p>
              <template v-else-if="d.password?.active">
                <div class="flex flex-wrap items-center gap-2">
                  <span class="font-mono">{{ shown ? password : '••••••••••••••••' }}</span>
                  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="toggleShow"><Icon :name="shown ? 'eye-off' : 'eye'" class="!h-3.5 !w-3.5" />{{ shown ? 'Hide' : 'Show' }}</button>
                  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="copyPassword"><Icon name="copy" class="!h-3.5 !w-3.5" />Copy</button>
                </div>
                <p class="mt-1 text-xs text-slate-500" :title="utc(d.password.issued)">{{ validity }}</p>
              </template>
              <p v-else class="text-sm text-slate-500">No active password. Sign out and in again to get a new one.</p>
            </div>
          </div>
        </section>

        <section v-if="protos.length" class="card p-4">
          <div class="flex flex-wrap items-center justify-between gap-2">
            <h2 class="text-sm font-semibold">Connect</h2>
            <label v-if="d.endpoints.length > 1" class="flex items-center gap-2 text-sm">
              <span class="text-slate-500">Server</span>
              <select v-model="ep" class="input !w-auto">
                <option v-for="(e, i) in d.endpoints" :key="e.host" :value="i">{{ e.label ? `${e.label} · ${e.host}` : e.host }}</option>
              </select>
            </label>
          </div>
          <nav class="tab-bar my-3" role="tablist" aria-label="Protocol">
            <button v-for="p in protos" :key="p" type="button" role="tab" :class="tabClass(proto === p)" :aria-selected="proto === p" @click="proto = p">{{ protoTabs[p] }}</button>
          </nav>
          <nav class="mb-3 flex flex-wrap gap-1" aria-label="Platform">
            <button
              v-for="p in platforms"
              :key="p.id"
              type="button"
              class="rounded-full px-3 py-1 text-xs"
              :class="platform === p.id ? 'bg-accent text-white' : 'bg-slate-100 text-slate-700 hover:bg-slate-200 dark:bg-slate-800 dark:text-slate-200 dark:hover:bg-slate-700'"
              :aria-pressed="platform === p.id"
              @click="platform = p.id"
            >
              {{ p.title }}
            </button>
          </nav>
          <ConnectGuide :me="d" :host="host" :proto="proto" :platform="platform" />
        </section>

        <section class="card overflow-x-auto">
          <div class="flex items-center justify-between p-4 pb-2">
            <h2 class="text-sm font-semibold">Active connections</h2>
            <span class="text-xs text-slate-500">{{ d.sessions.length }} of {{ d.session_limit }} allowed</span>
          </div>
          <table class="data-table">
            <thead>
              <tr>
                <th>Protocol</th>
                <th>Login</th>
                <th>From</th>
                <th>VPN address</th>
                <th>Connected</th>
                <th class="text-right">Received</th>
                <th class="text-right">Sent</th>
                <th />
              </tr>
            </thead>
            <tbody>
              <tr v-for="s in d.sessions" :key="s.addr">
                <td>{{ protoName(s.proto) }}</td>
                <td class="font-mono text-xs">{{ s.login }}</td>
                <td class="font-mono text-xs">{{ s.from }}</td>
                <td class="font-mono text-xs">{{ s.addr }}</td>
                <td :title="utc(s.since)">
                  <template v-if="s.since">{{ ago(s.since) }}</template>
                  <StateChip v-else state="warn">connecting</StateChip>
                </td>
                <td class="text-right whitespace-nowrap">{{ bytes(s.in) }}</td>
                <td class="text-right whitespace-nowrap">{{ bytes(s.out) }}</td>
                <td class="text-right">
                  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="disconnect(s.addr)">Disconnect</button>
                </td>
              </tr>
              <tr v-if="!d.sessions.length">
                <td colspan="8" class="py-6 text-center text-slate-500">No active connections.</td>
              </tr>
            </tbody>
          </table>
        </section>

        <details class="card" :open="d.logins.length <= 3">
          <summary class="cursor-pointer p-4 text-sm font-semibold">
            My networks <span class="font-normal text-slate-500">· {{ d.logins.length }} {{ d.logins.length === 1 ? 'login' : 'logins' }}: what each one connects to</span>
          </summary>
          <div class="overflow-x-auto">
            <table class="data-table">
              <thead>
                <tr>
                  <th>Login</th>
                  <th>Networks</th>
                  <th>DNS</th>
                  <th>Mode</th>
                </tr>
              </thead>
              <tbody>
                <tr v-for="l in d.logins" :key="l.login">
                  <td class="font-mono text-xs whitespace-nowrap">{{ l.login }}</td>
                  <td v-if="l.error" colspan="3" class="text-red-700 dark:text-red-300">{{ l.error }}</td>
                  <template v-else>
                    <td>
                      <span class="flex flex-wrap gap-1"><span v-for="n in l.networks" :key="n" class="chip font-mono">{{ n }}</span></span>
                      <p v-if="l.domains?.length" class="mt-1 text-xs">
                        <span class="text-slate-500">sites:</span> {{ l.domains.join(', ') }}<template v-if="l.except?.length"><span class="text-slate-500"> except</span> {{ l.except.join(', ') }}</template>
                      </p>
                      <p v-for="w in l.warnings" :key="w" class="mt-1 text-xs text-amber-700 dark:text-amber-300">{{ w }}</p>
                    </td>
                    <td class="text-xs">
                      <span v-if="l.domains?.length" class="text-slate-500">this gateway</span>
                      <span v-else-if="l.dns?.length" class="font-mono">{{ l.dns.join(', ') }} {{ l.domain }}</span>
                      <span v-else class="text-slate-500">—</span>
                    </td>
                    <td><span class="chip">{{ l.full_tunnel ? 'all traffic' : 'split tunnel' }}</span></td>
                  </template>
                </tr>
                <tr v-if="!d.logins.length">
                  <td colspan="4" class="py-6 text-center text-slate-500">No networks.</td>
                </tr>
              </tbody>
            </table>
          </div>
        </details>
        <p class="text-center font-mono text-[11px] text-slate-400">vpngw {{ session.info?.version }}</p>
      </template>
    </main>
    <ConfirmHost />
    <NotifyHost />
  </div>
</template>

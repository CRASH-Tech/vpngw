<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import ConfirmHost from '@/components/ConfirmHost.vue'
import ConnectGuide from '@/components/ConnectGuide.vue'
import LoginsGrid, { type ProfileLink } from '@/components/LoginsGrid.vue'
import Icon from '@/components/Icon.vue'
import NotifyHost from '@/components/NotifyHost.vue'
import StateChip from '@/components/StateChip.vue'
import { me, type Me } from '@/api/me'
import { session, signOut } from '@/api/session'
import { act } from '@/lib/actions'
import { passwordEnd } from '@/lib/password'
import { ago, bytes, duration, proto as protoName, utc, when } from '@/lib/format'
import { notify } from '@/lib/notify'
import { detectPlatform, downloadURL, platforms, type Platform } from '@/lib/portal'
import type { LoginView } from '@/lib/rules'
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
// An admin's permanent password: the same one, no lifetime, no IdP checks.
async function setPermanent(e: Event) {
  const box = e.target as HTMLInputElement
  const on = box.checked
  const end = d.value?.password?.temporary_ends
  const ask = on ? null : { title: 'Make the password temporary?', detail: end && Date.parse(end) > Date.now() ? `It ends ${when(end)}.` : 'It ends now, with your VPN sessions.', action: 'Make temporary', danger: true }
  if (!(await act(ask, () => me.setPermanent(on)))) box.checked = !on
  void load()
}
const disconnect = async (addr: string) => {
  if (await act({ title: `Disconnect ${addr}?`, action: 'Disconnect', danger: true }, () => me.disconnect(addr))) setTimeout(load, 1000)
}
const validity = computed(() => {
  const p = d.value?.password
  const end = p ? passwordEnd(p.expires, p.session_ends) : null
  return end ? `${duration(end.at - Date.now())} left` : ''
})
const validityTitle = computed(() => {
  const p = d.value?.password
  const end = p ? passwordEnd(p.expires, p.session_ends) : null
  return `Issued ${utc(p?.issued)}${end?.byIdP ? '; ends with your sign-in at the identity provider' : ''}`
})
// The profiles of a login for the protocol and platform chosen in Connect.
const ikeKind: Record<Platform, [string, string]> = {
  windows: ['ps1', 'Windows setup'],
  macos: ['mobileconfig', 'macOS profile'],
  ios: ['mobileconfig', 'iOS profile'],
  android: ['sswan', 'strongSwan profile'],
  linux: ['swanctl', 'swanctl.conf'],
}
function profilesOf(l: LoginView): ProfileLink[] {
  const downloads = d.value?.logins.find((x) => x.login === l.login)?.downloads ?? []
  const kinds: [string, string][] =
    proto.value === 'openvpn' ? [['ovpn', '.ovpn with the password'], ['mikrotik', 'MikroTik .rsc']] : proto.value === 'ikev2' ? [ikeKind[platform.value]] : []
  return kinds
    .filter(([kind]) => downloads.includes(kind))
    .map(([kind, label]) => ({ label, href: downloadURL(kind, host.value, l.login, kind === 'ovpn', d.value?.profile_link) }))
}
const protoTabs = { anyconnect: 'AnyConnect', openvpn: 'OpenVPN', ikev2: 'IKEv2' }
const segClass = (on: boolean) => [
  'rounded-md px-2.5 py-1 text-xs font-medium',
  on ? 'bg-white text-slate-900 shadow-sm dark:bg-slate-800 dark:text-slate-100' : 'text-slate-500 hover:text-slate-800 dark:hover:text-slate-200',
]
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
          Your access changed. Reconnect to get the new routes<template v-if="d.protocols.ikev2"> (with Windows IKEv2, run the setup script again)</template>.
        </p>
        <p v-if="d.no_routes" class="rounded-md bg-red-50 p-3 text-sm text-red-900 dark:bg-red-900/30 dark:text-red-100">None of your groups gives VPN networks. Ask the administrator to add you to a VPN group.</p>
        <p v-if="d.blocked" class="rounded-md bg-red-50 p-3 text-sm text-red-900 dark:bg-red-900/30 dark:text-red-100" :title="utc(d.blocked.until)">
          VPN sign-in is blocked until {{ when(d.blocked.until) }}: too many wrong passwords<template v-if="d.blocked.addrs.length"> from {{ d.blocked.addrs.join(', ') }}</template>.
          A device may have an old password saved.<template v-if="d.blocked.own && d.password?.active"> A new password lifts the block.</template>
        </p>
        <p v-if="d.password?.last_error" class="rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-900/30 dark:text-amber-100">The identity provider check failed: {{ d.password.last_error }}</p>

        <section v-if="protos.length" class="card space-y-4 p-4">
          <div class="flex flex-wrap items-center gap-3">
            <h2 class="text-sm font-semibold">Connect</h2>
            <div class="hidden gap-0.5 rounded-lg border border-slate-200 bg-slate-50 p-0.5 sm:inline-flex dark:border-slate-800 dark:bg-slate-950" role="group" aria-label="Protocol">
              <button v-for="p in protos" :key="p" type="button" :class="segClass(proto === p)" :aria-pressed="proto === p" @click="proto = p">{{ protoTabs[p] }}</button>
            </div>
            <div class="hidden gap-0.5 rounded-lg border border-slate-200 bg-slate-50 p-0.5 sm:inline-flex dark:border-slate-800 dark:bg-slate-950" role="group" aria-label="Device">
              <button v-for="p in platforms" :key="p.id" type="button" :class="segClass(platform === p.id)" :aria-pressed="platform === p.id" @click="platform = p.id">{{ p.title }}</button>
            </div>
            <div class="grid w-full grid-cols-2 gap-2 sm:hidden">
              <label class="field"><span class="text-xs text-slate-500">Protocol</span><select v-model="proto" class="input"><option v-for="p in protos" :key="p" :value="p">{{ protoTabs[p] }}</option></select></label>
              <label class="field"><span class="text-xs text-slate-500">Device</span><select v-model="platform" class="input"><option v-for="p in platforms" :key="p.id" :value="p.id">{{ p.title }}</option></select></label>
            </div>
            <span class="flex-1 max-sm:hidden" />
            <label v-if="d.endpoints.length > 1" class="flex items-center gap-2 text-sm max-sm:w-full">
              <span class="text-slate-500">Server</span>
              <select v-model="ep" class="input sm:!w-auto">
                <option v-for="(e, i) in d.endpoints" :key="e.host" :value="i">{{ e.label ? `${e.label} · ${e.host}` : e.host }}</option>
              </select>
            </label>
          </div>
          <ConnectGuide :me="d" :host="host" :proto="proto" :platform="platform">
            <template #password>
              <span v-if="d.emergency" class="font-mono text-xs">EMERGENCY_PASS</span>
              <template v-else-if="d.password?.active">
                <span class="font-mono text-xs wrap-anywhere">{{ shown ? password : '••••••••••••' }}</span>
                <button type="button" class="btn-secondary !p-0.5" :aria-label="shown ? 'Hide the password' : 'Show the password'" :title="shown ? 'Hide' : 'Show'" @click="toggleShow"><Icon :name="shown ? 'eye-off' : 'eye'" class="!h-3.5 !w-3.5" /></button>
                <button type="button" class="btn-secondary !p-0.5" aria-label="Copy the password" title="Copy" @click="copyPassword"><Icon name="copy" class="!h-3.5 !w-3.5" /></button>
                <span v-if="!d.password.permanent" class="text-xs text-slate-500" :title="validityTitle">{{ validity }}</span>
                <label v-if="d.admin || d.password.permanent" class="flex items-center gap-1 text-xs text-slate-500">
                  <input type="checkbox" :checked="!!d.password.permanent" @change="setPermanent" />Permanent
                </label>
              </template>
              <span v-else class="text-slate-500">None</span>
              <button v-if="!d.emergency" type="button" class="btn-secondary !px-1.5 !py-0.5 !text-xs" @click="reissue">New</button>
            </template>
          </ConnectGuide>
        </section>

        <section id="my-logins" class="max-md:space-y-3 md:card">
          <h2 class="text-sm font-semibold md:p-4 md:pb-2">My logins</h2>
          <LoginsGrid :logins="d.logins" :live="d.sessions.map((s) => s.login)" :profiles="profilesOf" :editable="!d.emergency" @saved="load" />
        </section>

        <section class="max-md:space-y-3 md:card">
          <div class="flex items-center justify-between md:p-4 md:pb-2">
            <h2 class="text-sm font-semibold">Active connections</h2>
            <span class="text-xs text-slate-500">{{ d.sessions.length }} of {{ d.session_limit }}</span>
          </div>
          <div class="hidden overflow-x-auto md:block">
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
                  <td colspan="8" class="py-6 text-center text-slate-500">None.</td>
                </tr>
              </tbody>
            </table>
          </div>
          <div class="space-y-3 md:hidden">
            <div v-for="s in d.sessions" :key="s.addr" class="space-y-2 rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
              <dl class="grid grid-cols-[5.5rem_minmax(0,1fr)] gap-x-3 gap-y-1">
                <dt class="text-slate-500">Login</dt>
                <dd class="font-mono text-xs">{{ s.login }}</dd>
                <dt class="text-slate-500">Protocol</dt>
                <dd>{{ protoName(s.proto) }}</dd>
                <dt class="text-slate-500">From</dt>
                <dd class="font-mono text-xs">{{ s.from }}</dd>
                <dt class="text-slate-500">Address</dt>
                <dd class="font-mono text-xs">{{ s.addr }}</dd>
                <dt class="text-slate-500">Connected</dt>
                <dd :title="utc(s.since)">
                  <template v-if="s.since">{{ ago(s.since) }} · ↓ {{ bytes(s.in) }} ↑ {{ bytes(s.out) }}</template>
                  <StateChip v-else state="warn">connecting</StateChip>
                </dd>
              </dl>
              <button type="button" class="btn-secondary w-full justify-center" @click="disconnect(s.addr)">Disconnect</button>
            </div>
            <p v-if="!d.sessions.length" class="text-sm text-slate-500">None.</p>
          </div>
        </section>
        <p class="text-center font-mono text-[11px] text-slate-400">vpngw {{ session.info?.version }}</p>
      </template>
    </main>
    <ConfirmHost />
    <NotifyHost />
  </div>
</template>

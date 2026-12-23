<script setup lang="ts">
import { computed } from 'vue'
import FieldTable, { type Field } from './FieldTable.vue'
import Icon from './Icon.vue'
import type { Me } from '@/api/me'
import { notify } from '@/lib/notify'
import { downloadURL, ipsecCommand, type Platform } from '@/lib/portal'

// How to connect with one protocol on one platform, in short: what the app
// needs (a table with copy), a few steps, a command where there is one, and
// the manual setup folded. Logins and profiles are in My logins.
const props = defineProps<{ me: Me; host: string; proto: 'anyconnect' | 'openvpn' | 'ikev2'; platform: Platform }>()

interface Row {
  label: string
  text?: string
  copy?: string // a value to type, with copy
  to?: 'logins' | 'password' // a link to the page's own block
  apps?: boolean // the app: the administrator's files and links, else text
  href?: string // a download
}

const first = computed(() => props.me.login_names[0] ?? props.me.username)
const apps = computed(() => props.me.clients.filter((g) => g.protocol === props.proto).flatMap((g) => g.items.filter((i) => i.os === props.platform)))
const hasOvpn = computed(() => props.me.logins.some((l) => l.downloads.includes('ovpn')))
const login: Row = { label: 'User name', to: 'logins' }
const password: Row = { label: 'Password', to: 'password' }
const store = (p: Platform) => (p === 'ios' || p === 'macos' ? 'App Store' : 'Google Play')

const guide = computed<{ rows: Row[]; steps: string[]; command?: string; manual?: { title: string; fields: Field[]; commands?: string[] }[] }>(() => {
  const h = props.host
  const p = props.platform
  if (props.proto === 'anyconnect') {
    if (p === 'linux')
      return {
        rows: [{ label: 'App', apps: true, text: 'network-manager-openconnect-gnome' }, { label: 'Gateway', copy: h }, { label: 'Protocol', text: 'Cisco AnyConnect' }, login, password],
        steps: ['Settings → Network → VPN → + → openconnect', 'Fill in, connect'],
        command: `sudo openconnect --protocol=anyconnect --user=${first.value} ${h}`,
      }
    const mobile = p === 'ios' || p === 'android'
    return {
      rows: [{ label: 'App', apps: true, text: mobile ? `Cisco Secure Client, ${store(p)}` : 'Cisco Secure Client' }, { label: 'Server', copy: h }, login, password],
      steps: mobile
        ? ['Connections → Add VPN Connection', 'Fill in, connect']
        : p === 'macos'
          ? ['Install, allow its system extension', 'Fill in, connect']
          : ['Install', 'Fill in, connect'],
    }
  }
  if (props.proto === 'openvpn') {
    const rows: Row[] = [{ label: 'App', apps: true, text: p === 'linux' ? 'OpenVPN 2.6+' : `OpenVPN Connect${p === 'ios' || p === 'android' ? `, ${store(p)}` : ''}` }]
    if (hasOvpn.value) rows.push({ label: 'Profile', to: 'logins' })
    rows.push({ label: hasOvpn.value ? 'Plain profile' : 'Profile', href: downloadURL('ovpn', h) })
    if (!hasOvpn.value || p === 'linux') rows.push(login, password)
    return {
      rows,
      steps: p === 'linux' ? ['Download a profile', 'Connect'] : ['Import the profile', 'Connect'],
      command: p === 'linux' ? `sudo openvpn --config ${h}.ovpn` : undefined,
    }
  }
  // IKEv2
  const id = props.me.ike_id
  if (p === 'windows')
    return {
      rows: [{ label: 'App', text: 'built in' }, { label: 'Profile', to: 'logins' }, login, password],
      steps: ['Run the downloaded script', 'Settings → Network & Internet → VPN → connect', 'Routes changed: run it again'],
      manual: [
        {
          title: 'Manual setup',
          fields: [
            { label: 'VPN provider', pick: 'Windows (built-in)' },
            { label: 'Connection name', values: h },
            { label: 'Server name or address', values: h },
            { label: 'VPN type', pick: 'IKEv2' },
            { label: 'Type of sign-in info', pick: 'User name and password' },
          ],
          commands: [ipsecCommand(h)],
        },
      ],
    }
  if (p === 'macos' || p === 'ios')
    return {
      rows: [{ label: 'App', text: 'built in' }, { label: 'Profile', to: 'logins' }, { label: 'Remote ID', copy: id }, password],
      steps: p === 'macos' ? ['Open the profile', 'System Settings → Privacy & Security → Profiles → Install', 'System Settings → VPN → connect'] : ['Open the profile on the device', 'Settings → Profile Downloaded → Install', 'Settings → VPN → connect'],
      manual: [
        {
          title: 'Manual setup',
          fields: [
            ...(p === 'ios' ? [{ label: 'Type', pick: 'IKEv2' }] : []),
            { label: 'Server', values: h },
            { label: 'Remote ID', values: id },
            { label: 'Local ID', pick: 'the user name' },
            { label: 'User authentication', pick: 'Username' },
          ],
        },
      ],
    }
  if (p === 'linux')
    return {
      rows: [
        { label: 'App', apps: true, text: 'network-manager-strongswan' },
        { label: 'Server', copy: h },
        { label: 'Identity', copy: id },
        { label: 'Authentication', text: 'EAP (Username/Password)' },
        login,
        password,
        { label: 'swanctl.conf', to: 'logins' },
      ],
      steps: ['Settings → Network → VPN → + → IPsec/IKEv2 (strongswan)', 'Request an inner IP address: on', 'Fill in, connect'],
    }
  return {
    rows: [{ label: 'App', apps: true, text: 'strongSwan VPN Client, Google Play' }, { label: 'Profile', to: 'logins' }, password],
    steps: ['Open the downloaded profile', 'Connect'],
    manual: [
      {
        title: 'Manual setup in strongSwan',
        fields: [
          { label: 'Server', values: h },
          { label: 'VPN Type', pick: 'IKEv2 EAP (Username/Password)' },
          { label: 'CA certificate', pick: 'Select automatically' },
          { label: 'Server identity', values: id },
        ],
      },
      {
        title: 'Manual setup in Android settings',
        fields: [
          { label: 'Type', pick: 'IKEv2/IPSec MSCHAPv2' },
          { label: 'Server address', values: h },
          { label: 'IPSec identifier', pick: 'the user name' },
          { label: 'IPSec CA certificate', pick: 'Use system certificates' },
          { label: 'IPSec server identifier', values: id },
        ],
      },
    ],
  }
})

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    notify('Copied.')
  } catch {
    notify('The browser did not let the page copy: select the text and copy it.', true)
  }
}
const toHref = { logins: '#my-logins', password: '#password' }
const toText = { logins: 'My logins', password: 'above' }
</script>

<template>
  <div class="grid gap-x-6 gap-y-4 text-sm md:grid-cols-2">
    <dl class="grid grid-cols-[7rem_minmax(0,1fr)] self-start">
      <template v-for="r in guide.rows" :key="r.label">
        <dt class="border-b border-slate-200 py-1.5 text-slate-500 dark:border-slate-800">{{ r.label }}</dt>
        <dd class="flex min-w-0 flex-wrap items-center gap-2 border-b border-slate-200 py-1.5 dark:border-slate-800">
          <template v-if="r.apps && apps.length">
            <template v-for="c in apps" :key="c.file ?? c.link">
              <a v-if="c.file" :href="`/clients/${c.file}`" download class="inline-flex items-center gap-1 whitespace-nowrap underline" :title="c.description"><Icon name="download" class="!h-3.5 !w-3.5" /> {{ c.name }}</a>
              <a v-else :href="c.link" target="_blank" rel="noopener noreferrer" class="inline-flex items-center gap-1 whitespace-nowrap underline" :title="c.description">{{ c.store || c.description }} <Icon name="external" class="!h-3.5 !w-3.5" /></a>
            </template>
          </template>
          <span v-else-if="r.text" :class="r.apps ? 'font-mono text-xs' : ''">{{ r.text }}</span>
          <template v-if="r.copy">
            <span class="font-mono text-xs wrap-anywhere">{{ r.copy }}</span>
            <button type="button" class="btn-secondary !p-0.5" :aria-label="`Copy ${r.label}`" title="Copy" @click="copy(r.copy)"><Icon name="copy" class="!h-3.5 !w-3.5" /></button>
          </template>
          <a v-if="r.to" :href="toHref[r.to]" class="underline">{{ toText[r.to] }}</a>
          <a v-if="r.href" :href="r.href" class="inline-flex items-center gap-1 whitespace-nowrap underline"><Icon name="download" class="!h-3.5 !w-3.5" /> {{ host }}.ovpn</a>
        </dd>
      </template>
    </dl>

    <div class="min-w-0 space-y-3">
      <ol class="list-decimal space-y-0.5 pl-5">
        <li v-for="s in guide.steps" :key="s">{{ s }}</li>
      </ol>
      <div v-if="guide.command" class="flex items-center gap-2">
        <code class="code min-w-0 flex-1 overflow-x-auto rounded-md bg-slate-100 px-2 py-1.5 whitespace-nowrap dark:bg-slate-800">{{ guide.command }}</code>
        <button type="button" class="btn-secondary !p-1.5" aria-label="Copy the command" title="Copy" @click="copy(guide.command!)"><Icon name="copy" class="!h-3.5 !w-3.5" /></button>
      </div>
      <details v-for="m in guide.manual" :key="m.title">
        <summary class="cursor-pointer text-slate-600 dark:text-slate-300">{{ m.title }}</summary>
        <FieldTable :fields="m.fields" />
        <div v-for="c in m.commands" :key="c" class="flex items-start gap-2">
          <code class="code min-w-0 flex-1 rounded-md bg-slate-100 px-2 py-1.5 wrap-anywhere dark:bg-slate-800">{{ c }}</code>
          <button type="button" class="btn-secondary !p-1.5" aria-label="Copy the command" title="Copy" @click="copy(c)"><Icon name="copy" class="!h-3.5 !w-3.5" /></button>
        </div>
      </details>
    </div>
  </div>
</template>

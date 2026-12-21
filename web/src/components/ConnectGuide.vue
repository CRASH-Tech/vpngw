<script setup lang="ts">
import { computed } from 'vue'
import ClientApps from './ClientApps.vue'
import CopyButton from './CopyButton.vue'
import FieldTable, { type Field } from './FieldTable.vue'
import Icon from './Icon.vue'
import type { Me } from '@/api/me'
import { downloadURL, ipsecCommand, profileName, type Platform } from '@/lib/portal'

// How to connect with one protocol on one platform: the client apps
// offered, profiles to download, and what to enter by hand.
const props = defineProps<{ me: Me; host: string; proto: 'anyconnect' | 'openvpn' | 'ikev2'; platform: Platform }>()

const names = computed(() => props.me.login_names)
const first = computed(() => names.value[0] ?? props.me.username)
const profiles = computed(() => names.value.map((l) => profileName(props.host, l)))
const apps = computed(() => props.me.clients.filter((g) => g.protocol === props.proto).flatMap((g) => g.items.filter((i) => i.os === props.platform)))
const password: Field = { label: 'Password', pick: 'the VPN password from this page' }
const user = (label = 'Username'): Field => ({ label, values: names.value })

// Logins with a profile of this kind; ovpn ones carry the login and password.
const withDownload = (kind: string) => props.me.logins.filter((l) => l.downloads.includes(kind))
const ovpnGeneral = computed(() => downloadURL('ovpn', props.host))
const link = (kind: string, login: string) => downloadURL(kind, props.host, login, kind === 'ovpn')
</script>

<template>
  <div class="text-sm">
    <ClientApps :items="apps" />

    <!-- AnyConnect -->
    <template v-if="proto === 'anyconnect'">
      <template v-if="platform === 'windows' || platform === 'macos'">
        <ol class="list-decimal space-y-1 pl-5">
          <li v-if="platform === 'windows'">Install <b>Cisco Secure Client</b> (AnyConnect VPN module) from your IT department.</li>
          <li v-else>Install <b>Cisco Secure Client</b> for macOS and allow its system extension in <i>System Settings → Privacy &amp; Security</i>.</li>
          <li>Fill in and click <b>Connect</b>:</li>
        </ol>
        <FieldTable :fields="[{ label: 'Server address', values: host }, { ...user(), note: 'user@group: the group selects the network' }, password]" />
      </template>
      <template v-else-if="platform === 'linux'">
        <p>
          <b>NetworkManager</b> (package <code>network-manager-openconnect-gnome</code>): <i>Settings → Network → VPN → + → Multi-protocol VPN client (openconnect)</i>
        </p>
        <FieldTable :fields="[{ label: 'Name', values: profiles }, { label: 'VPN Protocol', pick: 'Cisco AnyConnect or openconnect' }, { label: 'Gateway', values: host }, user('User name'), password]" />
        <p>Or in a terminal:</p>
        <div class="mt-2 flex items-start gap-2">
          <pre class="code flex-1 overflow-x-auto rounded-md bg-slate-100 p-2 dark:bg-slate-800">sudo openconnect --protocol=anyconnect --user={{ first }} {{ host }}</pre>
          <CopyButton :text="`sudo openconnect --protocol=anyconnect --user=${first} ${host}`" what="Command" />
        </div>
      </template>
      <template v-else>
        <ol class="list-decimal space-y-1 pl-5">
          <li>Install <b>Cisco Secure Client</b> from the {{ platform === 'ios' ? 'App Store' : 'Google Play (or OpenConnect)' }}.</li>
          <li><i>Connections → {{ platform === 'ios' ? 'Add VPN Connection' : 'Add New VPN Connection' }}</i>:</li>
        </ol>
        <FieldTable :fields="[{ label: 'Description', values: profiles }, { label: 'Server Address', values: host }, user(), password]" />
      </template>
    </template>

    <!-- OpenVPN -->
    <template v-else-if="proto === 'openvpn'">
      <p class="mb-2 text-slate-500">Each profile holds your personal key.</p>
      <template v-if="withDownload('ovpn').length">
        <p class="mb-2"><b>Ready to connect:</b> the login and password are saved in the profile, one per network.</p>
        <div class="flex flex-wrap gap-2">
          <a v-for="l in withDownload('ovpn')" :key="l.login" :href="link('ovpn', l.login)" class="btn-primary"><Icon name="download" class="!h-4 !w-4" />{{ profileName(host, l.login) }}</a>
        </div>
        <p class="mt-2 text-xs text-slate-500">These files hold your VPN password: keep them private. They stop working when the password is reissued.</p>
        <p class="mt-3">
          <a :href="ovpnGeneral" class="btn-secondary">Download {{ host }}.ovpn</a>
          <span class="ml-2 text-xs text-slate-500">without saved credentials: the client asks for them</span>
        </p>
      </template>
      <p v-else>
        <a :href="ovpnGeneral" class="btn-primary"><Icon name="download" class="!h-4 !w-4" />Download {{ host }}.ovpn</a>
      </p>
      <div class="mt-4">
        <template v-if="platform === 'linux'">
          <p>OpenVPN 2.6 or newer is needed (tls-crypt-v2):</p>
          <pre class="code my-2 overflow-x-auto rounded-md bg-slate-100 p-2 dark:bg-slate-800">sudo openvpn --config {{ host }}.ovpn</pre>
          <p class="text-slate-500">Or import it into NetworkManager: <code>nmcli connection import type openvpn file {{ host }}.ovpn</code>, then:</p>
          <FieldTable :fields="[user('User name'), password]" />
        </template>
        <template v-else>
          <ol class="list-decimal space-y-1 pl-5">
            <li v-if="platform === 'windows'">Install <a href="https://openvpn.net/client/" rel="noopener" target="_blank" class="underline">OpenVPN Connect</a>.</li>
            <li v-else-if="platform === 'macos'">Install <a href="https://openvpn.net/client/" rel="noopener" target="_blank" class="underline">OpenVPN Connect</a> (or Tunnelblick).</li>
            <li v-else>Install <b>OpenVPN Connect</b> from the {{ platform === 'ios' ? 'App Store' : 'Google Play' }}.</li>
            <li>Import the downloaded <code>.ovpn</code> file and connect. Without saved credentials, enter:</li>
          </ol>
          <FieldTable :fields="[user(), password]" />
        </template>
      </div>
    </template>

    <!-- IKEv2 -->
    <template v-else>
      <p class="mb-3 text-slate-500">Built-in IKEv2 clients (EAP-MSCHAPv2). A ready profile is the easiest way; the tables say what to enter by hand. Keep the server certificate check on.</p>
      <template v-if="platform === 'windows'">
        <h3 class="mb-2 font-semibold">Recommended: setup script</h3>
        <div class="flex flex-wrap gap-2">
          <a v-for="l in withDownload('ps1')" :key="l.login" :href="link('ps1', l.login)" class="btn-primary"><Icon name="download" class="!h-4 !w-4" />Windows setup · {{ l.login }}</a>
        </div>
        <ol class="mt-3 list-decimal space-y-1 pl-5">
          <li>Double-click the downloaded <code>.cmd</code> file. If Windows warns about it, choose <i>More info → Run anyway</i>.</li>
          <li>Open <i>Settings → Network &amp; Internet → VPN</i>, connect and sign in:</li>
        </ol>
        <FieldTable :fields="[user('User name'), password]" />
        <p class="text-xs text-slate-500">When this page says your routes changed, run the script again.</p>
        <details class="mt-3">
          <summary class="cursor-pointer font-medium">Manual setup (all traffic through the VPN)</summary>
          <p class="mt-2"><i>Settings → Network &amp; Internet → VPN → Add VPN</i>:</p>
          <FieldTable
            :fields="[
              { label: 'VPN provider', pick: 'Windows (built-in)' },
              { label: 'Connection name', values: profiles },
              { label: 'Server name or address', values: host },
              { label: 'VPN type', pick: 'IKEv2' },
              { label: 'Type of sign-in info', pick: 'User name and password' },
              user('User name'),
              password,
            ]"
          />
          <p>Then run in PowerShell, for each connection you made (the server refuses Windows' default encryption):</p>
          <div v-for="n in profiles" :key="n" class="mt-2 flex items-start gap-2">
            <pre class="code flex-1 overflow-x-auto rounded-md bg-slate-100 p-2 whitespace-pre-wrap dark:bg-slate-800">{{ ipsecCommand(n) }}</pre>
            <CopyButton :text="ipsecCommand(n)" what="Command" />
          </div>
        </details>
      </template>
      <template v-else-if="platform === 'macos' || platform === 'ios'">
        <h3 class="mb-2 font-semibold">Recommended: profile</h3>
        <p v-if="platform === 'ios'" class="mb-2 text-slate-500">Open this page on the iPhone or iPad and download:</p>
        <div class="flex flex-wrap gap-2">
          <a v-for="l in withDownload('mobileconfig')" :key="l.login" :href="link('mobileconfig', l.login)" class="btn-primary"><Icon name="download" class="!h-4 !w-4" />{{ platform === 'ios' ? 'iOS' : 'macOS' }} profile · {{ l.login }}</a>
        </div>
        <ol class="mt-3 list-decimal space-y-1 pl-5">
          <li v-if="platform === 'macos'">Open it, then install it in <i>System Settings → Privacy &amp; Security → Profiles</i>.</li>
          <li v-else><i>Settings → Profile Downloaded → Install</i>.</li>
          <li>Connect in <i>{{ platform === 'macos' ? 'System Settings' : 'Settings' }} → VPN</i>; enter your VPN password when asked.</li>
        </ol>
        <details class="mt-3">
          <summary class="cursor-pointer font-medium">Manual setup</summary>
          <p class="mt-2">
            <i>{{ platform === 'macos' ? 'System Settings → VPN → Add VPN Configuration → IKEv2' : 'Settings → General → VPN & Device Management → VPN → Add VPN Configuration' }}</i>:
          </p>
          <FieldTable
            :fields="[
              ...(platform === 'ios' ? [{ label: 'Type', pick: 'IKEv2' }] : []),
              { label: platform === 'macos' ? 'Display name' : 'Description', values: profiles },
              { label: platform === 'macos' ? 'Server address' : 'Server', values: host },
              { label: 'Remote ID', values: me.ike_id },
              { label: 'Local ID', values: names, note: 'the same as the user name' },
              { label: 'User authentication', pick: 'Username' },
              user(),
              password,
            ]"
          />
        </details>
      </template>
      <template v-else-if="platform === 'linux'">
        <p>
          <b>NetworkManager</b> (package <code>network-manager-strongswan</code>): <i>Settings → Network → VPN → + → IPsec/IKEv2 (strongswan)</i>
        </p>
        <FieldTable
          :fields="[
            { label: 'Name', values: profiles },
            { label: 'Server › Address', values: host },
            { label: 'Server › Certificate', pick: 'leave empty', note: 'the system CAs check the server' },
            { label: 'Server › Identity', values: me.ike_id },
            { label: 'Client › Authentication', pick: 'EAP (Username/Password)' },
            user('Client › Username'),
            { ...password, label: 'Client › Password' },
            { label: 'Options › Request an inner IP address', pick: 'on' },
          ]"
        />
        <p>Or with swanctl:</p>
        <div class="mt-2 flex flex-wrap gap-2">
          <a v-for="l in withDownload('swanctl')" :key="l.login" :href="link('swanctl', l.login)" class="btn-secondary"><Icon name="download" class="!h-4 !w-4" />swanctl.conf · {{ l.login }}</a>
        </div>
      </template>
      <template v-else>
        <h3 class="mb-2 font-semibold">Recommended: the strongSwan app</h3>
        <p class="mb-2 text-slate-500">Install the <b>strongSwan VPN Client</b> from Google Play, then download and open the profile:</p>
        <div class="flex flex-wrap gap-2">
          <a v-for="l in withDownload('sswan')" :key="l.login" :href="link('sswan', l.login)" class="btn-primary"><Icon name="download" class="!h-4 !w-4" />strongSwan profile · {{ l.login }}</a>
        </div>
        <details class="mt-3">
          <summary class="cursor-pointer font-medium">Manual setup in the strongSwan app</summary>
          <p class="mt-2"><i>Add VPN profile</i>:</p>
          <FieldTable
            :fields="[
              { label: 'Server', values: host },
              { label: 'VPN Type', pick: 'IKEv2 EAP (Username/Password)' },
              user(),
              password,
              { label: 'CA certificate', pick: 'Select automatically' },
              { label: 'Profile name', values: profiles },
              { label: 'Advanced › Server identity', values: me.ike_id },
            ]"
          />
        </details>
        <details class="mt-2">
          <summary class="cursor-pointer font-medium">Manual setup in Android settings (Android 11+)</summary>
          <p class="mt-2"><i>Settings → Network &amp; internet → VPN → +</i>:</p>
          <FieldTable
            :fields="[
              { label: 'Name', values: profiles },
              { label: 'Type', pick: 'IKEv2/IPSec MSCHAPv2' },
              { label: 'Server address', values: host },
              { label: 'IPSec identifier', values: names, note: 'the same as the user name' },
              { label: 'IPSec CA certificate', pick: 'Use system certificates' },
              { label: 'IPSec server identifier', values: me.ike_id },
              user(),
              password,
            ]"
          />
        </details>
      </template>
    </template>
  </div>
</template>

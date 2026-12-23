<script setup lang="ts">
import { computed, reactive, ref } from 'vue'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import { gateway } from '@/api/gateway'
import { act } from '@/lib/actions'
import { ago, duration, plural, utc, when } from '@/lib/format'
import { usePoll } from '@/lib/live'

// Services: the VPN daemons with their output, the identity provider, the
// database and the certificate (with an upload).
const { state, reload } = usePoll(gateway.services, 5000)
const s = computed(() => state.data)
const down = computed(() => (s.value?.processes ?? []).filter((p) => !p.running).length)
const cert = computed(() => s.value?.certificate)
const certDays = computed(() => (cert.value?.not_after ? (Date.parse(cert.value.not_after) - Date.now()) / 86400000 : null))
const uncovered = computed(() => new Set(cert.value?.uncovered ?? []))

async function restart(name: string) {
  if (await act({ title: `Restart ${name}?`, detail: 'Its VPN sessions drop; clients connect again by themselves.', action: 'Restart', danger: true }, () => gateway.restartService(name)))
    setTimeout(reload, 1500)
}

const upload = reactive<{ cert: string; key: string; certFile: File | null; keyFile: File | null }>({ cert: '', key: '', certFile: null, keyFile: null })
const uploading = ref(false)
const pick = (e: Event, which: 'certFile' | 'keyFile') => (upload[which] = (e.target as HTMLInputElement).files?.[0] ?? null)
async function install() {
  const c = upload.certFile ?? upload.cert.trim()
  const k = upload.keyFile ?? upload.key.trim()
  uploading.value = true
  const ok = await act(null, () => gateway.uploadCertificate(c, k))
  uploading.value = false
  if (ok) {
    Object.assign(upload, { cert: '', key: '', certFile: null, keyFile: null })
    void reload()
  }
}
const sevClass = (sev: string) => (sev === 'error' ? 'bg-red-50 text-red-800 dark:bg-red-900/30 dark:text-red-200' : 'bg-amber-50 text-amber-800 dark:bg-amber-900/30 dark:text-amber-200')
</script>

<template>
  <PageHeader title="Services">
    <template #chips>
      <template v-if="s">
        <StateChip v-if="s.processes.length" :state="down ? 'bad' : 'ok'">{{ down ? `${down} down` : 'all running' }}</StateChip>
        <StateChip v-if="cert" :state="cert.error ? 'bad' : cert.uncovered.length || cert.source === 'self-signed' ? 'warn' : 'ok'">certificate</StateChip>
      </template>
    </template>
  </PageHeader>

  <p v-if="state.error" class="card mb-4 p-4 text-sm text-red-700 dark:text-red-300">{{ state.error }}</p>
  <p v-if="!s && !state.error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="s">
    <ul v-if="s.problems.length" class="mb-4 space-y-2">
      <li v-for="p in s.problems" :key="p.title" class="rounded-md p-3 text-sm" :class="sevClass(p.severity)">
        <b>{{ p.title }}</b><span v-if="p.detail"> — {{ p.detail }}</span>
      </li>
    </ul>
    <p v-if="!s.vpn" class="card mb-4 p-4 text-sm" title="AnyConnect, OpenVPN and IKEv2 are off until an identity provider is set and the gateway restarted">
      Mesh only: no OIDC_ISSUER.
      <RouterLink :to="{ name: 'settings', query: { tab: 'idp' } }" class="ml-1 underline">Settings</RouterLink>
    </p>

    <section v-if="s.processes.length" class="card mb-4 overflow-x-auto">
      <h2 class="p-4 pb-2 text-sm font-semibold">Daemons</h2>
      <table class="data-table hidden md:table">
        <thead>
          <tr>
            <th>Daemon</th>
            <th>State</th>
            <th>Up</th>
            <th class="text-right">Restarts</th>
            <th>Last exit</th>
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="p in s.processes" :key="p.name">
            <td class="font-mono text-xs">{{ p.name }}</td>
            <td>
              <StateChip :state="p.running ? 'ok' : 'bad'">{{ p.running ? 'running' : 'down' }}</StateChip>
            </td>
            <td :title="utc(p.since)">
              <template v-if="p.since">{{ duration(Date.now() - Date.parse(p.since)) }}<span class="text-xs text-slate-500"> · pid {{ p.pid }}</span></template>
              <span v-else class="text-slate-500">—</span>
            </td>
            <td class="text-right">{{ p.restarts }}</td>
            <td class="max-w-md text-xs wrap-anywhere text-slate-500">{{ p.last_exit || '—' }}</td>
            <td class="text-right">
              <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="restart(p.name)">Restart</button>
            </td>
          </tr>
        </tbody>
      </table>
      <div class="space-y-2 px-4 md:hidden">
        <div v-for="p in s.processes" :key="p.name" class="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
          <p class="flex flex-wrap items-center gap-1.5">
            <span class="font-mono text-xs font-medium">{{ p.name }}</span>
            <StateChip :state="p.running ? 'ok' : 'bad'">{{ p.running ? 'running' : 'down' }}</StateChip>
            <button type="button" class="btn-secondary ml-auto !px-2 !py-1 !text-xs" @click="restart(p.name)">Restart</button>
          </p>
          <p class="mt-1 text-xs text-slate-500">
            {{ p.since ? `up ${duration(Date.now() - Date.parse(p.since))}` : '' }}{{ p.restarts ? ` · ${plural(p.restarts, 'restart')}` : '' }}
          </p>
          <p v-if="p.last_exit" class="mt-1 text-xs wrap-anywhere text-slate-500">{{ p.last_exit }}</p>
        </div>
      </div>
      <div class="space-y-1 p-4 pt-2">
        <details v-for="p in s.processes" :key="p.name" class="rounded-md border border-slate-200 dark:border-slate-800">
          <summary class="cursor-pointer px-3 py-2 text-sm" title="Recent output">
            <span class="font-mono text-xs">{{ p.name }}</span>
            <span class="text-xs text-slate-500"> · {{ plural(p.output.length, 'line') }}</span>
          </summary>
          <pre class="code max-h-96 overflow-auto border-t border-slate-200 p-3 dark:border-slate-800">{{ p.output.join('\n') || 'Nothing yet.' }}</pre>
        </details>
      </div>
    </section>

    <div class="grid items-start gap-4 lg:grid-cols-2">
      <div class="space-y-4">
        <section v-if="s.idp" class="card p-4">
          <div class="mb-3 flex items-center gap-2">
            <h2 class="text-sm font-semibold">Identity provider</h2>
            <StateChip :state="s.idp.error ? 'bad' : 'ok'">{{ s.idp.error ? 'error' : 'ok' }}</StateChip>
          </div>
          <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-2 text-sm">
            <dt class="text-slate-500">Issuer</dt>
            <dd class="font-mono text-xs wrap-anywhere">{{ s.idp.issuer }}</dd>
            <dt class="text-slate-500" title="Last good check">Checked</dt>
            <dd :title="utc(s.idp.last_ok)">{{ ago(s.idp.last_ok) || 'never' }}</dd>
            <template v-if="s.idp.error">
              <dt class="text-slate-500">Error</dt>
              <dd class="text-red-700 dark:text-red-300">{{ s.idp.error }}</dd>
            </template>
          </dl>
        </section>
        <section class="card p-4">
          <div class="flex items-center gap-2">
            <h2 class="text-sm font-semibold">Database</h2>
            <StateChip :state="s.db_error ? 'bad' : 'ok'">{{ s.db_error ? 'error' : 'ok' }}</StateChip>
          </div>
          <p v-if="s.db_error" class="mt-2 text-sm text-red-700 dark:text-red-300">{{ s.db_error }}</p>
        </section>
      </div>

      <section v-if="cert" class="card p-4">
        <div class="mb-3 flex flex-wrap items-center gap-2">
          <h2 class="text-sm font-semibold">Certificate</h2>
          <StateChip :state="cert.source === 'self-signed' ? 'warn' : 'ok'">{{ cert.source }}</StateChip>
          <StateChip v-if="cert.error" state="bad">error</StateChip>
        </div>
        <dl class="grid grid-cols-[8rem_1fr] gap-x-3 gap-y-2 text-sm">
          <dt class="text-slate-500">Names</dt>
          <dd class="flex flex-wrap gap-1">
            <span v-for="n in cert.names" :key="n" class="chip font-mono">{{ n }}</span>
            <span v-if="!cert.names.length" class="text-slate-500">none</span>
          </dd>
          <dt class="text-slate-500">Issuer</dt>
          <dd class="wrap-anywhere">{{ cert.issuer }}</dd>
          <dt class="text-slate-500">Valid until</dt>
          <dd :title="utc(cert.not_after)" :class="certDays !== null && certDays < 14 ? 'text-amber-700 dark:text-amber-300' : ''">{{ when(cert.not_after) }} ({{ ago(cert.not_after) }})</dd>
          <dt class="text-slate-500">SHA-256</dt>
          <dd class="font-mono text-xs wrap-anywhere text-slate-500">{{ cert.fingerprint }}</dd>
          <template v-if="cert.error">
            <dt class="text-slate-500">Error</dt>
            <dd class="text-red-700 dark:text-red-300">{{ cert.error }}</dd>
          </template>
          <template v-if="s.vpn">
            <dt class="text-slate-500" title="VPN_HOSTNAME and VPN_ENDPOINTS">VPN addresses</dt>
            <dd class="space-y-1">
              <p v-for="e in s.endpoints" :key="e.host" class="flex flex-wrap items-center gap-2">
                <span class="font-mono text-xs">{{ e.host }}</span>
                <span v-if="e.label" class="text-xs text-slate-500">{{ e.label }}</span>
                <StateChip v-if="uncovered.has(e.host)" state="warn">not covered</StateChip>
              </p>
            </dd>
          </template>
        </dl>
        <p v-if="cert.uncovered.length" class="mt-3 rounded-md bg-amber-50 p-2 text-xs text-amber-800 dark:bg-amber-900/30 dark:text-amber-200">
          Not covered: {{ cert.uncovered.join(', ') }}. AnyConnect and IKEv2 cannot use them.
        </p>
        <details class="mt-4">
          <summary class="cursor-pointer text-sm font-medium">Upload</summary>
          <form class="mt-3 space-y-3" @submit.prevent="install">
            <label class="field">
              <span class="font-medium" title="PEM, the whole chain">Certificate</span>
              <textarea v-model="upload.cert" class="input code h-24" spellcheck="false" :disabled="!!upload.certFile" placeholder="-----BEGIN CERTIFICATE-----" />
              <input type="file" accept=".pem,.crt,.cer" class="text-xs" @change="pick($event, 'certFile')" />
            </label>
            <label class="field">
              <span class="font-medium" title="PEM">Private key</span>
              <textarea v-model="upload.key" class="input code h-24" spellcheck="false" :disabled="!!upload.keyFile" placeholder="-----BEGIN PRIVATE KEY-----" />
              <input type="file" accept=".pem,.key" class="text-xs" @change="pick($event, 'keyFile')" />
            </label>
            <button type="submit" class="btn-primary" :title="`Replaces ${cert.file}; every service reloads it without dropping sessions`" :disabled="uploading || !(upload.certFile || upload.cert.trim()) || !(upload.keyFile || upload.key.trim())">Install</button>
          </form>
        </details>
      </section>
    </div>
  </template>
</template>

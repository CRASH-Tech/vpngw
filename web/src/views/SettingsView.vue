<script setup lang="ts">
import { computed, nextTick, onBeforeUnmount, onMounted, reactive, ref, watch } from 'vue'
import { onBeforeRouteLeave, useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import SettingField from '@/components/SettingField.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import { ApiError, download } from '@/api/client'
import { gateway, type ConfigFile, type Setting, type SettingsState } from '@/api/gateway'
import { act } from '@/lib/actions'
import { confirmAction } from '@/lib/confirm'
import { ago, proto, utc } from '@/lib/format'
import { notify } from '@/lib/notify'
import { changes, formValues, matches } from '@/lib/settings'
import { useTab } from '@/lib/tabs'

// Settings by meaning, one tab a section; the daemon configs under
// Advanced. Changes on every tab are saved together and checked as a whole.
const route = useRoute()
const router = useRouter()
const data = ref<SettingsState | null>(null)
const error = ref('')
const form = reactive<Record<string, string>>({})
const reset = reactive(new Set<string>())
const fieldErrors = ref<Record<string, string>>({})
const saving = ref(false)
const q = ref(String(route.query.q ?? ''))
const configs = ref<ConfigFile[] | null>(null)

const tabs = computed(() => [
  ...(data.value?.sections ?? []).map((s) => ({ id: s.id, title: s.title, count: problemsIn(s.id) || undefined })),
  { id: 'advanced', title: 'Advanced' },
])
const { active, open } = useTab(() => tabs.value.map((t) => t.id))
const section = computed(() => data.value?.sections.find((s) => s.id === active.value))
const problemsIn = (id: string) => (data.value?.settings ?? []).filter((s) => s.section === id && s.problem).length

async function load() {
  try {
    const d = await gateway.settings()
    data.value = d
    for (const k of Object.keys(form)) delete form[k]
    Object.assign(form, formValues(d.settings))
    reset.clear()
    fieldErrors.value = {}
    error.value = ''
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  }
}
async function loadConfigs() {
  try {
    configs.value = (await gateway.configs()).configs
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  }
}
void load()
watch(active, (t) => t === 'advanced' && configs.value === null && void loadConfigs(), { immediate: true })

// Shown: the section's settings, or with a query those of every section.
const shown = computed<Setting[]>(() => {
  const all = data.value?.settings ?? []
  return q.value.trim() ? all.filter((s) => matches(s, q.value)) : all.filter((s) => s.section === active.value)
})
const sectionTitle = (id: string) => data.value?.sections.find((s) => s.id === id)?.title ?? id

const pendingChange = computed(() => (data.value ? changes(data.value.settings, form, reset) : { set: {}, reset: [] }))
const dirty = computed(() => Object.keys(pendingChange.value.set).length + pendingChange.value.reset.length)

function toggleReset(key: string, on: boolean) {
  if (on) reset.add(key)
  else reset.delete(key)
}

async function save() {
  const c = pendingChange.value
  saving.value = true
  try {
    const res = await gateway.saveSettings(c.set, c.reset)
    notify(res.message)
    await load()
  } catch (err) {
    if (err instanceof ApiError && err.data.fields) {
      fieldErrors.value = err.data.fields as Record<string, string>
      const first = Object.keys(fieldErrors.value)[0]
      const s = data.value?.settings.find((x) => x.key === first)
      if (s && !q.value.trim() && s.section !== active.value) open(s.section)
      notify(err.message, true)
    } else {
      await act(null, () => Promise.reject(err))
    }
  } finally {
    saving.value = false
  }
}
function discard() {
  if (!data.value) return
  Object.assign(form, formValues(data.value.settings))
  reset.clear()
  fieldErrors.value = {}
}

async function restart() {
  const ok = await act(
    { title: 'Restart the gateway?', detail: 'Every VPN session and mesh link of this node drops; they come back once it is up again, in about half a minute.', action: 'Restart', danger: true },
    () => gateway.restart(),
  )
  if (ok) setTimeout(() => window.location.reload(), 15000)
}

// A link to one setting (?key=, from search): its tab, scrolled to it.
const highlight = ref(String(route.query.key ?? ''))
watch(
  () => [data.value, route.query.key] as const,
  async ([d, key]) => {
    if (!d || !key) return
    const s = d.settings.find((x) => x.key === key)
    if (!s) return
    highlight.value = s.key
    if (s.section !== active.value) open(s.section)
    await nextTick()
    document.getElementById(`setting-${s.key}`)?.scrollIntoView({ block: 'center' })
  },
  { immediate: true },
)
watch(q, (v) => void router.replace({ query: { ...route.query, q: v.trim() || undefined, key: undefined } }))

// Unsaved changes are not lost by leaving the page without a word.
onBeforeRouteLeave(async (to) => {
  if (!dirty.value || to.name === 'settings') return true
  return confirmAction({ title: 'Leave without saving?', detail: `${dirty.value} changed settings are not saved.`, action: 'Leave', danger: true })
})
const beforeUnload = (e: BeforeUnloadEvent) => dirty.value && e.preventDefault()
onMounted(() => window.addEventListener('beforeunload', beforeUnload))
onBeforeUnmount(() => window.removeEventListener('beforeunload', beforeUnload))

// The settings as a .env; with secrets only after a confirmation.
async function exportEnv(secrets: boolean) {
  const ask = secrets
    ? { title: 'Export with secrets?', detail: 'The file holds the node key, the OIDC client secret and the other secrets in clear text. Keep it like a password.', action: 'Export', danger: true }
    : null
  await act(ask, () => download(`/api/settings/export${secrets ? '?secrets=1' : ''}`, 'vpngw.env'))
}

// The URL Prometheus reads the metrics from: the token is in it.
const metricsURL = ref('')
async function showMetricsURL() {
  await act(null, async () => {
    metricsURL.value = (await gateway.metricsURL()).url
  })
}
</script>

<template>
  <PageHeader title="Settings" subtitle="Settings of this node by meaning; the variable name in small print. A value set in the environment wins and is read-only here.">
    <template #chips>
      <StateChip v-if="data?.pending.length" state="warn">restart needed</StateChip>
    </template>
    <template #actions>
      <input v-model="q" class="input w-64" placeholder="Find a setting" aria-label="Find a setting" />
    </template>
  </PageHeader>

  <p v-if="error" class="card mb-4 p-4 text-sm text-red-700 dark:text-red-300">{{ error }}</p>
  <p v-if="!data && !error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="data">
    <div v-if="data.pending.length" class="mb-4 flex flex-wrap items-center gap-3 rounded-lg border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-900/30 dark:text-amber-100">
      <span class="min-w-0 flex-1">
        Saved, waiting for a restart of the gateway:
        <button v-for="k in data.pending" :key="k" type="button" class="mr-1 font-mono text-xs underline" @click="router.replace({ query: { key: k } })">{{ k }}</button>
      </span>
      <button v-if="data.can_restart" type="button" class="btn-danger" @click="restart">Restart the gateway</button>
      <span v-else class="text-xs">Restart its container to apply them.</span>
    </div>

    <TabBar v-if="!q.trim()" :tabs="tabs" />
    <p v-else class="mb-3 text-sm text-slate-500">{{ shown.length }} settings found in every section.</p>

    <template v-if="active !== 'advanced' || q.trim()">
      <p v-if="section && !q.trim()" class="mb-3 text-sm text-slate-500">{{ section.about }}</p>
      <section class="card divide-y divide-slate-200 overflow-hidden dark:divide-slate-800">
        <template v-for="(s, i) in shown" :key="s.key">
          <h3 v-if="q.trim() && (i === 0 || shown[i - 1].section !== s.section)" class="row-head bg-slate-50 px-4 py-2 text-xs font-semibold tracking-wide text-slate-500 uppercase dark:bg-slate-800/60">
            {{ sectionTitle(s.section) }}
          </h3>
          <SettingField v-model="form[s.key]" :s="s" :error="fieldErrors[s.key]" :reset="reset.has(s.key)" :highlight="highlight === s.key" @reset="(on) => toggleReset(s.key, on)" />
        </template>
        <p v-if="!shown.length" class="px-4 py-8 text-center text-sm text-slate-500">No setting matches.</p>
      </section>
    </template>

    <template v-else>
      <p class="mb-3 text-sm text-slate-500">
        The daemons' configs are generated from the settings. An edited config replaces the generated one until it is put back; settings then no longer change it.
      </p>
      <p v-if="!configs" class="text-sm text-slate-500">Loading…</p>
      <section v-else class="card overflow-x-auto">
        <table class="data-table">
          <thead>
            <tr>
              <th>Config</th>
              <th>Daemon</th>
              <th>Path</th>
              <th>State</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in configs" :key="c.name">
              <td>
                <RouterLink :to="{ name: 'config', params: { name: c.name } }" class="font-mono text-xs hover:underline">{{ c.name }}</RouterLink>
                <span v-if="c.secret" class="chip ml-2 text-[10px]">holds secrets</span>
              </td>
              <td>{{ proto(c.backend) }}</td>
              <td class="font-mono text-xs text-slate-500">{{ c.path }}</td>
              <td>
                <StateChip v-if="c.overridden" state="warn"><span :title="utc(c.updated_at)">edited by {{ c.updated_by }} {{ ago(c.updated_at) }}</span></StateChip>
                <StateChip v-else state="ok">generated</StateChip>
                <StateChip v-if="c.stale" state="bad" class="ml-1">older than generated</StateChip>
              </td>
            </tr>
            <tr v-if="!configs.length">
              <td colspan="4" class="py-8 text-center text-slate-500">No daemon runs here (user VPN is off).</td>
            </tr>
          </tbody>
        </table>
      </section>

      <section class="card mt-4 p-4">
        <h3 class="mb-1 text-sm font-semibold">Metrics</h3>
        <p class="mb-3 text-sm text-slate-500">
          Prometheus reads <span class="font-mono">/metrics</span> with the token in the URL (in a scrape config: <span class="font-mono">params: {token: [...]}</span>);
          any other request gets 404 and counts towards the block of its address. The token is generated unless
          <span class="font-mono">METRICS_TOKEN</span> sets it. A proxy in front of the portal may log URLs, token included.
        </p>
        <div class="flex flex-wrap items-center gap-2">
          <button v-if="!metricsURL" type="button" class="btn-secondary" @click="showMetricsURL">Show the URL</button>
          <input v-else class="input min-w-0 flex-1 font-mono" readonly :value="metricsURL" @focus="($event.target as HTMLInputElement).select()" />
        </div>
      </section>

      <section class="card mt-4 p-4">
        <h3 class="mb-1 text-sm font-semibold">Export</h3>
        <p class="mb-3 text-sm text-slate-500">
          This node's settings as a <span class="font-mono">.env</span> for a declarative deployment (compose <span class="font-mono">env_file</span>, a Kubernetes Secret):
          every value that is not the default, the node key and the neighbours as <span class="font-mono">TUNNEL_PEER_*</span>. Automatic values stay comments. The export is journalled.
        </p>
        <div class="flex flex-wrap gap-2">
          <button type="button" class="btn-secondary" @click="exportEnv(false)">Without secrets</button>
          <button type="button" class="btn-danger" @click="exportEnv(true)">With secrets…</button>
        </div>
      </section>
    </template>

    <div v-if="dirty" class="sticky bottom-0 z-10 mt-4 flex flex-wrap items-center gap-3 rounded-lg border border-slate-200 bg-white/95 p-3 shadow-lg backdrop-blur dark:border-slate-800 dark:bg-slate-900/95">
      <span class="flex-1 text-sm">{{ dirty }} {{ dirty === 1 ? 'change' : 'changes' }} not saved</span>
      <button type="button" class="btn-secondary" @click="discard">Discard</button>
      <button type="button" class="btn-primary" :disabled="saving" @click="save">Save</button>
    </div>
  </template>
</template>

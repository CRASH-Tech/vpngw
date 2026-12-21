<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import { onBeforeRouteLeave, useRoute } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import { gateway, type ConfigDetail, type DiffLine } from '@/api/gateway'
import { act } from '@/lib/actions'
import { confirmAction } from '@/lib/confirm'
import { ago, proto, utc } from '@/lib/format'
import { useTab } from '@/lib/tabs'

// A daemon's config: the one it runs with, editable (saving restarts the
// daemon); its difference from the generated one; back to generated.
const route = useRoute()
const name = computed(() => String(route.params.name))
const c = ref<ConfigDetail | null>(null)
const error = ref('')
const text = ref('')
const busy = ref(false)

const tabs = computed(() => [
  { id: 'edit', title: 'Config' },
  { id: 'diff', title: 'Difference from generated', count: c.value ? c.value.diff.filter((l) => l.op !== ' ').length : undefined },
  ...(c.value?.stale ? [{ id: 'since', title: 'Generated since the edit', count: c.value.base_diff.filter((l) => l.op !== ' ').length }] : []),
  { id: 'generated', title: 'Generated' },
])
const { active } = useTab(() => tabs.value.map((t) => t.id))

async function load() {
  try {
    c.value = await gateway.config(name.value)
    text.value = c.value.effective
    error.value = ''
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  }
}
watch(name, load, { immediate: true })

const edited = computed(() => !!c.value && text.value.replace(/\r\n/g, '\n') !== c.value.effective)
// A difference with a few lines around each change; long equal runs fold.
function fold(d: DiffLine[]) {
  const near = new Set<number>()
  d.forEach((l, i) => {
    if (l.op !== ' ') for (let j = i - 3; j <= i + 3; j++) near.add(j)
  })
  const out: ({ op: string; text: string; n: number } | { fold: number })[] = []
  let skipped = 0
  d.forEach((l, i) => {
    if (near.has(i)) {
      if (skipped) out.push({ fold: skipped })
      skipped = 0
      out.push({ ...l, n: i })
    } else skipped++
  })
  if (skipped) out.push({ fold: skipped })
  return out
}
const hunks = computed(() => fold(c.value?.diff ?? []))
const sinceHunks = computed(() => fold(c.value?.base_diff ?? []))

async function save() {
  if (!c.value) return
  busy.value = true
  const ok = await act(
    { title: `Save ${name.value} and restart ${proto(c.value.backend)}?`, detail: 'Its VPN sessions drop; settings no longer change this config until it is put back to generated.', action: 'Save and restart', danger: true },
    () => gateway.saveConfig(name.value, text.value),
  )
  busy.value = false
  if (ok) void load()
}
async function keepOverride() {
  if (!c.value) return
  busy.value = true
  const ok = await act(null, () => gateway.rebaseConfig(name.value))
  busy.value = false
  if (ok) void load()
}
async function resetToGenerated() {
  if (!c.value) return
  busy.value = true
  const ok = await act(
    { title: `Put ${name.value} back to generated?`, detail: `The edit is dropped and ${proto(c.value.backend)} restarts; its VPN sessions drop.`, action: 'Back to generated', danger: true },
    () => gateway.resetConfig(name.value),
  )
  busy.value = false
  if (ok) void load()
}

onBeforeRouteLeave(() => !edited.value || confirmAction({ title: 'Leave without saving?', detail: 'The edit of this config is not saved.', action: 'Leave', danger: true }))
</script>

<template>
  <PageHeader :title="name" :subtitle="c ? `${proto(c.backend)} · ${c.path}` : undefined">
    <template #chips>
      <template v-if="c">
        <StateChip v-if="c.overridden" state="warn"><span :title="utc(c.updated_at)">edited by {{ c.updated_by }} {{ ago(c.updated_at) }}</span></StateChip>
        <StateChip v-else state="ok">generated</StateChip>
        <StateChip v-if="c.stale" state="bad">older than generated</StateChip>
        <StateChip v-if="c.secret">holds secrets</StateChip>
      </template>
    </template>
    <template #actions>
      <RouterLink :to="{ name: 'settings', query: { tab: 'advanced' } }" class="btn-secondary">All configs</RouterLink>
    </template>
  </PageHeader>

  <p v-if="error" class="card mb-4 p-4 text-sm text-red-700 dark:text-red-300">{{ error }}</p>
  <p v-if="!c && !error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="c">
    <p v-if="c.error" class="card mb-4 p-4 text-sm text-red-700 dark:text-red-300">{{ c.error }}</p>
    <p v-if="c.overridden" class="mb-4 rounded-md bg-amber-50 p-3 text-sm text-amber-900 dark:bg-amber-900/30 dark:text-amber-100">
      Edited by hand: changes of the settings do not reach this config until it is put back to generated.
      <template v-if="c.stale">
        The generated config has changed since the edit (a setting or a new version): see <em>Generated since the edit</em>, then bring the change into the edit, keep the edit as it is, or go back to generated.
        <button type="button" class="btn-secondary ml-1 mt-2" :disabled="busy" @click="keepOverride">Keep the edit as it is</button>
      </template>
    </p>
    <TabBar :tabs="tabs" />

    <section v-if="active === 'edit'" class="card p-3">
      <textarea v-model="text" class="input code min-h-[60vh] resize-y whitespace-pre" spellcheck="false" wrap="off" aria-label="Config" />
      <div class="mt-3 flex flex-wrap items-center gap-2">
        <button type="button" class="btn-primary" :disabled="busy || !edited" @click="save">Save and restart</button>
        <button v-if="edited" type="button" class="btn-secondary" @click="text = c.effective">Undo the edit</button>
        <button v-if="c.overridden" type="button" class="btn-danger ml-auto" :disabled="busy" @click="resetToGenerated">Back to generated</button>
      </div>
    </section>

    <section v-else-if="active === 'diff'" class="card overflow-x-auto p-3">
      <p v-if="!c.diff.length" class="p-3 text-sm text-slate-500">The daemon runs with the generated config.</p>
      <pre v-else class="code"><template v-for="(h, i) in hunks" :key="i"><span v-if="'fold' in h" class="block text-slate-400 select-none">⋯ {{ h.fold }} equal lines</span><span v-else class="block" :class="h.op === '+' ? 'bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-100' : h.op === '-' ? 'bg-red-100 text-red-900 dark:bg-red-900/40 dark:text-red-100' : ''">{{ h.op }} {{ h.text }}</span></template></pre>
    </section>

    <section v-else-if="active === 'since'" class="card overflow-x-auto p-3">
      <p class="mb-2 text-xs text-slate-500">The generated config when the edit was saved (−) and now (+).</p>
      <pre class="code"><template v-for="(h, i) in sinceHunks" :key="i"><span v-if="'fold' in h" class="block text-slate-400 select-none">⋯ {{ h.fold }} equal lines</span><span v-else class="block" :class="h.op === '+' ? 'bg-emerald-100 text-emerald-900 dark:bg-emerald-900/40 dark:text-emerald-100' : h.op === '-' ? 'bg-red-100 text-red-900 dark:bg-red-900/40 dark:text-red-100' : ''">{{ h.op }} {{ h.text }}</span></template></pre>
    </section>

    <section v-else class="card overflow-x-auto p-3">
      <pre class="code">{{ c.generated }}</pre>
    </section>
  </template>
</template>

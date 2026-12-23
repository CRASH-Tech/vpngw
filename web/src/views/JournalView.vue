<script setup lang="ts">
import { computed, reactive, ref, watch } from 'vue'
import { useRoute, useRouter } from 'vue-router'
import PageHeader from '@/components/PageHeader.vue'
import Icon from '@/components/Icon.vue'
import { access, journalFilters, journalQuery, type JournalFilter, type JournalPage } from '@/api/access'
import { proto, utc, when } from '@/lib/format'

// Journal: sign-ins, sessions, refusals and admin actions, newest first.
// The filters and the page are in the address.
const route = useRoute()
const router = useRouter()
const page = ref<JournalPage | null>(null)
const error = ref('')
const loading = ref(false)

const fromRoute = () => Object.fromEntries(journalFilters.map((k) => [k, String(route.query[k] ?? '')])) as Record<JournalFilter, string>
const form = reactive(fromRoute())
const before = computed(() => Number(route.query.before ?? 0) || undefined)
const filtered = computed(() => journalFilters.some((k) => route.query[k]))

async function load() {
  loading.value = true
  try {
    page.value = await access.journal(journalQuery(fromRoute(), before.value))
    error.value = ''
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  } finally {
    loading.value = false
  }
}
watch(
  () => route.query,
  () => {
    Object.assign(form, fromRoute())
    void load()
  },
  { immediate: true },
)

const apply = () => {
  const query: Record<string, string> = {}
  for (const k of journalFilters) if (form[k].trim()) query[k] = form[k].trim()
  void router.push({ query })
}
const clear = () => void router.push({ query: {} })
const older = () => void router.push({ query: { ...route.query, before: String(page.value?.before) } })
const newest = () => void router.push({ query: { ...route.query, before: undefined } })
const showFilters = ref(false) // on a phone the filters fold
const csv = computed(() => `/api/journal.csv?${journalQuery(fromRoute())}`)
const levelClass = (l: string) => (l === 'error' ? '!bg-red-100 dark:!bg-red-900/50' : l === 'warn' ? '!bg-amber-100 dark:!bg-amber-900/50' : '')
</script>

<template>
  <PageHeader title="Journal">
    <template #actions>
      <button type="button" class="btn-secondary md:hidden" :aria-expanded="showFilters" @click="showFilters = !showFilters"><Icon name="filter" class="!h-4 !w-4" />Filter</button>
      <a :href="csv" class="btn-secondary"><Icon name="download" class="!h-4 !w-4" />CSV</a>
    </template>
  </PageHeader>

  <form class="card mb-4 gap-3 p-4 sm:grid-cols-2 md:grid lg:grid-cols-4 2xl:grid-cols-7" :class="showFilters || filtered ? 'grid' : 'hidden'" @submit.prevent="apply">
    <label class="field">
      <span class="font-medium">User</span>
      <input v-model="form.user" class="input" />
    </label>
    <label class="field">
      <span class="font-medium">Event</span>
      <select v-model="form.event" class="input" :class="form.event ? '' : 'select-empty'" @change="apply">
        <option value="">All</option>
        <option v-for="e in page?.events ?? []" :key="e" :value="e">{{ e }}</option>
      </select>
    </label>
    <label class="field">
      <span class="font-medium">Protocol</span>
      <select v-model="form.protocol" class="input" :class="form.protocol ? '' : 'select-empty'" @change="apply">
        <option value="">All</option>
        <option v-for="p in page?.protocols ?? []" :key="p" :value="p">{{ proto(p) }}</option>
      </select>
    </label>
    <label class="field">
      <span class="font-medium">From</span>
      <input v-model="form.since" type="date" class="input" @change="apply" />
    </label>
    <label class="field">
      <span class="font-medium">To</span>
      <input v-model="form.until" type="date" class="input" @change="apply" />
    </label>
    <label class="field">
      <span class="font-medium">Text</span>
      <input v-model="form.q" class="input" placeholder="message or address" />
    </label>
    <div class="flex items-end gap-2">
      <button class="btn-primary"><Icon name="filter" class="!h-4 !w-4" />Filter</button>
      <button v-if="filtered" type="button" class="btn-secondary" @click="clear">Clear</button>
    </div>
  </form>

  <p v-if="error" class="mb-3 text-sm text-red-700 dark:text-red-300">{{ error }}</p>
  <p v-if="!page" class="text-sm text-slate-500">Loading…</p>
  <template v-else>
    <div class="card hidden overflow-x-auto md:block" :class="loading ? 'opacity-60' : ''">
      <table class="data-table">
        <thead>
          <tr>
            <th>Time</th>
            <th>Event</th>
            <th>User</th>
            <th>Protocol</th>
            <th>Address</th>
            <th>Message</th>
            <th>By</th>
          </tr>
        </thead>
        <tbody>
          <tr v-for="e in page.entries" :key="e.id">
            <td class="whitespace-nowrap" :title="utc(e.time)">{{ when(e.time) }}</td>
            <td><span class="chip font-mono whitespace-nowrap" :class="levelClass(e.level)">{{ e.event }}</span></td>
            <td>
              <span v-if="e.user" class="inline-flex items-center gap-1 whitespace-nowrap">
                <RouterLink :to="{ name: 'user', params: { name: e.user } }" class="hover:underline">{{ e.user }}</RouterLink>
                <RouterLink :to="{ query: { user: e.user } }" :title="`Only ${e.user}`" class="text-slate-400 hover:text-slate-700 dark:hover:text-slate-200"><Icon name="filter" class="!h-3.5 !w-3.5" /></RouterLink>
              </span>
            </td>
            <td>{{ e.proto ? proto(e.proto) : '' }}</td>
            <td class="font-mono text-xs">{{ e.ip }}</td>
            <td class="min-w-64 wrap-anywhere">{{ e.message }}</td>
            <td class="text-xs text-slate-500">{{ e.actor }}</td>
          </tr>
          <tr v-if="!page.entries.length">
            <td colspan="7" class="py-8 text-center text-slate-500">{{ filtered ? 'Nothing matches.' : 'Empty.' }}</td>
          </tr>
        </tbody>
      </table>
    </div>
    <div class="space-y-2 md:hidden" :class="loading ? 'opacity-60' : ''">
      <div v-for="e in page.entries" :key="e.id" class="rounded-lg border border-slate-200 p-3 text-sm dark:border-slate-800">
        <p class="flex flex-wrap items-center gap-1.5">
          <span class="chip font-mono" :class="levelClass(e.level)">{{ e.event }}</span>
          <RouterLink v-if="e.user" :to="{ name: 'user', params: { name: e.user } }" class="font-medium hover:underline">{{ e.user }}</RouterLink>
          <span class="ml-auto text-xs text-slate-500" :title="utc(e.time)">{{ when(e.time) }}</span>
        </p>
        <p v-if="e.message" class="mt-1 wrap-anywhere">{{ e.message }}</p>
        <p class="mt-1 text-xs text-slate-500">{{ [e.proto ? proto(e.proto) : '', e.ip, e.actor ? `by ${e.actor}` : ''].filter(Boolean).join(' · ') }}</p>
      </div>
      <p v-if="!page.entries.length" class="py-8 text-center text-slate-500">{{ filtered ? 'Nothing matches.' : 'Empty.' }}</p>
    </div>
    <div class="mt-3 flex gap-2">
      <button v-if="before" type="button" class="btn-secondary" @click="newest">Newest</button>
      <button v-if="page.before" type="button" class="btn-secondary" @click="older">Older</button>
    </div>
  </template>
</template>

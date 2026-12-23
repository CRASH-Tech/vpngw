<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import CopyButton from './CopyButton.vue'
import LoginsTable, { type ProfileLink } from './LoginsTable.vue'
import { me as meAPI, type Me, type MeRules } from '@/api/me'
import { ApiError } from '@/api/client'
import { notify } from '@/lib/notify'
import { commonNotes, examples, isNetwork, loginEntries, parseEntries, quickPicks, sameRules, withLogin, type LoginView, type Note, type Rules } from '@/lib/rules'

// The user's own rules on the portal: what stays outside the VPN on every
// login, each login's list, what they would do before saving (preview), and
// how to set them up.
const props = defineProps<{ me: Me; profiles: (l: LoginView) => ProfileLink[]; profilesNote?: string }>()
const emit = defineEmits<{ saved: [] }>()

const saved = ref<MeRules | null>(null)
const draft = ref<Rules>({ exclude: [], logins: [] })
const preview = ref<MeRules | null>(null)
const busy = ref(false)
const error = ref('')
const openGroup = ref<string | null>(null)
const text = ref('')
const newEntry = ref('')

async function load() {
  try {
    saved.value = await meAPI.rules()
    draft.value = copy(saved.value.rules)
    preview.value = null
    error.value = ''
  } catch (err) {
    error.value = err instanceof Error ? err.message : String(err)
  }
}
onMounted(load)

const copy = (r: Rules): Rules => ({ exclude: (r.exclude ?? []).map((e) => ({ ...e })), logins: (r.logins ?? []).map((l) => ({ group: l.group, entries: [...l.entries] })) })
const dirty = computed(() => !!saved.value && !sameRules(draft.value, saved.value.rules))

// What the draft does, asked of the server a moment after the last change.
let timer: ReturnType<typeof setTimeout> | undefined
watch(
  draft,
  () => {
    clearTimeout(timer)
    if (!dirty.value) return void (preview.value = null)
    timer = setTimeout(async () => {
      try {
        preview.value = await meAPI.previewRules(draft.value)
      } catch (err) {
        if (err instanceof ApiError && err.data.notes) preview.value = err.data as unknown as MeRules
        else notify(err instanceof Error ? err.message : String(err), true)
      }
    }, 400)
  },
  { deep: true },
)
onBeforeUnmount(() => clearTimeout(timer))

const logins = computed<LoginView[]>(() => (dirty.value && preview.value ? preview.value.logins : props.me.logins))
const notes = computed<Note[]>(() => (dirty.value && preview.value ? preview.value.notes : (saved.value?.notes ?? [])))
const common = computed(() => commonNotes(notes.value))
const hasErrors = computed(() => notes.value.some((n) => n.error))

// The list for every login.
const exclude = computed(() => draft.value.exclude ?? [])
function addExclusion(entry: string) {
  for (const e of parseEntries(entry)) {
    const x = e.replace(/^!/, '')
    if (!exclude.value.some((v) => v.entry.toLowerCase() === x.toLowerCase())) draft.value.exclude = [...exclude.value, { entry: x }]
  }
  newEntry.value = ''
}
const removeExclusion = (i: number) => (draft.value.exclude = exclude.value.filter((_, j) => j !== i))

// One login's list, edited as text.
function toggle(group: string) {
  openGroup.value = openGroup.value === group ? null : group
  text.value = openGroup.value === null ? '' : loginEntries(draft.value, group).join('\n')
}
watch(text, (t) => {
  if (openGroup.value !== null) draft.value = withLogin(draft.value, openGroup.value, parseEntries(t))
})
const useExample = (entries: string[]) => (text.value = entries.join('\n'))

async function save() {
  busy.value = true
  try {
    const out = await meAPI.saveRules(draft.value)
    saved.value = out
    draft.value = copy(out.rules)
    preview.value = null
    if (openGroup.value !== null) text.value = loginEntries(draft.value, openGroup.value).join('\n')
    notify(out.message || 'Saved.')
    emit('saved')
  } catch (err) {
    if (err instanceof ApiError && err.data.notes) preview.value = err.data as unknown as MeRules
    notify(err instanceof Error ? err.message : String(err), true)
  } finally {
    busy.value = false
  }
}
function discard() {
  if (!saved.value) return
  draft.value = copy(saved.value.rules)
  if (openGroup.value !== null) text.value = loginEntries(draft.value, openGroup.value).join('\n')
}
// The help is open for someone without rules yet.
const helpOpen = computed(() => !!saved.value && !saved.value.rules.exclude?.length && !saved.value.rules.logins?.length)
const internetLogins = computed(() => props.me.logins.filter((l) => l.internet).map((l) => l.login))
</script>

<template>
  <p v-if="error" class="card p-4 text-sm text-red-700 dark:text-red-300">{{ error }}</p>

  <div v-if="dirty" class="sticky top-2 z-10 flex flex-wrap items-center gap-3 rounded-md border border-amber-300 bg-amber-50 p-3 text-sm text-amber-900 shadow-sm dark:border-amber-700 dark:bg-amber-950 dark:text-amber-100">
    <span class="flex-1">Not saved yet: the tables show what the rules would do.<template v-if="hasErrors"> Fix the errors first.</template></span>
    <button type="button" class="btn-secondary !py-1 !text-xs" :disabled="busy" @click="discard">Discard</button>
    <button type="button" class="btn-primary !py-1 !text-xs" :disabled="busy || hasErrors" @click="save">Save</button>
  </div>

  <div class="grid items-start gap-4 lg:grid-cols-[1fr_22rem]">
    <div class="min-w-0">
      <section class="card p-4">
        <h2 class="text-sm font-semibold">Not through the VPN</h2>
        <p class="mb-3 text-xs text-slate-500">On every login: your home network, a network behind another VPN, sites. They are never routed into the tunnel.</p>
        <ul v-if="exclude.length" class="mb-3 divide-y divide-slate-100 dark:divide-slate-800">
          <li v-for="(x, i) in exclude" :key="x.entry" class="flex flex-wrap items-center gap-3 py-1.5 text-sm">
            <span class="font-mono">{{ x.entry }}</span>
            <label v-if="isNetwork(x.entry)" class="flex items-center gap-1 text-xs text-slate-600 dark:text-slate-300" title="Its names are resolved by the other VPN's client. The price: Windows may then ask your home provider's resolvers too.">
              <input v-model="x.own_dns" type="checkbox" /> has its own DNS
            </label>
            <span class="flex-1" />
            <button type="button" class="btn-secondary !px-2 !py-0.5 !text-xs" :aria-label="`Remove ${x.entry}`" @click="removeExclusion(i)">Remove</button>
          </li>
        </ul>
        <p v-else class="mb-3 text-sm text-slate-500">Nothing: everything your logins give goes through the VPN.</p>
        <form class="flex flex-wrap items-center gap-2" @submit.prevent="addExclusion(newEntry)">
          <input v-model="newEntry" class="input !w-64 font-mono" placeholder="192.168.1.0/24 or bank.com" autocomplete="off" spellcheck="false" aria-label="Network or site" />
          <button type="submit" class="btn-secondary !py-1 !text-xs" :disabled="!newEntry.trim()">Add</button>
          <span class="text-xs text-slate-500">Quick:</span>
          <button
            v-for="q in quickPicks"
            :key="q"
            type="button"
            class="rounded-full bg-slate-100 px-2 py-0.5 font-mono text-xs hover:bg-slate-200 disabled:opacity-40 dark:bg-slate-800 dark:hover:bg-slate-700"
            :disabled="exclude.some((x) => x.entry === q)"
            @click="addExclusion(q)"
          >
            {{ q }}
          </button>
        </form>
        <p v-if="exclude.some((x) => x.own_dns)" class="mt-2 text-xs text-slate-500">
          <i>Has its own DNS</i>: another VPN's client resolves the names of that network. The price: Windows may then ask your home provider's resolvers too.
        </p>
        <p v-for="(n, i) in common" :key="i" class="mt-1 text-xs" :class="n.error ? 'text-red-700 dark:text-red-300' : 'text-amber-700 dark:text-amber-300'">
          <template v-if="n.entry && !n.text.includes(n.entry)"><span class="font-mono">{{ n.entry }}</span>: </template>{{ n.text }}
        </p>
      </section>

    </div>

    <details class="card p-4 text-sm" :open="helpOpen">
      <summary class="cursor-pointer text-sm font-semibold">How to set it up <span class="font-normal text-slate-500">· examples</span></summary>
      <div class="mt-2">
      <p class="text-xs text-slate-600 dark:text-slate-300">
        An entry is a network (<code>192.168.1.0/24</code>), a site with its subdomains (<code>google.com</code>; <code>*.ru</code> for a whole country domain) or
        <code>*</code>, every site. Without <code>!</code> only what is listed goes through the VPN; <code>!</code> keeps it outside. The most specific entry decides:
        <code>!10.0.0.0/8</code> and <code>10.4.0.0/16</code> leave 10.4.0.0/16 in.
      </p>
      <ul class="mt-3 space-y-3">
        <li v-for="ex in examples" :key="ex.title">
          <p class="font-medium">{{ ex.title }}</p>
          <div class="mt-1 flex items-center gap-2">
            <code class="flex-1 rounded bg-slate-100 px-2 py-1 text-xs dark:bg-slate-800">{{ ex.entries.join(', ') }}</code>
            <button v-if="ex.every" type="button" class="btn-secondary !px-2 !py-0.5 !text-xs" @click="addExclusion(ex.entries.join(' '))">Add</button>
            <CopyButton v-else :text="ex.entries.join('\n')" what="Entries" />
          </div>
          <p class="mt-1 text-xs text-slate-500">{{ ex.every ? 'Not through the VPN, on every login. ' : 'In a login’s Rules. ' }}{{ ex.note }}</p>
        </li>
      </ul>
      <h3 class="mt-4 text-xs font-semibold">Good to know</h3>
      <ul class="mt-1 list-disc space-y-1 pl-4 text-xs text-slate-600 dark:text-slate-300">
        <li>
          A list of sites needs a login with the internet:
          <template v-if="internetLogins.length"><span class="font-mono">{{ internetLogins.join(', ') }}</span>.</template>
          <template v-else>none of yours has it.</template>
        </li>
        <li>Browsers with their own DNS over HTTPS ask past the VPN's DNS server: turn it off for site rules to work.</li>
        <li>Sites and networks follow the rules at once; new routes come when you reconnect (Windows IKEv2, strongSwan on Android: download the profile again).</li>
        <li>At most 100 networks and 500 sites, all lists together.</li>
      </ul>
      </div>
    </details>
  </div>

  <section id="my-logins" class="card">
    <div class="p-4 pb-2">
      <h2 class="text-sm font-semibold">My logins</h2>
      <p class="text-xs text-slate-500">Each login is what one of your groups gives (<code>user@group</code>); <i>Rules</i> narrows it.</p>
    </div>
    <LoginsTable :logins="logins" :notes="notes" :open-group="openGroup" editable :profiles="profiles" :profiles-note="profilesNote" @toggle="toggle">
      <template #edit="{ login }">
        <div class="grid gap-3 md:grid-cols-[1fr_16rem]">
          <label class="block text-sm">
            <span class="mb-1 block text-xs text-slate-500">Rules of <span class="font-mono">{{ login.login }}</span>, one a line</span>
            <textarea v-model="text" rows="6" class="input font-mono text-xs" spellcheck="false" placeholder="!*.ru&#10;youtube.com&#10;10.1.0.0/16" />
          </label>
          <div class="text-xs text-slate-600 dark:text-slate-300">
            <p>An entry without <code>!</code>: only what is listed goes through the VPN. <code>!entry</code>: not through the VPN. The table above shows the result before you save.</p>
            <label class="mt-2 block">
              <span class="mb-1 block text-slate-500">Start from an example</span>
              <select class="input !text-xs" @change="(e) => { const ex = examples.find((x) => x.title === (e.target as HTMLSelectElement).value); if (ex) useExample(ex.entries); (e.target as HTMLSelectElement).value = '' }">
                <option value="">Choose…</option>
                <option v-for="ex in examples.filter((x) => !x.every)" :key="ex.title" :value="ex.title">{{ ex.title }}</option>
              </select>
            </label>
          </div>
        </div>
      </template>
    </LoginsTable>
  </section>
</template>

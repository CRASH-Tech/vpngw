<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import Icon from './Icon.vue'
import { me as meAPI, type MeRules } from '@/api/me'
import { ApiError } from '@/api/client'
import { countryName, flag } from '@/lib/geo'
import { notify } from '@/lib/notify'
import { directOf, loginRules, notesOf, onlyOf, parseEntries, reconnectNote, routing, sameRules, withLogin, type LoginRules, type LoginView, type Note } from '@/lib/rules'

// A user's logins as the portal and the panel show them: one row each (a
// card on a phone) with the exit, what goes via the VPN and what direct,
// the VPN DNS and the profiles. On the portal (editable) Rules turns a row
// into its editor, showing what the rules would do before they are saved;
// in the panel the details slot opens under a row.
export interface ProfileLink {
  label: string // what it is (the title)
  href: string
  text?: string // a short name shown instead of Download
}
const props = defineProps<{
  logins: LoginView[]
  live: string[] // logins connected now
  profiles: (l: LoginView) => ProfileLink[]
  editable?: boolean
}>()
const emit = defineEmits<{ saved: [] }>()
const slots = defineSlots<{ details?: (p: { login: LoginView }) => unknown }>()
const open = ref<string | null>(null)
const toggle = (login: string) => (open.value = open.value === login ? null : login)

const saved = ref<MeRules | null>(null)
const editing = ref<string | null>(null)
const draft = ref<LoginRules>({ group: '', entries: [] })
const preview = ref<MeRules | null>(null)
const busy = ref(false)
const message = (err: unknown) => (err instanceof Error ? err.message : String(err))

async function load() {
  if (!props.editable) return
  try {
    saved.value = await meAPI.rules()
  } catch (err) {
    notify(message(err), true)
  }
}
onMounted(load)

const next = computed(() => (saved.value ? withLogin(saved.value.rules, draft.value) : null))
const dirty = computed(() => editing.value !== null && !!saved.value && !!next.value && !sameRules(next.value, saved.value.rules))

let timer: ReturnType<typeof setTimeout> | undefined
watch(
  draft,
  () => {
    clearTimeout(timer)
    if (!dirty.value) return void (preview.value = null)
    timer = setTimeout(async () => {
      try {
        preview.value = await meAPI.previewRules(next.value!)
      } catch (err) {
        if (err instanceof ApiError && err.data.notes) preview.value = err.data as unknown as MeRules
        else notify(message(err), true)
      }
    }, 300)
  },
  { deep: true },
)
onBeforeUnmount(() => clearTimeout(timer))

function edit(group: string) {
  if (!saved.value) return
  editing.value = group
  draft.value = loginRules(saved.value.rules, group)
  onlyText.value = onlyOf(draft.value).join('\n')
  directText.value = directOf(draft.value).join('\n')
  preview.value = null
}
function cancel() {
  editing.value = null
  preview.value = null
}
async function save() {
  if (!next.value) return
  busy.value = true
  try {
    const out = await meAPI.saveRules(next.value)
    saved.value = out
    cancel()
    notify(out.message || 'Saved.')
    emit('saved')
  } catch (err) {
    if (err instanceof ApiError && err.data.notes) preview.value = err.data as unknown as MeRules
    notify(message(err), true)
  } finally {
    busy.value = false
  }
}

// The draft's two lists, edited as text: one entry a line (or separated
// by spaces and commas), "!" ignored.
const onlyText = ref('')
const directText = ref('')
const uniq = (xs: string[]) => xs.filter((x, i) => xs.findIndex((y) => y.toLowerCase() === x.toLowerCase()) === i)
const read = (text: string) => uniq(parseEntries(text).map((e) => e.replace(/^!/, '')).filter((e) => e !== ''))
watch([onlyText, directText], ([only, direct]) => {
  if (editing.value === null) return
  draft.value = { ...draft.value, entries: [...read(only), ...read(direct).map((e) => `!${e}`)] }
})
const textRows = (text: string) => Math.min(8, Math.max(2, text.split('\n').length + 1))
const vpnDNS = computed({
  get: () => !draft.value.own_dns,
  set: (on: boolean) => (draft.value = { ...draft.value, own_dns: !on }),
})

const logins = computed<LoginView[]>(() => (dirty.value && preview.value ? preview.value.logins : props.logins))
const notes = computed<Note[] | null>(() => (dirty.value && preview.value ? preview.value.notes : (saved.value?.notes ?? null)))
const hasErrors = computed(() => dirty.value && !!preview.value?.notes.some((n) => n.error))

const rows = computed(() =>
  logins.value.map((l) => {
    const internet = !!l.internet || !!l.full_tunnel
    return {
      l,
      ...routing(l),
      live: props.live.some((x) => x.toLowerCase() === l.login.toLowerCase()),
      dnsEditable: internet || !!(editing.value === l.group && draft.value.own_dns),
      profiles: props.profiles(l),
      notes: notes.value ? notesOf(notes.value, l.group) : (l.notes ?? []),
      reconnect: reconnectNote(l.reconnect),
      editing: editing.value === l.group,
      open: open.value === l.login,
    }
  }),
)
const action = computed(() => props.editable || !!slots.details)
const cols = computed(() => (action.value ? 'md:grid-cols-[auto_auto_minmax(0,1fr)_minmax(0,1fr)_auto_auto_auto]' : 'md:grid-cols-[auto_auto_minmax(0,1fr)_minmax(0,1fr)_auto_auto]'))

async function copy(text: string) {
  try {
    await navigator.clipboard.writeText(text)
    notify('Login copied.')
  } catch {
    notify('The browser did not let the page copy: select the text and copy it.', true)
  }
}
const noteClass = (n: Note) => (n.error ? 'text-red-700 dark:text-red-300' : 'text-amber-700 dark:text-amber-300')
const cell = 'grid grid-cols-[5.5rem_minmax(0,1fr)] items-start gap-x-3 md:block md:px-3 md:py-2.5'
const label = 'pt-0.5 text-slate-500 md:hidden'
</script>

<template>
  <div :class="['text-sm max-md:space-y-3 md:grid', cols]">
    <div class="hidden border-b border-slate-200 font-medium text-slate-500 md:col-span-full md:grid md:grid-cols-subgrid dark:border-slate-800" role="row">
      <span class="px-3 py-2">Login</span>
      <span class="px-3 py-2">Exit</span>
      <span class="px-3 py-2">Via VPN</span>
      <span class="px-3 py-2">Direct</span>
      <span class="px-3 py-2">VPN DNS</span>
      <span class="px-3 py-2">Profile</span>
      <span v-if="action" />
    </div>

    <div
      v-for="(r, i) in rows"
      :key="r.l.login"
      :data-login="r.l.login"
      :class="[
        'max-md:space-y-2 max-md:rounded-lg max-md:border max-md:p-3 md:col-span-full md:grid md:grid-cols-subgrid md:border-b',
        r.editing || r.open
          ? 'border-accent bg-accent/5 md:outline md:outline-1 md:-outline-offset-1 md:outline-accent'
          : ['border-slate-200 dark:border-slate-800', i % 2 ? 'md:bg-[var(--color-row-even)] dark:md:bg-[var(--color-row-even-dark)]' : ''],
      ]"
    >
      <div class="flex min-h-6 items-center gap-1.5 md:self-start md:px-3 md:py-2.5">
        <span v-if="r.live" class="h-2 w-2 flex-none rounded-full bg-emerald-500" title="Connected now" aria-label="Connected now" />
        <span class="font-mono text-xs whitespace-nowrap max-md:flex-1 max-md:text-sm">{{ r.l.login }}</span>
        <button type="button" class="btn-secondary !p-0.5" :aria-label="`Copy ${r.l.login}`" title="Copy" @click="copy(r.l.login)"><Icon name="copy" class="!h-3.5 !w-3.5" /></button>
      </div>

      <p v-if="r.l.error" class="text-red-700 md:col-span-5 md:px-3 md:py-2.5 dark:text-red-300">{{ r.l.error }}</p>
      <template v-else>
        <div :class="cell">
          <span :class="label">Exit</span>
          <span class="flex min-h-6 items-center whitespace-nowrap">
            <span v-if="r.l.exit_cc" class="flag mr-1.5" :title="countryName(r.l.exit_cc)">{{ flag(r.l.exit_cc) }}</span>{{ r.l.exit || '—' }}
          </span>
        </div>

        <div :class="cell">
          <span :class="label">Via VPN</span>
          <textarea
            v-if="r.editing"
            v-model="onlyText"
            :rows="textRows(onlyText)"
            class="input font-mono !text-xs"
            :placeholder="r.via.join('\n') || 'example.com'"
            aria-label="Only via VPN"
            spellcheck="false"
          />
          <span v-else class="flex min-h-6 flex-wrap items-center gap-1">
            <span v-for="v in r.via" :key="v" class="chip font-mono">{{ v }}</span>
            <span v-if="!r.via.length" class="text-slate-500">—</span>
          </span>
        </div>

        <div :class="cell">
          <span :class="label">Direct</span>
          <textarea
            v-if="r.editing"
            v-model="directText"
            :rows="textRows(directText)"
            class="input font-mono !text-xs"
            :placeholder="'192.0.2.0/24\nexample.org'"
            aria-label="Direct"
            spellcheck="false"
          />
          <span v-else class="flex min-h-6 flex-wrap items-center gap-1">
            <span v-for="v in r.direct" :key="v" class="chip font-mono">{{ v }}</span>
            <span v-if="r.rest" class="text-slate-500">rest</span>
            <span v-else-if="!r.direct.length" class="text-slate-500">—</span>
          </span>
        </div>

        <div :class="cell">
          <span :class="label">VPN DNS</span>
          <label v-if="r.editing && r.dnsEditable" class="flex min-h-6 items-center gap-1.5 whitespace-nowrap"><input v-model="vpnDNS" type="checkbox" /> Use</label>
          <span v-else class="flex min-h-6 items-center">{{ r.dns ? 'Yes' : 'No' }}</span>
        </div>

        <div :class="cell">
          <span :class="label">Profile</span>
          <span class="flex min-h-6 flex-wrap items-center gap-x-2.5 gap-y-1">
            <template v-for="p in r.profiles" :key="p.href">
              <a v-if="p.text" :href="p.href" class="font-mono text-xs whitespace-nowrap underline underline-offset-2" :title="p.label">{{ p.text }}</a>
              <a v-else :href="p.href" class="btn-secondary !px-2 !py-1 !text-xs whitespace-nowrap" :title="p.label"><Icon name="download" class="!h-3.5 !w-3.5" />Download</a>
            </template>
            <span v-if="!r.profiles.length" class="flex min-h-6 items-center text-slate-500">—</span>
          </span>
        </div>
      </template>

      <div v-if="action" class="flex gap-1.5 max-md:justify-end md:flex-col md:items-end md:px-3 md:py-2.5">
        <template v-if="r.editing">
          <button type="button" class="btn-primary !py-1 !text-xs" :disabled="busy || !dirty || hasErrors" @click="save">Save</button>
          <button type="button" class="btn-secondary !py-1 !text-xs" :disabled="busy" @click="cancel">Cancel</button>
        </template>
        <button v-else-if="!r.l.error && editable" type="button" class="btn-secondary !py-1 !text-xs" :disabled="!saved || (editing !== null && dirty)" @click="edit(r.l.group)">Rules</button>
        <button
          v-if="slots.details"
          type="button"
          class="btn-secondary !p-1"
          :aria-expanded="r.open"
          :aria-label="`${r.open ? 'Hide' : 'Show'} the details of ${r.l.login}`"
          :title="r.open ? 'Hide details' : 'Details'"
          @click="toggle(r.l.login)"
        >
          <Icon name="chevron" :class="['!h-4 !w-4 transition-transform', r.open ? '' : '-rotate-90']" />
        </button>
      </div>

      <div v-if="r.open" class="md:col-span-full md:px-3 md:pb-3">
        <div class="rounded-md border border-slate-200 bg-slate-50 p-3 dark:border-slate-700 dark:bg-slate-950">
          <slot name="details" :login="r.l" />
        </div>
      </div>

      <div v-if="r.reconnect || r.notes.length || r.l.warnings?.length" class="text-xs md:col-span-full md:px-3 md:pb-2.5">
        <p v-if="r.reconnect" class="text-emerald-700 dark:text-emerald-300">{{ r.reconnect }}</p>
        <p v-for="(n, j) in r.notes" :key="j" :class="noteClass(n)">
          <template v-if="n.entry && !n.text.includes(n.entry)"><span class="font-mono">{{ n.entry }}</span>: </template>{{ n.text }}
        </p>
        <p v-for="w in r.l.warnings" :key="w" class="text-amber-700 dark:text-amber-300">{{ w }}</p>
      </div>
    </div>

    <p v-if="!rows.length" class="py-6 text-center text-slate-500 md:col-span-full">No logins.</p>
  </div>
</template>

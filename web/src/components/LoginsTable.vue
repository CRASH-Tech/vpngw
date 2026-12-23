<script setup lang="ts">
import { computed } from 'vue'
import Icon from './Icon.vue'
import { mode, modeTitle, notesOf, outside, reconnectNote, through, type LoginView, type Note } from '@/lib/rules'

// The logins of a user, one row each: what goes through the VPN and what
// stays outside it, DNS, the mode, and (portal) the profiles of the
// protocol and platform chosen. A row can open (slot "edit") to change the
// login's list.
export interface ProfileLink {
  label: string
  href: string
}

const props = defineProps<{
  logins: LoginView[]
  notes?: Note[]
  openGroup?: string | null
  editable?: boolean
  profiles?: (l: LoginView) => ProfileLink[]
  profilesNote?: string
}>()
const emit = defineEmits<{ toggle: [group: string] }>()

const rows = computed(() =>
  props.logins.map((l) => ({
    l,
    through: through(l),
    outside: outside(l),
    mode: mode(l),
    notes: notesOf(props.notes ?? l.notes ?? [], l.group),
    reconnect: reconnectNote(l.reconnect),
    profiles: props.profiles?.(l) ?? [],
  })),
)
const cols = computed(() => (props.profiles ? 6 : 5) + (props.editable ? 1 : 0))
const noteClass = (n: Note) => (n.error ? 'text-red-700 dark:text-red-300' : 'text-amber-700 dark:text-amber-300')
</script>

<template>
  <div class="overflow-x-auto">
    <table class="data-table">
      <thead>
        <tr>
          <th>Login</th>
          <th>Through the VPN</th>
          <th>Not through the VPN</th>
          <th>DNS</th>
          <th>Mode</th>
          <th v-if="profiles">Profiles</th>
          <th v-if="editable" />
        </tr>
      </thead>
      <tbody>
        <template v-for="r in rows" :key="r.l.login">
          <tr :class="openGroup === r.l.group ? 'bg-slate-50 dark:bg-slate-800/40' : ''">
            <td class="font-mono text-xs whitespace-nowrap align-top">{{ r.l.login }}</td>
            <td v-if="r.l.error" :colspan="cols - 1" class="text-red-700 dark:text-red-300">{{ r.l.error }}</td>
            <template v-else>
              <td class="align-top">
                <span class="flex flex-wrap gap-1">
                  <span v-if="r.through.internet" class="chip whitespace-nowrap">the internet</span>
                  <span v-for="n in r.through.networks" :key="n" class="chip font-mono whitespace-nowrap">{{ n }}</span>
                  <span v-if="r.through.everySite" class="chip whitespace-nowrap">every site</span>
                  <span v-for="s in r.through.sites" :key="s" class="chip font-mono whitespace-nowrap">{{ s }}</span>
                </span>
                <p v-if="r.l.exit" class="mt-1 text-xs text-slate-500">exit: {{ r.l.exit }}</p>
              </td>
              <td class="align-top">
                <span class="flex flex-wrap gap-1">
                  <span v-for="n in r.outside.networks" :key="n" class="chip font-mono whitespace-nowrap">{{ n }}</span>
                  <span v-for="s in r.outside.sites" :key="s" class="chip font-mono whitespace-nowrap">{{ s }}</span>
                </span>
                <p v-if="r.outside.bypass.length" class="mt-1 text-xs text-slate-500" :title="r.outside.bypass.join(', ')">
                  around the exit now: {{ r.outside.bypass.slice(0, 4).join(', ') }}<template v-if="r.outside.bypass.length > 4"> and {{ r.outside.bypass.length - 4 }} more</template>
                </p>
                <span v-if="!r.outside.networks.length && !r.outside.sites.length" class="text-slate-500">—</span>
              </td>
              <td class="text-xs align-top">
                <span v-if="r.l.dns_gateway" class="text-slate-500">this gateway</span>
                <span v-else-if="r.l.dns?.length" class="font-mono">{{ r.l.dns.join(', ') }} {{ r.l.domain }}</span>
                <span v-else class="text-slate-500">your own</span>
              </td>
              <td class="align-top"><span class="chip whitespace-nowrap">{{ modeTitle[r.mode] }}</span></td>
              <td v-if="profiles" class="align-top">
                <span class="flex flex-wrap gap-1">
                  <a v-for="p in r.profiles" :key="p.href" :href="p.href" class="btn-secondary !px-2 !py-1 !text-xs whitespace-nowrap"><Icon name="download" class="!h-3.5 !w-3.5" />{{ p.label }}</a>
                </span>
                <span v-if="!r.profiles.length" class="text-xs text-slate-500">{{ profilesNote || '—' }}</span>
              </td>
            </template>
            <td v-if="editable" class="text-right align-top">
              <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" :aria-expanded="openGroup === r.l.group" @click="emit('toggle', r.l.group)">
                {{ openGroup === r.l.group ? 'Close' : 'Rules' }}
              </button>
            </td>
          </tr>
          <tr v-if="r.notes.length || r.reconnect || r.l.warnings?.length">
            <td />
            <td :colspan="cols - 1" class="!pt-0 text-xs">
              <p v-if="r.reconnect" class="text-emerald-700 dark:text-emerald-300">{{ r.reconnect }}</p>
              <p v-for="(n, i) in r.notes" :key="i" :class="noteClass(n)">
                <template v-if="n.entry && !n.text.includes(n.entry)"><span class="font-mono">{{ n.entry }}</span>: </template>{{ n.text }}<span v-if="n.all" class="text-slate-500"> (every login)</span>
              </p>
              <p v-for="w in r.l.warnings" :key="w" class="text-amber-700 dark:text-amber-300">{{ w }}</p>
            </td>
          </tr>
          <tr v-if="openGroup === r.l.group && $slots.edit">
            <td :colspan="cols" class="bg-slate-50 dark:bg-slate-800/40">
              <slot name="edit" :login="r.l" />
            </td>
          </tr>
        </template>
        <tr v-if="!logins.length">
          <td :colspan="cols" class="py-6 text-center text-slate-500">No logins.</td>
        </tr>
      </tbody>
    </table>
  </div>
</template>

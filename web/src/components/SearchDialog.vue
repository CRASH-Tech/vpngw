<script setup lang="ts">
import { computed, nextTick, onMounted, ref } from 'vue'
import { useRouter, type RouteLocationRaw } from 'vue-router'
import Icon from './Icon.vue'
import { navGroups } from '@/lib/nav'
import { api } from '@/api/client'
import { access, type LiveSessions, type User } from '@/api/access'
import { mesh } from '@/api/mesh'
import { gateway, type Setting } from '@/api/gateway'
import { session } from '@/api/session'
import { searchResults, type MeshLike, type SearchResult } from '@/lib/search'

// Search (Ctrl K): pages, users by name or e-mail, this node's sessions by
// address or user, nodes by name or overlay address, networks by prefix or
// an address inside, settings by title or variable.
const emit = defineEmits<{ close: [] }>()
const router = useRouter()
const q = ref('')
const input = ref<HTMLInputElement>()
const selected = ref(0)
const users = ref<User[]>([])
const sessions = ref<LiveSessions['sessions']>([])
const meshInfo = ref<MeshLike>({ nodes: [], networks: [] })
const settings = ref<Setting[]>([])

const results = computed<SearchResult[]>(() => searchResults(q.value, navGroups, users.value, sessions.value, meshInfo.value, settings.value))

function go(i: number) {
  const r = results.value[i]
  if (!r) return
  void router.push(r.to as RouteLocationRaw)
  emit('close')
}

function onKey(e: KeyboardEvent) {
  if (e.key === 'ArrowDown') {
    selected.value = Math.min(selected.value + 1, results.value.length - 1)
    e.preventDefault()
  } else if (e.key === 'ArrowUp') {
    selected.value = Math.max(selected.value - 1, 0)
    e.preventDefault()
  } else if (e.key === 'Enter') {
    go(selected.value)
  } else if (e.key === 'Escape') {
    emit('close')
  }
}

onMounted(() => {
  void nextTick(() => input.value?.focus())
  access.users().then((r) => (users.value = r.users), () => {})
  api.get<LiveSessions>('/api/sessions').then((r) => (sessions.value = r.sessions), () => {})
  gateway.settings().then((r) => (settings.value = r.settings), () => {})
  if (session.info?.mesh)
    mesh.map().then(
      (m) => (meshInfo.value = { nodes: m.nodes, networks: [...new Set(m.nodes.flatMap((n) => (n.exports ?? []).map((e) => e.prefix)))].sort() }),
      () => {},
    )
})
</script>

<template>
  <div class="fixed inset-0 z-50 flex items-start justify-center bg-black/40 px-4 pt-[12vh]" @click.self="emit('close')">
    <div class="card w-full max-w-lg overflow-hidden shadow-2xl" role="dialog" aria-label="Search">
      <div class="flex items-center gap-2 border-b border-slate-200 px-3 dark:border-slate-800">
        <Icon name="search" class="text-slate-400" />
        <input
          ref="input"
          v-model="q"
          class="w-full bg-transparent py-3 text-sm outline-none"
          placeholder="A page, user, node, network, address or setting…"
          aria-label="Search"
          @input="selected = 0"
          @keydown="onKey"
        />
        <kbd class="text-xs text-slate-400">Esc</kbd>
      </div>
      <ul class="max-h-96 overflow-y-auto py-1">
        <li
          v-for="(r, i) in results"
          :key="r.key"
          class="flex cursor-pointer items-center gap-3 px-3 py-2 text-sm"
          :class="i === selected ? '!bg-slate-200/70 dark:!bg-slate-800' : ''"
          @mousemove="selected = i"
          @click="go(i)"
        >
          <Icon :name="r.icon" class="shrink-0 text-slate-400" />
          <span class="truncate font-medium" :class="r.mono ? 'font-mono' : ''">{{ r.title }}</span>
          <span class="truncate text-xs text-slate-500">{{ r.hint }}</span>
        </li>
        <li v-if="!results.length" class="px-3 py-6 text-center text-sm text-slate-500">Nothing found</li>
      </ul>
    </div>
  </div>
</template>

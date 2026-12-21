<script setup lang="ts">
import { computed, nextTick, onMounted, ref } from 'vue'
import { useRouter } from 'vue-router'
import Icon from './Icon.vue'
import { navGroups } from '@/lib/nav'

// Search (Ctrl K): pages for now; addresses, sessions, users, nodes and
// networks join as their pages move here.
const emit = defineEmits<{ close: [] }>()
const router = useRouter()
const q = ref('')
const input = ref<HTMLInputElement>()
const selected = ref(0)

const results = computed(() => {
  const s = q.value.trim().toLowerCase()
  return navGroups
    .flatMap((g) => g.items.map((i) => ({ ...i, section: g.title ?? '' })))
    .filter((i) => !s || `${i.section} ${i.title} ${i.about ?? ''}`.toLowerCase().includes(s))
})

function go(i: number) {
  const r = results.value[i]
  if (!r) return
  void router.push({ name: r.route })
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

onMounted(() => nextTick(() => input.value?.focus()))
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
          placeholder="Find a page…"
          aria-label="Find a page"
          @input="selected = 0"
          @keydown="onKey"
        />
        <kbd class="text-xs text-slate-400">Esc</kbd>
      </div>
      <ul class="max-h-80 overflow-y-auto py-1">
        <li
          v-for="(r, i) in results"
          :key="r.route"
          class="flex cursor-pointer items-center gap-3 px-3 py-2 text-sm"
          :class="i === selected ? '!bg-slate-200/70 dark:!bg-slate-800' : ''"
          @mousemove="selected = i"
          @click="go(i)"
        >
          <Icon :name="r.icon" class="text-slate-400" />
          <span class="font-medium">{{ r.title }}</span>
          <span class="text-xs text-slate-500">{{ r.section }}</span>
        </li>
        <li v-if="!results.length" class="px-3 py-6 text-center text-sm text-slate-500">Nothing found</li>
      </ul>
    </div>
  </div>
</template>

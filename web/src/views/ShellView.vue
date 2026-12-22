<script setup lang="ts">
import { computed, onBeforeUnmount, onMounted, ref, watch } from 'vue'
import { useRoute } from 'vue-router'
import Icon from '@/components/Icon.vue'
import NavBadge from '@/components/NavBadge.vue'
import SearchDialog from '@/components/SearchDialog.vue'
import ConfirmHost from '@/components/ConfirmHost.vue'
import NotifyHost from '@/components/NotifyHost.vue'
import { session, signOut } from '@/api/session'
import { counts, followSummary, summary } from '@/api/summary'
import { navGroups, sumCounts, type NavGroup, type NavItem } from '@/lib/nav'
import { theme } from '@/lib/theme'

const route = useRoute()
const menuOpen = ref(false)
const searching = ref(false)

// Sections folded by the person, remembered per browser; a folded section
// shows the counters of its pages.
const FOLD_KEY = 'vpngw.folded'
const folded = ref<string[]>(JSON.parse(localStorage.getItem(FOLD_KEY) ?? '[]'))
watch(folded, (f) => localStorage.setItem(FOLD_KEY, JSON.stringify(f)), { deep: true })
const toggle = (g: NavGroup) => {
  folded.value = folded.value.includes(g.id) ? folded.value.filter((x) => x !== g.id) : [...folded.value, g.id]
}
// A page is lit on itself and on the pages of one of its things
// (/admin/access/users/alice under Users).
const isActive = (i: NavItem) => {
  const p = route.path.replace(/^\/admin/, '').replace(/\/$/, '') || '/'
  return i.path === '/' ? p === '/' : p === i.path || p.startsWith(i.path + '/')
}
const isFolded = (g: NavGroup) => folded.value.includes(g.id) && !g.items.some(isActive)
const sectionCounts = (g: NavGroup) => sumCounts(counts.value, g.items.map((i) => i.route))

const initials = computed(() => {
  const parts = (session.info?.username ?? '').split(/[\s._@-]+/).filter(Boolean)
  return ((parts[0]?.[0] ?? '') + (parts[1]?.[0] ?? '')).toUpperCase() || '?'
})

function onKey(e: KeyboardEvent) {
  if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
    e.preventDefault()
    searching.value = !searching.value
  }
}
onMounted(() => {
  window.addEventListener('keydown', onKey)
  followSummary()
})
onBeforeUnmount(() => window.removeEventListener('keydown', onKey))
watch(
  () => route.fullPath,
  () => (menuOpen.value = false),
)

const linkClass =
  'flex items-center gap-3 rounded-md px-3 py-2 text-sm text-slate-600 hover:bg-slate-100 hover:text-slate-900 dark:text-slate-300 dark:hover:bg-slate-800/70 dark:hover:text-white'
const activeClass = '!bg-slate-200/70 !text-slate-900 dark:!bg-slate-800 dark:!text-white'
</script>

<template>
  <div class="min-h-screen md:flex">
    <header class="sticky top-0 z-20 flex items-center justify-between border-b border-slate-200 bg-slate-50/95 px-4 py-3 backdrop-blur md:hidden dark:border-slate-800 dark:bg-slate-950/95">
      <RouterLink :to="{ name: 'home' }" class="font-semibold">vpngw · {{ session.info?.node }}</RouterLink>
      <span class="flex gap-2">
        <button class="btn-secondary" aria-label="Search" @click="searching = true"><Icon name="search" class="!h-4 !w-4" /></button>
        <button class="btn-secondary" :aria-expanded="menuOpen" @click="menuOpen = !menuOpen">Menu</button>
      </span>
    </header>

    <nav
      aria-label="Menu"
      class="fixed inset-x-0 top-[57px] bottom-0 z-10 w-full shrink-0 flex-col overflow-y-auto overscroll-contain border-r border-slate-200 bg-white p-3 md:sticky md:top-0 md:flex md:h-dvh md:w-64 md:self-start dark:border-slate-800/80 dark:bg-[#121317]"
      :class="menuOpen ? 'flex' : 'hidden'"
    >
      <RouterLink :to="{ name: 'home' }" class="mb-4 hidden items-center gap-2 px-3 pt-1 md:flex">
        <img src="/favicon.svg" alt="" class="h-6 w-6" />
        <span class="min-w-0">
          <span class="block text-lg leading-5 font-semibold">vpngw</span>
          <span class="block truncate text-xs text-slate-500" :title="session.info?.node">{{ session.info?.node }}</span>
        </span>
      </RouterLink>
      <button
        type="button"
        class="mb-3 hidden w-full items-center justify-between rounded-md border border-slate-200 px-3 py-1.5 text-sm text-slate-500 hover:border-slate-300 md:flex dark:border-slate-800 dark:hover:border-slate-700"
        @click="searching = true"
      >
        Search… <kbd class="text-xs">Ctrl K</kbd>
      </button>

      <template v-for="g in navGroups" :key="g.id">
        <div v-if="g.title" class="mt-3">
          <button
            type="button"
            class="flex w-full items-center gap-1 px-3 pb-1 text-[11px] font-medium tracking-wider text-slate-400 uppercase hover:text-slate-600 dark:hover:text-slate-300"
            :aria-expanded="!isFolded(g)"
            @click="toggle(g)"
          >
            {{ g.title }}
            <Icon name="chevron" class="!h-3.5 !w-3.5 transition-transform" :class="isFolded(g) ? '-rotate-90' : ''" />
            <NavBadge v-if="isFolded(g)" :counts="sectionCounts(g)" />
          </button>
        </div>
        <div v-else-if="g.id === 'bottom'" class="my-3 h-px bg-slate-200 dark:bg-slate-800" />
        <template v-if="!isFolded(g)">
          <RouterLink
            v-for="item in g.items"
            :key="item.route"
            :to="{ name: item.route }"
            :class="[linkClass, isActive(item) ? activeClass : '']"
            active-class=""
            exact-active-class=""
          >
            <Icon :name="item.icon" />
            <span class="truncate">{{ item.title }}</span>
            <NavBadge :counts="counts[item.route]" />
          </RouterLink>
        </template>
      </template>

      <span class="flex-1" />
      <div class="mt-4 flex items-center gap-2 border-t border-slate-200 px-2 pt-3 dark:border-slate-800">
        <span class="flex h-8 w-8 shrink-0 items-center justify-center rounded-full bg-sky-100 text-xs font-semibold text-sky-900 dark:bg-sky-900 dark:text-sky-100">{{ initials }}</span>
        <span class="min-w-0 flex-1">
          <span class="block truncate text-sm font-medium" :title="session.info?.username">{{ session.info?.username }}</span>
          <span class="flex flex-wrap gap-x-3 text-xs whitespace-nowrap text-slate-500">
            <RouterLink v-if="session.info?.vpn" :to="{ name: 'portal' }" class="hover:underline">My VPN</RouterLink>
            <button type="button" class="hover:underline" @click="signOut">Sign out</button>
          </span>
        </span>
        <button
          type="button"
          class="shrink-0 rounded-md p-1.5 text-slate-500 hover:bg-slate-100 hover:text-slate-700 dark:hover:bg-slate-800 dark:hover:text-slate-200"
          :title="theme === 'dark' ? 'Light theme' : 'Dark theme'"
          :aria-label="theme === 'dark' ? 'Light theme' : 'Dark theme'"
          @click="theme = theme === 'dark' ? 'light' : 'dark'"
        >
          <Icon :name="theme === 'dark' ? 'sun' : 'moon'" />
        </button>
      </div>
      <p class="mt-2 truncate px-2 font-mono text-[11px] text-slate-400 dark:text-slate-500">vpngw {{ session.info?.version }}</p>
    </nav>

    <main class="min-w-0 flex-1 px-4 py-5 md:px-8 md:py-6">
      <p v-if="summary.error" class="mb-4 rounded-md border border-amber-300 bg-amber-50 px-3 py-2 text-sm text-amber-900 dark:border-amber-800 dark:bg-amber-950/40 dark:text-amber-200">{{ summary.error }}</p>
      <RouterView />
    </main>
    <SearchDialog v-if="searching" @close="searching = false" />
    <ConfirmHost />
    <NotifyHost />
  </div>
</template>

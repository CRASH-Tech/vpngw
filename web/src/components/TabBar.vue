<script setup lang="ts">
import { useTab } from '@/lib/tabs'

// Tabs of a page (useTab keeps the open one in ?tab=).
export interface Tab {
  id: string
  title: string
  count?: number
}

const props = defineProps<{ tabs: Tab[] }>()
const { active, open } = useTab(() => props.tabs.map((t) => t.id))
</script>

<template>
  <nav class="tab-bar mb-4" role="tablist">
    <button v-for="t in tabs" :key="t.id" type="button" role="tab" class="tab" :class="{ 'tab-active': t.id === active }" :aria-selected="t.id === active" @click="open(t.id)">
      {{ t.title }}
      <span v-if="t.count !== undefined" class="chip !px-1.5 !py-0 text-[11px]">{{ t.count }}</span>
    </button>
  </nav>
</template>

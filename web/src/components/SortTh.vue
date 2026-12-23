<script setup lang="ts">
// A sortable column head: click to sort by it, again to turn the order;
// hint is its tooltip.
defineProps<{ title: string; col: string; sortKey: string; desc: boolean; num?: boolean; hint?: string }>()
const emit = defineEmits<{ sort: [col: string] }>()
</script>

<template>
  <th :class="num ? 'text-right' : ''" :title="hint" :aria-sort="sortKey === col ? (desc ? 'descending' : 'ascending') : 'none'">
    <button type="button" class="inline-flex items-center gap-1 hover:text-slate-900 dark:hover:text-white" @click="emit('sort', col)">
      {{ title }}
      <span class="w-2 text-[10px]" aria-hidden="true">{{ sortKey === col ? (desc ? '▼' : '▲') : '' }}</span>
    </button>
  </th>
</template>

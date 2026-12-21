<script setup lang="ts">
import type { Counts } from '@/lib/nav'

// Counters of a sidebar entry: red for errors, amber for warnings.
defineProps<{ counts?: Counts }>()
</script>

<template>
  <span v-if="counts && (counts.errors || counts.warnings)" class="ml-auto flex shrink-0 gap-1" aria-hidden="true">
    <span v-if="counts.errors" class="rounded-full bg-red-600 px-1.5 text-xs leading-5 font-medium text-white" :title="`${counts.errors} errors`">{{ counts.errors }}</span>
    <span v-if="counts.warnings" class="rounded-full bg-amber-500 px-1.5 text-xs leading-5 font-medium text-white" :title="`${counts.warnings} warnings`">{{ counts.warnings }}</span>
  </span>
</template>

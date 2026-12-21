<script setup lang="ts">
// A state said beside a page's title: ok (green), warn (amber), bad (red), or plain.
defineProps<{ state?: 'ok' | 'warn' | 'bad' | '' }>()
</script>

<template>
  <span class="mark-chip">
    <span v-if="state" class="h-2 w-2 rounded-full" :class="{ 'bg-emerald-500': state === 'ok', 'bg-amber-500': state === 'warn', 'bg-red-600': state === 'bad' }" />
    <slot />
  </span>
</template>

<script setup lang="ts">
// The head of a page: its title, state chips beside it (slot chips), actions on
// the right (slot actions). No line under it: explanations go into tooltips.
defineProps<{ title: string }>()
</script>

<template>
  <header class="mb-5 flex flex-wrap items-start justify-between gap-3">
    <div class="min-w-0">
      <div class="flex flex-wrap items-center gap-2">
        <h1 class="text-xl font-semibold">{{ title }}</h1>
        <slot name="chips" />
      </div>
    </div>
    <div class="flex flex-wrap items-center gap-2"><slot name="actions" /></div>
  </header>
</template>

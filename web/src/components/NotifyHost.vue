<script setup lang="ts">
import { notifications } from '@/lib/notify'
</script>

<template>
  <div class="pointer-events-none fixed right-4 bottom-4 z-50 flex max-w-sm flex-col gap-2" aria-live="polite">
    <p
      v-for="n in notifications"
      :key="n.id"
      class="card px-3 py-2 text-sm break-words shadow-lg"
      :class="n.error ? '!border-red-300 text-red-800 dark:!border-red-900 dark:text-red-300' : ''"
      :role="n.error ? 'alert' : 'status'"
    >
      {{ n.text }}
    </p>
  </div>
</template>

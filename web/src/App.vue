<script setup lang="ts">
import { session } from '@/api/session'
</script>

<template>
  <p v-if="session.error" class="m-6 rounded-md border border-red-300 bg-red-50 px-3 py-2 text-sm text-red-900 dark:border-red-800 dark:bg-red-950/40 dark:text-red-200">
    vpngw did not answer: {{ session.error }}. Reload the page to try again.
  </p>
  <RouterView v-else />
</template>

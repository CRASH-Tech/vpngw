<script setup lang="ts">
import Icon from './Icon.vue'

// Where the profiles of the logins are: the portal's My logins table.
defineProps<{ what: string }>()
</script>

<template>
  <p class="rounded-md bg-slate-100 p-2 dark:bg-slate-800">
    <Icon name="download" class="!h-4 !w-4 align-[-3px]" />
    {{ what }}: in <a href="#my-logins" class="underline">My logins</a> below, column <i>Profiles</i>.
  </p>
</template>

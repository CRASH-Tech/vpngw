<script setup lang="ts">
import Icon from './Icon.vue'
import type { MeClient } from '@/api/me'
import { bytes } from '@/lib/format'

// The VPN client apps the administrator offers for a protocol and platform
// (/usr/share/vpngw/clients/info.txt): files to download or links to a store.
defineProps<{ items: MeClient[] }>()
</script>

<template>
  <ul v-if="items.length" class="mb-3 divide-y divide-slate-200 rounded-md border border-slate-200 dark:divide-slate-800 dark:border-slate-800">
    <li v-for="c in items" :key="c.file ?? c.link" class="flex flex-wrap items-center gap-3 px-3 py-2 text-sm">
      <span class="min-w-0 flex-1">
        {{ c.description }}
        <span v-if="c.file" class="block font-mono text-xs text-slate-500">{{ c.name }} · {{ bytes(c.size ?? 0) }}</span>
      </span>
      <a v-if="c.file" :href="`/clients/${c.file}`" download class="btn-primary !py-1 !text-xs"><Icon name="download" class="!h-3.5 !w-3.5" />Download</a>
      <a v-else :href="c.link" target="_blank" rel="noopener noreferrer" class="btn-secondary !py-1 !text-xs">{{ c.store || 'Open link' }} <Icon name="external" class="!h-3.5 !w-3.5" /></a>
    </li>
  </ul>
</template>

<script setup lang="ts">
import CopyButton from './CopyButton.vue'

// What to enter in a VPN client, field by field: values to type (each with
// Copy) or, marked pick, an option to choose.
export interface Field {
  label: string
  values?: string | string[]
  pick?: string // an option to choose, not text to type
  note?: string
}
defineProps<{ fields: Field[] }>()
const list = (v?: string | string[]) => (v === undefined ? [] : Array.isArray(v) ? v : [v])
</script>

<template>
  <dl class="my-3 divide-y divide-slate-200 overflow-hidden rounded-md border border-slate-200 text-sm dark:divide-slate-800 dark:border-slate-800">
    <div v-for="f in fields" :key="f.label" class="grid gap-x-4 gap-y-1 px-3 py-2 sm:grid-cols-[14rem_1fr]">
      <dt class="text-slate-500">{{ f.label }}</dt>
      <dd class="min-w-0 space-y-1">
        <span v-if="f.pick" class="italic">{{ f.pick }}</span>
        <span v-for="v in list(f.values)" :key="v" class="flex flex-wrap items-center gap-2">
          <span class="font-mono text-xs wrap-anywhere">{{ v }}</span>
          <CopyButton :text="v" :what="f.label" />
        </span>
        <p v-if="f.note" class="text-xs text-slate-500">{{ f.note }}</p>
      </dd>
    </div>
  </dl>
</template>

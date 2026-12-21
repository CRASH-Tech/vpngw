<script setup lang="ts">
import Icon from './Icon.vue'
import { notify } from '@/lib/notify'

// Copies a text (a key, a join string, settings) to the clipboard.
const props = defineProps<{ text: string; what?: string }>()
async function copy() {
  try {
    await navigator.clipboard.writeText(props.text)
    notify(`${props.what ?? 'Text'} copied.`)
  } catch {
    notify('The browser did not let the page copy: select the text and copy it.', true)
  }
}
</script>

<template>
  <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" :title="`Copy ${what ?? ''}`" @click="copy"><Icon name="copy" class="!h-3.5 !w-3.5" /> Copy</button>
</template>

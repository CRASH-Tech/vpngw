<script setup lang="ts">
import { ref } from 'vue'
import Icon from './Icon.vue'

// One field of a login's rules: a network or a site to add (several
// separated by spaces or commas), Enter or + adds.
defineProps<{ label: string; placeholder: string; prefix?: string }>()
const emit = defineEmits<{ add: [text: string] }>()
const text = ref('')
function add() {
  if (!text.value.trim()) return
  emit('add', text.value)
  text.value = ''
}
</script>

<template>
  <form class="flex items-center gap-1.5" @submit.prevent="add">
    <span v-if="prefix" class="text-xs text-slate-500">{{ prefix }}</span>
    <input v-model="text" class="input min-w-0 flex-1 !py-1 font-mono !text-xs" :placeholder="placeholder" :aria-label="label" autocomplete="off" spellcheck="false" />
    <button type="submit" class="btn-secondary !p-1.5" :aria-label="`Add: ${label}`" :disabled="!text.trim()"><Icon name="plus" class="!h-3.5 !w-3.5" /></button>
  </form>
</template>

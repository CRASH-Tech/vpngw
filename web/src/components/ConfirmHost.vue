<script setup lang="ts">
import { nextTick, ref, watch } from 'vue'
import { pendingConfirmation as pending } from '@/lib/confirm'

// The dialog of confirmAction, one per application.
const cancelButton = ref<HTMLButtonElement | null>(null)

watch(pending, async (c) => {
  if (!c) return
  await nextTick()
  cancelButton.value?.focus()
})

function answer(ok: boolean) {
  pending.value?.resolve(ok)
  pending.value = null
}
</script>

<template>
  <div v-if="pending" class="fixed inset-0 z-50 flex items-start justify-center overflow-y-auto bg-slate-900/50 p-4 pt-[15vh]" @click.self="answer(false)" @keydown.esc.prevent="answer(false)">
    <form class="card w-full max-w-lg space-y-3 p-5 shadow-2xl" role="alertdialog" aria-modal="true" :aria-label="pending.title" @submit.prevent="answer(true)">
      <h2 class="font-semibold break-words">{{ pending.title }}</h2>
      <p v-if="pending.detail" class="text-sm whitespace-pre-wrap text-slate-600 dark:text-slate-300">{{ pending.detail }}</p>
      <div class="flex flex-wrap justify-end gap-2">
        <button ref="cancelButton" type="button" class="btn-secondary" @click="answer(false)">Cancel</button>
        <button type="submit" :class="pending.danger ? 'btn-danger' : 'btn-primary'" data-testid="confirm">{{ pending.action ?? 'Confirm' }}</button>
      </div>
    </form>
  </div>
</template>

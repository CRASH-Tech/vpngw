<script setup lang="ts">
import { computed } from 'vue'
import type { Setting } from '@/api/gateway'
import { origin } from '@/lib/settings'

// One setting of the Settings form: its title, the input for its kind, the
// help, and in small print the variable, where the value comes from and
// whether it needs a restart. A value set in the environment is read-only.
const props = defineProps<{ s: Setting; error?: string; reset: boolean; highlight?: boolean }>()
const value = defineModel<string>({ required: true })
const emit = defineEmits<{ reset: [on: boolean] }>()

const fixed = computed(() => props.s.origin === 'env' || props.s.origin === 'file')
const id = computed(() => `setting-${props.s.key}`)
const changed = computed(() => !fixed.value && (props.s.kind === 'secret' ? value.value !== '' : value.value.trim() !== props.s.value))
const checked = computed({
  get: () => value.value === 'true',
  set: (on: boolean) => (value.value = on ? 'true' : 'false'),
})
const placeholder = computed(() => {
  if (props.s.kind === 'secret') return props.s.set ? (fixed.value ? 'set' : 'set — type to replace it') : 'not set'
  return props.s.default ? `default: ${props.s.default}` : 'empty'
})
</script>

<template>
  <div :id="id" class="grid gap-x-6 gap-y-1 px-4 py-3 md:grid-cols-[minmax(12rem,1fr)_2fr]" :class="highlight ? 'bg-amber-50 dark:bg-amber-900/20' : ''">
    <div class="min-w-0">
      <label :for="id + '-input'" class="text-sm font-medium">{{ s.title }}<span v-if="s.required" class="text-red-600 dark:text-red-400"> *</span></label>
      <p class="mt-0.5 flex flex-wrap items-center gap-1 text-[11px] text-slate-500">
        <span class="font-mono">{{ s.key }}</span>
        <span class="chip !py-0 text-[10px]" :class="fixed ? '!bg-sky-100 dark:!bg-sky-900/40' : s.origin === 'panel' ? '!bg-violet-100 dark:!bg-violet-900/40' : s.origin === 'auto' ? '!bg-emerald-100 dark:!bg-emerald-900/40' : ''" :title="s.file ? `${s.key}_FILE=${s.file}` : undefined">{{ origin(s) }}</span>
        <span v-if="s.restart === 'gateway'" class="chip !py-0 text-[10px]" title="Takes effect after the gateway restarts">gateway restart</span>
        <span v-else-if="s.restart === 'part'" class="chip !py-0 text-[10px]" title="Its daemon or the mesh node restarts by itself">restarts its part</span>
      </p>
    </div>
    <div class="min-w-0 space-y-1">
      <div class="flex items-center gap-2">
        <label v-if="s.kind === 'bool'" class="flex items-center gap-2 text-sm">
          <input :id="id + '-input'" v-model="checked" type="checkbox" :disabled="fixed || reset" />
          {{ checked ? 'on' : 'off' }}
        </label>
        <select v-else-if="s.choices?.length" :id="id + '-input'" v-model="value" class="input max-w-xs" :disabled="fixed || reset">
          <option v-if="!s.choices.includes(value)" :value="value">{{ value || '(empty)' }}</option>
          <option v-for="c in s.choices" :key="c" :value="c">{{ c }}</option>
        </select>
        <input
          v-else
          :id="id + '-input'"
          v-model="value"
          class="input font-mono"
          :type="s.kind === 'secret' ? 'password' : s.kind === 'int' ? 'number' : 'text'"
          :autocomplete="s.kind === 'secret' ? 'new-password' : 'off'"
          :placeholder="placeholder"
          :disabled="fixed || reset"
          :aria-invalid="!!error || undefined"
          spellcheck="false"
        />
        <button v-if="s.origin === 'panel'" type="button" class="btn-secondary shrink-0 !px-2 !py-1 !text-xs" :title="`Back to the default${s.default && s.kind !== 'secret' ? ` (${s.default})` : ''}`" @click="emit('reset', !reset)">
          {{ reset ? 'Keep' : 'Default' }}
        </button>
      </div>
      <p v-if="reset" class="text-xs text-violet-700 dark:text-violet-300">Goes back to the default{{ s.default && s.kind !== 'secret' ? ` (${s.default})` : '' }} when saved.</p>
      <p v-else-if="changed" class="text-xs text-sky-700 dark:text-sky-300">Changed: saved with the others.</p>
      <p v-if="error" class="text-xs text-red-700 dark:text-red-300">{{ error }}</p>
      <p v-else-if="s.problem" class="text-xs text-red-700 dark:text-red-300">{{ s.problem }}</p>
      <p v-if="fixed && s.panel !== undefined" class="text-xs text-amber-700 dark:text-amber-300">
        The panel has <span class="font-mono">{{ s.panel || '(empty)' }}</span> for it, but the {{ s.origin === 'file' ? 'file' : 'environment' }} wins.
      </p>
      <p v-if="s.file" class="text-xs text-slate-500">From <span class="font-mono">{{ s.file }}</span> ({{ s.key }}_FILE).</p>
      <p v-if="s.auto && !changed" class="text-xs text-emerald-700 dark:text-emerald-300">In use: <span class="font-mono wrap-anywhere">{{ s.auto }}</span>. Set a value only to override it.</p>
      <p v-if="s.help" class="text-xs text-slate-500">{{ s.help }}</p>
    </div>
  </div>
</template>

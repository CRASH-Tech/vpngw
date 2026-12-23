<script setup lang="ts">
import { computed } from 'vue'
import type { Profile } from '@/api/access'
import { siteLabel } from '@/lib/rules'

// A profile's own rules in short: only what is listed, what stays outside.
const props = defineProps<{ p: Pick<Profile, 'only' | 'names' | 'excluded'> }>()
const only = computed(() => (props.p.names ?? []).filter((n) => !n.startsWith('!')).map(siteLabel))
const out = computed(() => [...(props.p.excluded ?? []), ...(props.p.names ?? []).filter((n) => n.startsWith('!')).map((n) => siteLabel(n.slice(1)))])
</script>

<template>
  <p v-if="p.only" class="text-sm">
    only listed:
    <span class="inline-flex flex-wrap gap-1"><span v-for="n in only" :key="n" class="chip font-mono">{{ n }}</span></span>
  </p>
  <p v-if="out.length" class="text-sm">
    not through the VPN:
    <span class="inline-flex flex-wrap gap-1"><span v-for="n in out" :key="n" class="chip font-mono">{{ n }}</span></span>
  </p>
</template>

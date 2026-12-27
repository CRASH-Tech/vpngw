<script setup lang="ts">
import type { SeenAs } from '@/api/mesh'
import { destText, hopText, kindTitle, seenState, seenText } from '@/lib/nat'
import { proto } from '@/lib/format'
import StateChip from './StateChip.vue'

// With which source address a client's traffic reaches the destination:
// for each of its addresses (and each exit in use) the chain of
// translations, hop by hop, why each happens (on hover), and what the far
// LAN needs for the replies when it is routed.
defineProps<{ seen: SeenAs[]; exits?: boolean; compact?: boolean }>()
const hops = (s: SeenAs) => s.chain.filter((t) => t.kind !== 'dnat')
</script>

<template>
  <ul class="space-y-2">
    <li v-for="(s, i) in seen" :key="i" class="text-sm">
      <div class="flex flex-wrap items-center gap-1.5">
        <span class="font-mono text-xs">{{ s.source }}</span>
        <span v-if="s.proto" class="chip">{{ proto(s.proto) }}</span>
        <span v-if="s.live" class="chip" title="the address of a live session">live</span>
        <span v-if="exits && s.exit" class="text-xs text-slate-500">through {{ s.exit }}</span>
        <StateChip :state="seenState(s)">{{ seenText(s) }}</StateChip>
      </div>
      <p v-if="!compact" class="mt-0.5 flex flex-wrap items-center gap-1 text-xs">
        <span class="font-mono">{{ s.source }}</span>
        <template v-for="(t, j) in hops(s)" :key="j">
          <span class="text-slate-400">→</span>
          <span
            class="rounded px-1.5 py-0.5"
            :class="t.kind === 'routed' || t.kind === 'none' ? 'bg-emerald-50 text-emerald-800 dark:bg-emerald-950 dark:text-emerald-200' : 'bg-slate-100 dark:bg-slate-800'"
            :title="t.why"
          >
            <span v-if="t.kind === 'overlay' || t.kind === 'masquerade'" class="mr-1 font-mono">{{ t.to || '?' }}</span>
            <span class="text-slate-500 dark:text-slate-400">{{ kindTitle(t.kind) }} at {{ t.node }}{{ t.dev ? ` (${t.dev})` : '' }}</span>
          </span>
        </template>
        <template v-if="!s.done">
          <span class="text-slate-400">→</span>
          <span class="text-amber-700 dark:text-amber-300">{{ s.exit ? `${s.exit}: ` : '' }}{{ s.note ?? 'not known' }}</span>
        </template>
      </p>
      <p v-else class="text-xs text-slate-500" :title="hops(s).map((t) => `${hopText(t)}: ${t.why}`).join('\n')">
        {{ [s.source, ...hops(s).map(hopText)].join(' → ') }}
      </p>
      <p v-if="destText(s)" class="text-xs text-slate-500">destination: {{ destText(s) }}</p>
      <p v-if="s.routed && s.lan" class="text-xs text-slate-500">
        the LAN's routers need <span class="font-mono">{{ s.lan }}</span> for the replies
      </p>
      <p v-if="s.no_return" class="text-xs text-amber-700 dark:text-amber-300">
        {{ s.exit }} does not route it back into this node: connections from its LAN to these addresses fail (replies to the client's own connections still come back)
      </p>
      <p v-if="s.done && s.note" class="text-xs text-slate-500">{{ s.note }}</p>
    </li>
  </ul>
</template>

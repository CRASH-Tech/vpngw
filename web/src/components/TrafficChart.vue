<script setup lang="ts">
import { computed } from 'vue'
import type { TrafficBucket } from '@/api/access'
import { bytes, when } from '@/lib/format'

// Traffic of minutes, hours or days as pairs of bars: received from the clients and
// sent to them.
const props = defineProps<{ title: string; buckets: TrafficBucket[]; days?: boolean; minutes?: boolean }>()

const W = 600
const H = 150
const peak = computed(() => Math.max(1, ...props.buckets.flatMap((b) => [b.in, b.out])))
const total = computed(() => props.buckets.reduce((a, b) => [a[0] + b.in, a[1] + b.out], [0, 0]))
const bars = computed(() => {
  const w = W / Math.max(props.buckets.length, 1)
  return props.buckets.map((b, i) => {
    const hin = ((H - 10) * b.in) / peak.value
    const hout = ((H - 10) * b.out) / peak.value
    const label = props.days ? when(b.ts).slice(0, 10) : when(b.ts)
    return { x: i * w, w: w * 0.42, hin, hout, label: `${label}: ↓${bytes(b.out)} ↑${bytes(b.in)}` }
  })
})
</script>

<template>
  <section class="card p-4">
    <div class="mb-2 flex flex-wrap items-baseline justify-between gap-2">
      <h2 class="text-sm font-semibold">{{ title }}</h2>
      <p class="flex gap-3 text-xs text-slate-500">
        <span class="inline-flex items-center gap-1" title="To the clients"><i class="inline-block h-2 w-2 rounded-sm bg-violet-500" />↓{{ bytes(total[1]) }}</span>
        <span class="inline-flex items-center gap-1" title="From the clients"><i class="inline-block h-2 w-2 rounded-sm bg-sky-500" />↑{{ bytes(total[0]) }}</span>
      </p>
    </div>
    <svg :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" class="h-36 w-full" role="img" :aria-label="title">
      <line x1="0" :y1="H - 4.5" :x2="W" :y2="H - 4.5" class="stroke-slate-200 dark:stroke-slate-800" />
      <g v-for="(b, i) in bars" :key="i">
        <title>{{ b.label }}</title>
        <rect :x="b.x" y="0" :width="b.w * 2.2" :height="H" fill="transparent" />
        <rect :x="b.x" :y="H - 5 - b.hin" :width="b.w" :height="b.hin" rx="1.5" class="fill-sky-500" />
        <rect :x="b.x + b.w" :y="H - 5 - b.hout" :width="b.w" :height="b.hout" rx="1.5" class="fill-violet-500" />
      </g>
    </svg>
    <p class="mt-1 text-xs text-slate-500">Peak of {{ days ? 'a day' : minutes ? 'a minute' : 'an hour' }}: {{ bytes(peak === 1 ? 0 : peak) }}</p>
  </section>
</template>

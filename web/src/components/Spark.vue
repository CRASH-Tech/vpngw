<script setup lang="ts">
import { computed } from 'vue'

// A small line chart of one value over time; null values leave a gap.
const props = defineProps<{ title: string; points: { t: number; v: number | null }[]; format: (v: number) => string }>()
const W = 300
const H = 60
const vals = computed(() => props.points.filter((p) => p.v != null).map((p) => p.v as number))
const max = computed(() => Math.max(...vals.value, 0) || 1)
const d = computed(() => {
  const pts = props.points
  if (!pts.length) return ''
  const t0 = pts[0]!.t
  const t1 = pts[pts.length - 1]!.t || t0 + 1
  let out = ''
  let pen = false
  for (const p of pts) {
    if (p.v == null) {
      pen = false
      continue
    }
    const x = ((p.t - t0) / Math.max(1, t1 - t0)) * W
    const y = H - 4 - (p.v / max.value) * (H - 8)
    out += `${pen ? 'L' : 'M'}${x.toFixed(1)} ${y.toFixed(1)}`
    pen = true
  }
  return out
})
const last = computed(() => vals.value[vals.value.length - 1] ?? 0)
</script>

<template>
  <div>
    <div class="flex justify-between text-xs">
      <span>{{ title }}</span>
      <span class="text-slate-500">now {{ format(last) }} · max {{ format(max) }}</span>
    </div>
    <svg :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" class="mt-1 block h-14 w-full rounded bg-slate-50 dark:bg-slate-800/60">
      <path :d="d" fill="none" stroke="var(--color-accent)" stroke-width="1.6" vector-effect="non-scaling-stroke" />
    </svg>
  </div>
</template>

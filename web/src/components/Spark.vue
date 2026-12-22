<script setup lang="ts">
import { computed } from 'vue'

// A small line chart of one value over time, or of two (`also`, with
// `names` for both: the first sky, the second violet); null values leave a
// gap.
type Pt = { t: number; v: number | null }
const props = defineProps<{ title: string; points: Pt[]; format: (v: number) => string; also?: Pt[]; names?: [string, string] }>()
const W = 300
const H = 60
const values = (pts: Pt[]) => pts.filter((p) => p.v != null).map((p) => p.v as number)
const vals = computed(() => values(props.points))
const vals2 = computed(() => values(props.also ?? []))
const max = computed(() => Math.max(...vals.value, ...vals2.value, 0) || 1)
function path(pts: Pt[]): string {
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
}
const d = computed(() => path(props.points))
const d2 = computed(() => path(props.also ?? []))
const last = (v: number[]) => v[v.length - 1] ?? 0
</script>

<template>
  <div>
    <div class="flex flex-wrap justify-between gap-x-2 text-xs">
      <span>{{ title }}</span>
      <span v-if="also" class="text-slate-500">
        <i class="dot bg-sky-500" />{{ names?.[0] }} {{ format(last(vals)) }} · <i class="dot bg-violet-500" />{{ names?.[1] }} {{ format(last(vals2)) }} · max {{ format(max) }}
      </span>
      <span v-else class="text-slate-500">now {{ format(last(vals)) }} · max {{ format(max) }}</span>
    </div>
    <svg :viewBox="`0 0 ${W} ${H}`" preserveAspectRatio="none" class="mt-1 block h-14 w-full rounded bg-slate-50 dark:bg-slate-800/60">
      <path :d="d" fill="none" :stroke="also ? 'var(--color-sky-500)' : 'var(--color-accent)'" stroke-width="1.6" vector-effect="non-scaling-stroke" />
      <path v-if="also" :d="d2" fill="none" stroke="var(--color-violet-500)" stroke-width="1.6" vector-effect="non-scaling-stroke" />
    </svg>
  </div>
</template>

<style scoped>
.dot {
  display: inline-block;
  width: 0.5rem;
  height: 0.5rem;
  margin-right: 0.25rem;
  border-radius: 2px;
}
</style>

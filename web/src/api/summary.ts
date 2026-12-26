import { computed, reactive } from 'vue'
import { stream } from './client'
import { countsByPage } from '@/lib/nav'

export interface Problem {
  page: string
  severity: 'error' | 'warning'
  title: string
  detail?: string
  link?: string // a panel path more exact than page
}

export interface Pool {
  label: string
  prefix: string
  used: number
  size: number
}

export interface NodeBrief {
  name: string
  self?: boolean
  reachable: boolean
  sessions: number
  version?: string
  hops?: number
}

export interface Summary {
  node: string
  version: string
  time: string
  sessions: number
  rate_in: number
  rate_out: number
  nodes: { total: number; up: number }
  node_list: NodeBrief[]
  links: { up: number; degraded: number; down: number }
  pools: Pool[]
  problems: Problem[]
}

// The state of this node, live: one stream for the whole UI (header, sidebar
// counters, Home, Problems).
export const summary = reactive<{ data: Summary | null; error: string }>({ data: null, error: '' })

let stop: (() => void) | null = null

export function followSummary() {
  if (stop) return
  stop = stream<Summary>(
    '/api/summary/stream',
    'summary',
    (s) => {
      summary.data = s
      summary.error = ''
    },
    (msg) => (summary.error = msg),
  )
}

export const counts = computed(() => countsByPage(summary.data?.problems ?? []))

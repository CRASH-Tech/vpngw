<script setup lang="ts">
import type { UserPaths } from '@/api/mesh'
import StateChip from './StateChip.vue'
import { chainText, seenState, seenText } from '@/lib/nat'

// The ways of a client through the mesh (a session's paths, a trace without
// a destination): for each set of networks, the exit and how it is reached.
const props = defineProps<{ ways: UserPaths }>()

function way(name?: string): string {
  if (!name) return ''
  const e = props.ways.exits.find((x) => x.node.toLowerCase() === name.toLowerCase())
  if (!e || e.self) return props.ways.node
  return e.reachable ? [props.ways.node, ...(e.path ?? [])].join(' → ') : 'unreachable'
}
// What a way is for: the internet in one word (less a user's exclusions it
// is many networks, in the tooltip), else its networks, a long list cut.
function what(r: UserPaths['routes'][number]): string {
  const ns = r.networks ?? []
  if (r.internet) return ns.length > 1 ? `internet · ${ns.length} networks` : 'internet'
  if (!r.prefix) return 'other private networks'
  return ns.length > 6 ? `${ns.slice(0, 5).join(', ')} +${ns.length - 5} more` : ns.join(', ')
}
function notes(r: UserPaths['routes'][number]): string {
  const n: string[] = []
  if (!r.drop && !r.host) n.push(way(r.exit))
  if (r.backups?.length) n.push(`then ${r.backups.join(', ')}`)
  if (r.fallback) n.push('its vpnGateway is down: the nearest internet exit in another country')
  if (!r.prefix && r.networks?.length) n.push(r.networks.slice(0, 4).join(', ') + (r.networks.length > 4 ? ` +${r.networks.length - 4} more` : ''))
  return n.join(' · ')
}
</script>

<template>
  <p v-if="!ways.routes.length" class="text-sm text-slate-500">None: nothing to reach through the mesh.</p>
  <ul class="space-y-2">
    <li v-for="(r, i) in ways.routes" :key="i" class="text-sm">
      <div class="flex flex-wrap items-center gap-1.5">
        <span class="font-mono text-xs" :title="(r.networks ?? []).length > 1 ? r.networks!.join(', ') : undefined">{{ what(r) }}</span>
        <StateChip v-if="r.drop" state="bad">dropped</StateChip>
        <StateChip v-else state="ok">{{ r.host ? (r.via ? `via ${r.via}` : "the node's own routes") : r.exit }}</StateChip>
      </div>
      <p v-if="notes(r)" class="text-xs text-slate-500">{{ notes(r) }}</p>
      <p v-for="(s, j) in r.seen ?? []" :key="j" class="flex flex-wrap items-center gap-1.5 text-xs text-slate-500" :title="s.chain.map((c) => `${c.node}: ${c.why}`).join('\n')">
        seen <StateChip :state="seenState(s)">{{ seenText(s) }}</StateChip>
        <span>{{ chainText(s) }}</span>
      </p>
    </li>
  </ul>
</template>

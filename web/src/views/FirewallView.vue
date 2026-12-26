<script setup lang="ts">
import { computed, ref, watch } from 'vue'
import PageHeader from '@/components/PageHeader.vue'
import StateChip from '@/components/StateChip.vue'
import TabBar from '@/components/TabBar.vue'
import { gateway } from '@/api/gateway'
import { act } from '@/lib/actions'
import { ago, bytes, utc, when } from '@/lib/format'
import { usePoll } from '@/lib/live'
import { useTab } from '@/lib/tabs'

// Firewall: what it dropped, the addresses blocked after failed logins, the
// nftables ruleset (fetched when its tab opens).
const { state, reload } = usePoll(gateway.firewall, 5000)
const f = computed(() => state.data)
const tabs = computed(() => [
  { id: 'counters', title: 'Counters' },
  { id: 'blocks', title: 'Blocks', count: f.value?.blocks.length },
  ...(f.value?.ruleset ? [{ id: 'ruleset', title: 'Ruleset' }] : []),
])
const { active } = useTab(() => tabs.value.map((t) => t.id))

const ruleset = ref<string | null>(null)
const rulesetError = ref('')
const q = ref('')
async function loadRuleset() {
  try {
    ruleset.value = (await gateway.ruleset()).ruleset
    rulesetError.value = ''
  } catch (err) {
    rulesetError.value = err instanceof Error ? err.message : String(err)
  }
}
watch(active, (t) => t === 'ruleset' && ruleset.value === null && void loadRuleset(), { immediate: true })

// The ruleset's lines with the query, each with its number; a line that
// opens a block (table, chain) is kept for context.
const lines = computed(() => {
  const all = (ruleset.value ?? '').split('\n').map((text, i) => ({ n: i + 1, text }))
  const s = q.value.trim().toLowerCase()
  if (!s) return all
  return all.filter((l) => l.text.toLowerCase().includes(s) || /^\s*(table|chain|set|map) /.test(l.text))
})
const matches = computed(() => (q.value.trim() ? lines.value.filter((l) => l.text.toLowerCase().includes(q.value.trim().toLowerCase())).length : 0))

async function unblock(key: string) {
  if (await act({ title: `Unblock ${key}?`, detail: 'Its next sign-in is let through; failures count from zero again.', action: 'Unblock' }, () => gateway.unblock(key))) void reload()
}
</script>

<template>
  <PageHeader title="Firewall">
    <template #chips>
      <template v-if="f">
        <StateChip v-if="f.blocks.length" state="warn">{{ f.blocks.length }} blocked</StateChip>
        <StateChip v-if="f.firewall_missing.length" state="bad" title="Sessions the firewall lacks: they pass no traffic">{{ f.firewall_missing.length }} sessions missing</StateChip>
        <StateChip v-if="f.gateways.some((g) => !g.installed)" state="bad">gateway missing</StateChip>
      </template>
    </template>
  </PageHeader>

  <p v-if="state.error" class="card mb-4 p-4 text-sm text-red-700 dark:text-red-300">{{ state.error }}</p>
  <p v-if="!f && !state.error" class="text-sm text-slate-500">Loading…</p>
  <template v-if="f">
    <TabBar :tabs="tabs" />

    <div v-if="active === 'counters'" class="grid items-start gap-4 lg:grid-cols-2">
      <section class="card overflow-x-auto">
        <h2 class="p-4 pb-2 text-sm font-semibold" title="Since the gateway started">Counters</h2>
        <table class="data-table">
          <thead>
            <tr>
              <th>What</th>
              <th class="text-right">Packets</th>
              <th class="text-right">Bytes</th>
            </tr>
          </thead>
          <tbody>
            <tr v-for="c in f.counters" :key="c.key">
              <td :title="c.key">{{ c.label }}</td>
              <td class="text-right tabular-nums">{{ c.packets.toLocaleString() }}</td>
              <td class="text-right whitespace-nowrap">{{ bytes(c.bytes) }}</td>
            </tr>
            <tr v-if="!f.counters.length">
              <td colspan="3" class="py-6 text-center text-slate-500">Firewall not loaded.</td>
            </tr>
          </tbody>
        </table>
      </section>
      <div class="space-y-4">
        <section class="card p-4">
          <h2 class="mb-2 text-sm font-semibold">Sessions</h2>
          <p class="flex flex-wrap items-center gap-1.5 text-sm">
            {{ f.sessions }}
            <StateChip :state="f.firewall_missing.length ? 'bad' : 'ok'" :title="f.firewall_missing.length ? 'The firewall lacks these sessions: they pass no traffic' : 'The firewall has every session'">
              {{ f.firewall_missing.length ? `${f.firewall_missing.length} missing` : 'all in the firewall' }}
            </StateChip>
            <RouterLink v-for="ip in f.firewall_missing" :key="ip" :to="{ name: 'session', params: { ip } }" class="font-mono text-xs underline">{{ ip }}</RouterLink>
          </p>
        </section>
        <section v-if="f.gateways.length" class="card p-4">
          <h2 class="mb-2 text-sm font-semibold">Exit gateways</h2>
          <ul class="space-y-1 text-sm">
            <li v-for="g in f.gateways" :key="g.name" class="flex items-center gap-2">
              <span class="font-mono text-xs">{{ g.name }}</span>
              <StateChip :state="g.installed ? 'ok' : 'bad'">{{ g.installed ? 'installed' : 'no interface' }}</StateChip>
            </li>
          </ul>
        </section>
      </div>
    </div>

    <section v-else-if="active === 'blocks'" class="card overflow-x-auto">
      <table class="data-table">
        <thead>
          <tr>
            <th title="A user (user:), a VPN address (ip:), a panel address (portal:) or a metrics scraper (metrics:), after 10 failures in 5 minutes, for 15 minutes">Blocked</th>
            <th>Logins</th>
            <th>From</th>
            <th>Until</th>
            <th />
          </tr>
        </thead>
        <tbody>
          <tr v-for="b in f.blocks" :key="b.key">
            <td class="font-mono text-xs" :title="`${b.failures} failures; since ${utc(b.since)}`">{{ b.key }}</td>
            <td>
              <span class="flex flex-wrap gap-1">
                <RouterLink v-for="l in b.logins" :key="l" :to="{ name: 'user', params: { name: l.split('@')[0] } }" class="chip hover:underline">{{ l }}</RouterLink>
              </span>
            </td>
            <td class="font-mono text-xs">{{ b.addrs.join(', ') }}</td>
            <td :title="utc(b.until)">{{ when(b.until) }} ({{ ago(b.until) }})</td>
            <td class="text-right">
              <button type="button" class="btn-secondary !px-2 !py-1 !text-xs" @click="unblock(b.key)">Unblock</button>
            </td>
          </tr>
          <tr v-if="!f.blocks.length">
            <td colspan="5" class="py-8 text-center text-slate-500">None.</td>
          </tr>
        </tbody>
      </table>
    </section>

    <section v-else class="card">
      <div class="flex flex-wrap items-center gap-2 border-b border-slate-200 p-3 dark:border-slate-800">
        <input v-model="q" class="input max-w-sm" placeholder="Find" aria-label="Find in the ruleset" />
        <span v-if="q.trim()" class="text-xs text-slate-500">{{ matches }} lines</span>
        <button type="button" class="btn-secondary ml-auto" @click="loadRuleset">Reload</button>
      </div>
      <p v-if="rulesetError" class="p-4 text-sm text-red-700 dark:text-red-300">{{ rulesetError }}</p>
      <p v-else-if="ruleset === null" class="p-4 text-sm text-slate-500">Loading…</p>
      <pre v-else class="code max-h-[70vh] overflow-auto p-3"><span v-for="l in lines" :key="l.n" class="block" :class="q.trim() && l.text.toLowerCase().includes(q.trim().toLowerCase()) ? 'bg-amber-100 dark:bg-amber-900/40' : ''"><span class="mr-3 inline-block w-10 text-right text-slate-400 select-none">{{ l.n }}</span>{{ l.text }}</span></pre>
    </section>
  </template>
</template>

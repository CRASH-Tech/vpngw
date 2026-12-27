import { afterEach, describe, expect, it, vi } from 'vitest'
import { flushPromises, mount, type VueWrapper } from '@vue/test-utils'
import { createMemoryHistory, createRouter } from 'vue-router'
import { reactive } from 'vue'
import type { MeshMap, Trace } from '@/api/mesh'

const live = reactive<{ data: MeshMap | null; error: string }>({ data: null, error: '' })
vi.mock('@/lib/live', () => ({ useStream: () => live }))
import { mesh } from '@/api/mesh'
import TraceView from './TraceView.vue'

const map = (): MeshMap => ({ self: 'ka', time: '', links: [], nodes: [{ key: 'ka', name: 'a', self: true, reachable: true, sessions: 0 }] })
const answer = (dst: string): Trace => ({ node: 'a', subject: 'any client', dst, kind: 'host', prefix: '10.5.0.0/16', exit: 'a', exits: [{ node: 'a', self: true, role: 'in use', reachable: true, backup: true }], steps: [] })

let w: VueWrapper | undefined
async function open(dst: string) {
  const router = createRouter({ history: createMemoryHistory(), routes: [{ path: '/trace', name: 'trace', component: TraceView }, { path: '/:rest(.*)*', name: 'networks', component: TraceView }] })
  await router.push({ name: 'trace', query: { node: 'a', dst } })
  w = mount(TraceView, { global: { plugins: [router], stubs: { MeshMap: true, PageHeader: true } } })
  await flushPromises()
  return { w, router }
}

afterEach(() => {
  w?.unmount()
  live.data = null
  vi.restoreAllMocks()
})

describe('Trace', () => {
  // Every update of the map used to ask again, and the answer blinked.
  it('asks once, whatever the map says after', async () => {
    vi.spyOn(mesh, 'subjects').mockResolvedValue({ node: 'a', logins: [], sources: [], groups: [] })
    const trace = vi.spyOn(mesh, 'trace').mockImplementation(async (q) => answer(q.dst ?? ''))
    const { w } = await open('10.5.0.1')
    expect(trace).not.toHaveBeenCalled() // the nodes are not known yet
    live.data = map()
    await flushPromises()
    expect(trace).toHaveBeenCalledTimes(1)
    for (let i = 0; i < 3; i++) {
      live.data = map()
      await flushPromises()
      expect(w.text()).not.toContain('Asking')
    }
    expect(trace).toHaveBeenCalledTimes(1)
    expect(w.text()).toContain('10.5.0.1')
    expect(w.find('[title="It offers the network as a backup"]').exists()).toBe(true)
  })

  it('keeps the answer while the same is asked again, drops a late one to another question', async () => {
    vi.spyOn(mesh, 'subjects').mockResolvedValue({ node: 'a', logins: [], sources: [], groups: [] })
    const waiting: ((t: Trace) => void)[] = []
    vi.spyOn(mesh, 'trace').mockImplementation(() => new Promise((done) => waiting.push(done)))
    live.data = map()
    const { w, router } = await open('10.5.0.1')
    waiting[0]!(answer('10.5.0.1'))
    await flushPromises()
    await w.get('form').trigger('submit')
    expect(waiting).toHaveLength(2)
    expect(w.text()).not.toContain('Asking')
    await router.replace({ name: 'trace', query: { node: 'a', dst: '10.6.0.1' } })
    await flushPromises()
    expect(w.text()).toContain('Asking')
    waiting[2]!(answer('10.6.0.1'))
    await flushPromises()
    waiting[1]!(answer('10.5.0.1'))
    await flushPromises()
    expect(w.get('section[aria-live]').text()).toContain('10.6.0.1')
  })
})

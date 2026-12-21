import { describe, expect, it } from 'vitest'
import { searchResults } from './search'
import { navGroups } from './nav'

const users = [{ name: 'alice', email: 'alice@example.com' }, { name: 'bob' }]
const sessions = [{ user: 'alice', login: 'alice@dc', addr: '10.250.0.2', from: '198.51.100.7', proto: 'openvpn' }]

describe('search', () => {
  it('lists the pages without a query', () => {
    const r = searchResults('', navGroups, users, sessions)
    expect(r.every((x) => x.key.startsWith('page:'))).toBe(true)
  })
  it('finds an address: its session first', () => {
    const r = searchResults('10.250', navGroups, users, sessions)
    expect(r[0]).toMatchObject({ title: '10.250.0.2', to: { name: 'session', params: { ip: '10.250.0.2' } } })
  })
  it('finds users by e-mail, before their sessions', () => {
    const r = searchResults('alice', navGroups, users, sessions)
    expect(r[0]).toMatchObject({ key: 'user:alice', to: { name: 'user', params: { name: 'alice' } } })
    expect(r[1].key).toBe('session:10.250.0.2')
    expect(searchResults('example.com', navGroups, users, sessions)[0].key).toBe('user:alice')
  })
  it('finds pages by what they hold', () => {
    expect(searchResults('refusals', navGroups, [], []).map((x) => x.key)).toContain('page:journal')
  })
  it('finds nodes and the networks holding an address', () => {
    const m = { nodes: [{ name: 'vpn-test3', addr: '10.255.250.3' }, { name: 'vpn-test', self: true }], networks: ['10.202.0.0/24', '10.210.0.0/24', '0.0.0.0/0'] }
    expect(searchResults('test3', navGroups, [], [], m)[0]).toMatchObject({ key: 'node:vpn-test3', to: { name: 'node', params: { name: 'vpn-test3' } } })
    const r = searchResults('10.210.0.10', navGroups, [], [], m).map((x) => x.key)
    expect(r).toContain('net:10.210.0.0/24')
    expect(r).toContain('net:0.0.0.0/0')
    expect(r).not.toContain('net:10.202.0.0/24')
    expect(searchResults('10.255.250.3', navGroups, [], [], m)[0].key).toBe('node:vpn-test3')
  })
  it('finds settings by title and variable name', () => {
    const st = [{ key: 'TUNNEL_EXPORTS', title: 'Exported networks', section: 'mesh' }]
    expect(searchResults('exported', navGroups, [], [], undefined, st)[0]).toMatchObject({ key: 'setting:TUNNEL_EXPORTS', to: { name: 'settings', query: { key: 'TUNNEL_EXPORTS' } } })
    expect(searchResults('tunnel exp', navGroups, [], [], undefined, st).map((x) => x.key)).toContain('setting:TUNNEL_EXPORTS')
  })
})

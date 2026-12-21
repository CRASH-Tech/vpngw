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
})

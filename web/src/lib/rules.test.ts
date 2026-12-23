import { describe, expect, it } from 'vitest'
import { commonNotes, isNetwork, loginEntries, mode, notesOf, outside, parseEntries, reconnectNote, sameRules, through, withLogin, type LoginView } from './rules'

const base: LoginView = { login: 'alice@inet', group: 'inet', networks: ['0.0.0.0/0'] }

describe('rules', () => {
  it('reads lists', () => {
    expect(parseEntries(' youtube.com\n\n!*.ru, 10.1.0.0/16 ')).toEqual(['youtube.com', '!*.ru', '10.1.0.0/16'])
    expect(isNetwork('!10.4.0.0/16')).toBe(true)
    expect(isNetwork('1.2.3.4')).toBe(true)
    expect(isNetwork('*.ru')).toBe(false)
  })
  it('edits one login', () => {
    let r = withLogin({ exclude: [{ entry: '192.168.1.0/24' }] }, 'inet', ['!*.ru'])
    expect(loginEntries(r, 'INET')).toEqual(['!*.ru'])
    r = withLogin(r, 'inet', [])
    expect(r.logins).toEqual([])
    expect(r.exclude?.length).toBe(1)
  })
  it('compares rules as saved', () => {
    expect(sameRules({ exclude: [{ entry: 'a.com' }, { entry: 'b.com' }] }, { exclude: [{ entry: 'B.com' }, { entry: 'a.com', own_dns: false }], logins: [{ group: 'g', entries: [] }] })).toBe(true)
    expect(sameRules({ exclude: [{ entry: '10.8.0.0/16', own_dns: true }] }, { exclude: [{ entry: '10.8.0.0/16' }] })).toBe(false)
  })
  it('names the mode', () => {
    expect(mode({ ...base, full_tunnel: true, internet: true })).toBe('all')
    expect(mode({ ...base, internet: true })).toBe('all-less')
    expect(mode({ ...base, only: true })).toBe('only')
    expect(mode({ ...base, networks: ['10.4.0.0/16'] })).toBe('split')
  })
  it('says what goes where', () => {
    const l: LoginView = { ...base, internet: true, excluded: ['192.168.1.0/24'], names: ['!ru', '!bank.com'], bypass: ['77.88.55.88'] }
    expect(through(l)).toEqual({ internet: true, networks: [], sites: [], everySite: false })
    expect(outside(l)).toEqual({ networks: ['192.168.1.0/24'], sites: ['*.ru', 'bank.com'], bypass: ['77.88.55.88'] })
    const w: LoginView = { ...base, networks: ['198.18.0.0/15'], only: true, names: ['*', '!ru'] }
    expect(through(w).everySite).toBe(true)
    expect(through({ ...base, networks: ['10.1.0.0/16'], only: true, names: ['youtube.com'] }).sites).toEqual(['youtube.com'])
  })
  it('sorts notes', () => {
    const notes = [
      { all: true, entry: '10.250.0.0/16', text: 'needed' },
      { all: true, entry: '10.250.0.0/16', text: 'needed' },
      { all: true, group: 'dc', entry: '10.4.0.0/16', text: 'unreachable' },
      { group: 'dc', text: 'reaches nothing', error: true },
    ]
    expect(commonNotes(notes).length).toBe(1)
    expect(notesOf(notes, 'DC').length).toBe(2)
  })
  it('tells how to get new routes', () => {
    expect(reconnectNote(undefined)).toBe('')
    expect(reconnectNote(['openvpn'])).toBe('Reconnect for the new routes.')
    expect(reconnectNote(['ikev2'])).toContain('download the profile again')
  })
})

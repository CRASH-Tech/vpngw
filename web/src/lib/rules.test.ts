import { describe, expect, it } from 'vitest'
import { directOf, loginRules, notesOf, onlyOf, outside, parseEntries, reconnectNote, routing, sameRules, through, usesVPNDNS, withLogin, type LoginView } from './rules'

const base: LoginView = { login: 'alice@inet', group: 'inet', networks: ['0.0.0.0/0'] }

describe('rules', () => {
  it('reads lists', () => {
    expect(parseEntries(' youtube.com\n\n!*.ru, 10.1.0.0/16 ')).toEqual(['youtube.com', '!*.ru', '10.1.0.0/16'])
  })
  it('edits one login', () => {
    let r = withLogin({ logins: [{ group: 'dc', entries: ['!10.4.5.0/24'] }] }, { group: 'inet', entries: ['!example.org', 'example.com'] })
    const l = loginRules(r, 'INET')
    expect(onlyOf(l)).toEqual(['example.com'])
    expect(directOf(l)).toEqual(['example.org'])
    r = withLogin(r, { group: 'inet', entries: [], own_dns: true })
    expect(loginRules(r, 'inet')).toEqual({ group: 'inet', entries: [], own_dns: true })
    r = withLogin(r, { group: 'inet', entries: [] })
    expect(r.logins?.map((x) => x.group)).toEqual(['dc'])
  })
  it('compares rules as saved', () => {
    expect(sameRules({ logins: [{ group: 'g', entries: ['a.com', 'b.com'] }] }, { logins: [{ group: 'G', entries: ['A.com', 'b.com'] }, { group: 'x', entries: [] }] })).toBe(true)
    expect(sameRules({ logins: [{ group: 'g', entries: [], own_dns: true }] }, {})).toBe(false)
  })
  it('tells whether the VPN DNS is used', () => {
    expect(usesVPNDNS({ ...base, dns: ['1.1.1.1'] })).toBe(true)
    expect(usesVPNDNS({ ...base, dns: ['1.1.1.1'], own_dns: true })).toBe(false)
    expect(usesVPNDNS(base)).toBe(false)
  })
  it('makes a row', () => {
    expect(routing({ ...base, internet: true, excluded: ['192.0.2.0/24'], names: ['!example.org'], dns: ['10.0.0.53'] })).toEqual({
      via: ['internet'], direct: ['192.0.2.0/24', 'example.org'], rest: false, dns: true,
    })
    expect(routing({ ...base, networks: ['10.4.0.0/16'] })).toEqual({ via: ['10.4.0.0/16'], direct: [], rest: true, dns: false })
    expect(routing({ ...base, networks: ['198.18.0.0/15'], only: true, names: ['*'] }).via).toEqual(['198.18.0.0/15', 'every site'])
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
    const notes = [{ group: 'dc', entry: '10.4.0.0/16', text: 'unreachable' }, { group: 'dc', text: 'reaches nothing', error: true }, { group: 'inet', text: 'x' }]
    expect(notesOf(notes, 'DC').length).toBe(2)
  })
  it('tells how to get new routes', () => {
    expect(reconnectNote(undefined)).toBe('')
    expect(reconnectNote(['openvpn'])).toBe('Reconnect for the new routes.')
    expect(reconnectNote(['ikev2'])).toContain('download the profile again')
  })
})

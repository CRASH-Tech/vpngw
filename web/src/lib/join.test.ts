import { describe, expect, it } from 'vitest'
import { readJoin } from './join'

const enc = (o: unknown) => 'vpngw-join:' + btoa(JSON.stringify(o)).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '')

describe('readJoin', () => {
  it('reads the node, its addresses and the expiry', () => {
    const s = enc({ v: 1, n: 'vpn-k8s', k: 'K', e: ['udp://10.172.161.20:444', 'tls://lb.example.com:8444'], j: 'J', x: 1798000000 })
    const info = readJoin(`  ${s.slice(0, 20)}\n${s.slice(20)} `)
    expect(info).toEqual({ node: 'vpn-k8s', endpoints: ['udp://10.172.161.20:444', 'tls://lb.example.com:8444'], expires: new Date(1798000000_000) })
  })
  it('gives null for anything else', () => {
    expect(readJoin('')).toBeNull()
    expect(readJoin('vpngw-join:xyz')).toBeNull()
    expect(readJoin('hello')).toBeNull()
    expect(readJoin(enc({ v: 1, n: 'a' }))).toBeNull()
  })
})

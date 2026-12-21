import { describe, expect, it } from 'vitest'
import type { SeenAs } from '@/api/mesh'
import { chainText, destText, hopAddrs, seenState, seenText } from './nat'

const nat: SeenAs = {
  source: '10.240.0.2',
  exit: 'vpn-test2',
  done: true,
  chain: [
    { node: 'vpn-test', kind: 'overlay', from: '10.240.0.2', to: '10.255.74.37', why: '' },
    { node: 'vpn-test2', kind: 'masquerade', from: '10.255.74.37', to: '10.201.0.1', dev: 'eth1', why: '' },
  ],
  addr: '10.201.0.1',
}
const routed: SeenAs = {
  source: '10.240.0.0/20',
  exit: 'vpn-test3',
  done: true,
  routed: true,
  chain: [
    { node: 'vpn-test', kind: 'routed', to: '10.240.0.0/20', why: '' },
    { node: 'vpn-test3', kind: 'routed', to: '10.240.0.0/20', why: '' },
  ],
  addr: '10.240.0.0/20',
}

describe('nat', () => {
  it('tells the chain', () => {
    expect(chainText(nat)).toBe('10.240.0.2 → 10.255.74.37 NAT at vpn-test → 10.201.0.1 masquerade at vpn-test2')
    expect(seenText(nat)).toBe('as 10.201.0.1 (masquerade at vpn-test2)')
    expect(seenState(nat)).toBe('')
    expect(chainText(routed)).toBe('10.240.0.0/20 → kept at vpn-test → kept at vpn-test3')
    expect(seenText(routed)).toBe('its own addresses (routed)')
    expect(seenState(routed)).toBe('ok')
  })
  it('tells what is not known', () => {
    const s: SeenAs = { source: '10.240.0.2', exit: 'vpn-test2', chain: [nat.chain[0]!], note: 'not asked: timeout' }
    expect(chainText(s)).toBe('10.240.0.2 → 10.255.74.37 NAT at vpn-test → vpn-test2: not asked: timeout')
    expect(seenState(s)).toBe('warn')
    const m: SeenAs = { ...nat, chain: [nat.chain[0]!, { ...nat.chain[1]!, to: '' }] }
    expect(seenText(m)).toBe('as an address of vpn-test2 (masquerade at vpn-test2)')
  })
  it('tells the domain proxy apart', () => {
    const s: SeenAs = { ...nat, chain: [{ node: 'vpn-test', kind: 'dnat', from: '198.18.0.5', to: '10.201.0.10', why: '' }, ...nat.chain] }
    expect(chainText(s)).toBe(chainText(nat))
    expect(destText(s)).toBe('198.18.0.5 → 10.201.0.10 at vpn-test (domain proxy)')
  })
  it('labels the hops', () => {
    expect(hopAddrs(nat)).toEqual({ 'vpn-test': '10.255.74.37', 'vpn-test2': '10.201.0.1' })
    expect(hopAddrs(routed)).toEqual({ 'vpn-test': '10.240.0.0/20', 'vpn-test3': '10.240.0.0/20' })
  })
})

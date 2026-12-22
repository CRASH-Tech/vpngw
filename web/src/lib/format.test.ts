import { describe, expect, it } from 'vitest'
import { ago, bits, brate, bytes, duration, plural, proto, rate, utc } from './format'
import { countryName, flag } from './geo'

describe('format', () => {
  it('formats', () => {
    expect(plural(1, 'node')).toBe('1 node')
    expect(plural(3, 'node')).toBe('3 nodes')
    expect(bytes(512)).toBe('512 B')
    expect(bytes(1536)).toBe('1.5 KiB')
    expect(duration(65_000)).toBe('1m 5s')
    expect(duration(3 * 86400_000 + 3600_000)).toBe('3d 1h')
    expect(rate(2048.4)).toBe('2.0 KiB/s')
    expect(proto('ikev2')).toBe('IKEv2')
    expect(proto('other')).toBe('other')
    expect(bits(800)).toBe('800 bit/s')
    expect(bits(1_500_000)).toBe('1.5 Mbit/s')
    expect(bits(250_000_000)).toBe('250 Mbit/s')
    expect(brate(125_000_000)).toBe('1.0 Gbit/s')
  })
  it('shows countries', () => {
    expect(flag('lv')).toBe('🇱🇻')
    expect(flag('US')).toBe('🇺🇸')
    expect(flag('')).toBe('')
    expect(flag('USA')).toBe('')
    expect(countryName('LV')).toBe('Latvia')
  })
  it('says times', () => {
    const now = Date.parse('2026-12-21T15:00:00Z')
    expect(ago('2026-12-21T14:59:15Z', now)).toBe('45s ago')
    expect(ago('2026-12-21T15:02:00Z', now)).toBe('in 2m 0s')
    expect(ago(undefined, now)).toBe('')
    expect(utc('2026-12-21T15:04:05.123Z')).toBe('2026-12-21 15:04:05 UTC')
  })
})

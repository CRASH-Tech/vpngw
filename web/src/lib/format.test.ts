import { describe, expect, it } from 'vitest'
import { ago, bytes, duration, plural, proto, rate, utc } from './format'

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
  })
  it('says times', () => {
    const now = Date.parse('2026-12-21T15:00:00Z')
    expect(ago('2026-12-21T14:59:15Z', now)).toBe('45s ago')
    expect(ago('2026-12-21T15:02:00Z', now)).toBe('in 2m 0s')
    expect(ago(undefined, now)).toBe('')
    expect(utc('2026-12-21T15:04:05.123Z')).toBe('2026-12-21 15:04:05 UTC')
  })
})

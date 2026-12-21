import { describe, expect, it } from 'vitest'
import { bytes, duration, plural } from './format'

describe('format', () => {
  it('formats', () => {
    expect(plural(1, 'node')).toBe('1 node')
    expect(plural(3, 'node')).toBe('3 nodes')
    expect(bytes(512)).toBe('512 B')
    expect(bytes(1536)).toBe('1.5 KiB')
    expect(duration(65_000)).toBe('1m 5s')
    expect(duration(3 * 86400_000 + 3600_000)).toBe('3d 1h')
  })
})

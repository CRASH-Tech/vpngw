import { describe, expect, it } from 'vitest'
import { compareValues, sortRows, useSort } from './sort'

describe('sort', () => {
  it('compares addresses, numbers and empty values', () => {
    expect(compareValues('10.0.0.9', '10.0.0.10')).toBeLessThan(0)
    expect(compareValues(2, 10)).toBeLessThan(0)
    expect(compareValues('', 'a')).toBeGreaterThan(0)
    expect(compareValues(undefined, undefined)).toBe(0)
  })
  it('keeps empty values last both ways', () => {
    const rows = [{ v: 'b' }, { v: '' }, { v: 'a' }]
    expect(sortRows(rows, (r) => r.v, false).map((r) => r.v)).toEqual(['a', 'b', ''])
    expect(sortRows(rows, (r) => r.v, true).map((r) => r.v)).toEqual(['b', 'a', ''])
  })
  it('toggles columns: numbers descending first', () => {
    const rows = [
      { n: 'x', b: 1 },
      { n: 'y', b: 5 },
    ]
    const s = useSort(() => rows, { name: (r) => r.n, bytes: (r) => r.b }, 'name', false, ['bytes'])
    expect(s.sorted.value[0].n).toBe('x')
    s.toggle('bytes')
    expect(s.desc.value).toBe(true)
    expect(s.sorted.value[0].n).toBe('y')
    s.toggle('bytes')
    expect(s.sorted.value[0].n).toBe('x')
  })
})

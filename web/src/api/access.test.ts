import { describe, expect, it } from 'vitest'
import { journalQuery } from './access'

describe('journalQuery', () => {
  it('keeps the filters set, in order, and the page', () => {
    expect(journalQuery({})).toBe('')
    expect(journalQuery({ q: ' denied ', user: 'alice', event: '' }, 42)).toBe('user=alice&q=denied&before=42')
  })
})

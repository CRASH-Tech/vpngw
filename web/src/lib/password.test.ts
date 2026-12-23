import { describe, expect, it } from 'vitest'
import { passwordEnd } from './password'

describe('passwordEnd', () => {
  it('takes the earlier of the lifetime and the IdP session', () => {
    expect(passwordEnd('2027-01-30T00:00:00Z', '2027-02-01T00:00:00Z')).toEqual({ at: Date.parse('2027-01-30T00:00:00Z'), byIdP: false })
    expect(passwordEnd('2027-01-30T00:00:00Z', '2027-01-10T00:00:00Z')).toEqual({ at: Date.parse('2027-01-10T00:00:00Z'), byIdP: true })
    expect(passwordEnd('2027-01-30T00:00:00Z')).toEqual({ at: Date.parse('2027-01-30T00:00:00Z'), byIdP: false })
    expect(passwordEnd()).toBeNull()
  })
})

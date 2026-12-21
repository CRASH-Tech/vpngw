import { describe, expect, it } from 'vitest'
import type { Setting } from '@/api/gateway'
import { changes, formValues, matches } from './settings'

const s = (key: string, p: Partial<Setting> = {}): Setting => ({
  key,
  title: key,
  section: 'identity',
  kind: 'string',
  value: '',
  set: false,
  default: '',
  origin: 'default',
  ...p,
})

describe('settings form', () => {
  const list = [
    s('NODE_NAME', { value: 'a', origin: 'panel' }),
    s('LOG_LEVEL', { value: 'info' }),
    s('PORTAL_HOSTNAME', { value: 'gw.example', origin: 'env' }),
    s('METRICS_TOKEN', { kind: 'secret', set: true, origin: 'panel' }),
  ]

  it('starts with the values, secrets empty', () => {
    expect(formValues(list)).toEqual({ NODE_NAME: 'a', LOG_LEVEL: 'info', PORTAL_HOSTNAME: 'gw.example', METRICS_TOKEN: '' })
  })

  it('sends what changed, never environment keys, secrets only when typed', () => {
    const form = { ...formValues(list), LOG_LEVEL: 'debug ', PORTAL_HOSTNAME: 'other' }
    expect(changes(list, form, new Set())).toEqual({ set: { LOG_LEVEL: 'debug' }, reset: [] })
    expect(changes(list, { ...form, METRICS_TOKEN: 'x' }, new Set()).set.METRICS_TOKEN).toBe('x')
  })

  it('resets only panel values, and a reset wins over an edit', () => {
    const form = { ...formValues(list), NODE_NAME: 'b' }
    expect(changes(list, form, new Set(['NODE_NAME', 'LOG_LEVEL', 'PORTAL_HOSTNAME']))).toEqual({ set: {}, reset: ['NODE_NAME'] })
  })

  it('finds settings by key, title and words of the key', () => {
    const t = s('TUNNEL_EXPORTS', { title: 'Exported networks', help: 'Networks this node offers' })
    expect(matches(t, 'exported')).toBe(true)
    expect(matches(t, 'tunnel exports')).toBe(true)
    expect(matches(t, 'offers')).toBe(true)
    expect(matches(t, 'pool')).toBe(false)
  })
})

import { describe, expect, it } from 'vitest'
import { countsByPage, navItems, sumCounts } from './nav'

describe('nav', () => {
  it('counts problems per page and in Problems', () => {
    const c = countsByPage([
      { page: 'links', severity: 'error' },
      { page: 'links', severity: 'warning' },
      { page: 'services', severity: 'error' },
    ])
    expect(c.links).toEqual({ errors: 1, warnings: 1 })
    expect(c.problems).toEqual({ errors: 2, warnings: 1 })
    expect(sumCounts(c, ['map', 'links', 'nodes'])).toEqual({ errors: 1, warnings: 1 })
  })

  it('names every page once', () => {
    const routes = navItems.map((i) => i.route)
    expect(new Set(routes).size).toBe(routes.length)
    const paths = navItems.map((i) => i.path)
    expect(new Set(paths).size).toBe(paths.length)
  })
})

import type { Setting } from '@/api/gateway'

// The Settings form: what the person typed, against what the gateway has.

// formValues are the inputs a form starts with: the current values; a
// secret's input starts empty (its value is never sent to the browser).
export function formValues(settings: Setting[]): Record<string, string> {
  return Object.fromEntries(settings.map((s) => [s.key, s.kind === 'secret' ? '' : s.value]))
}

// changes is what a save sends: values that differ from the current ones
// (a secret: anything typed), and resets of panel values.
export function changes(settings: Setting[], form: Record<string, string>, reset: Set<string>): { set: Record<string, string>; reset: string[] } {
  const set: Record<string, string> = {}
  for (const s of settings) {
    if (s.origin === 'env' || s.origin === 'file' || reset.has(s.key)) continue
    const v = String(form[s.key] ?? '').trim()
    if (s.kind === 'secret' ? v !== '' : v !== s.value) set[s.key] = v
  }
  return { set, reset: settings.filter((s) => reset.has(s.key) && s.origin === 'panel').map((s) => s.key) }
}

// matches: a setting found by its key, title or help.
export function matches(s: Setting, query: string): boolean {
  const q = query.trim().toLowerCase()
  return !q || `${s.key} ${s.title} ${s.help ?? ''}`.toLowerCase().includes(q) || s.key.toLowerCase().includes(q.replace(/\s+/g, '_'))
}

const originText: Record<Setting['origin'], string> = {
  env: 'set in the environment',
  file: 'read from a file',
  panel: 'set in the panel',
  default: 'default',
  auto: 'automatic',
}

// origin says where a setting's value comes from.
export function origin(s: Setting): string {
  return originText[s.origin]
}

// Countries: a flag from a two-letter code and the country's name.

// flag: the flag emoji of a country code ("LV" → 🇱🇻); "" for none.
export function flag(cc?: string): string {
  if (!cc || !/^[A-Za-z]{2}$/.test(cc)) return ''
  const up = cc.toUpperCase()
  return String.fromCodePoint(0x1f1e6 + up.charCodeAt(0) - 65, 0x1f1e6 + up.charCodeAt(1) - 65)
}

let names: Intl.DisplayNames | null | undefined

// countryName: "Latvia" for "LV"; the code itself when the browser does not know it.
export function countryName(cc?: string): string {
  if (!cc) return ''
  if (names === undefined) {
    try {
      names = new Intl.DisplayNames(['en'], { type: 'region' })
    } catch {
      names = null
    }
  }
  try {
    return names?.of(cc.toUpperCase()) ?? cc.toUpperCase()
  } catch {
    return cc.toUpperCase()
  }
}

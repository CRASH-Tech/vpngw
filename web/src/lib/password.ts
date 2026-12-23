// When a VPN password ends: PASSWORD_LIFETIME after it was issued, or
// sooner with the IdP session it is checked against (byIdP).
export function passwordEnd(expires?: string, sessionEnds?: string): { at: number; byIdP: boolean } | null {
  const e = expires ? Date.parse(expires) : NaN
  const s = sessionEnds ? Date.parse(sessionEnds) : NaN
  if (Number.isNaN(e) && Number.isNaN(s)) return null
  if (Number.isNaN(e)) return { at: s, byIdP: true }
  if (!Number.isNaN(s) && s < e) return { at: s, byIdP: true }
  return { at: e, byIdP: false }
}

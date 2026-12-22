// What a join string tells before it is used: the inviting node, where it
// is reached and until when (the string is internal/mesh.Invitation, base64url
// JSON). The panel shows the address so the operator can change it.

export interface JoinInfo {
  node: string
  endpoints: string[] // udp://host:port, tls://…
  expires: Date
}

export const joinPrefix = 'vpngw-join:'

// readJoin decodes a join string; null when it is not one (the gateway says
// what is wrong with it on Join).
export function readJoin(s: string): JoinInfo | null {
  const rest = s.replace(/\s+/g, '')
  if (!rest.startsWith(joinPrefix)) return null
  try {
    const b64 = rest.slice(joinPrefix.length).replace(/=+$/, '').replace(/-/g, '+').replace(/_/g, '/')
    const raw = atob(b64 + '='.repeat((4 - (b64.length % 4)) % 4))
    const j = JSON.parse(new TextDecoder().decode(Uint8Array.from(raw, (c) => c.charCodeAt(0)))) as { n?: unknown; e?: unknown; x?: unknown }
    if (typeof j.n !== 'string' || !Array.isArray(j.e) || typeof j.x !== 'number') return null
    return { node: j.n, endpoints: j.e.filter((e): e is string => typeof e === 'string'), expires: new Date(j.x * 1000) }
  } catch {
    return null
  }
}

import { reactive } from 'vue'
import { api, setCSRF } from './client'

export interface SessionInfo {
  signed_in: boolean
  username?: string
  admin: boolean
  emergency?: boolean
  csrf?: string
  fresh_until?: string
  node: string
  site: string // this node in the mesh (records, sessions, trace)
  version: string
  portal_url: string
  vpn: boolean
  mesh: boolean
}

export const session = reactive<{ info: SessionInfo | null; error: string }>({ info: null, error: '' })

export async function loadSession(): Promise<SessionInfo> {
  const info = await api.get<SessionInfo>('/api/session')
  setCSRF(info.csrf ?? '')
  session.info = info
  return info
}

// signOut posts the sign-out form (a navigation: the gateway answers with the
// sign-in page).
export function signOut() {
  const form = document.createElement('form')
  form.method = 'POST'
  form.action = '/logout'
  const input = document.createElement('input')
  input.type = 'hidden'
  input.name = 'csrf'
  input.value = session.info?.csrf ?? ''
  form.appendChild(input)
  document.body.appendChild(form)
  form.submit()
}

// The JSON API of vpngw (/api/, internal/admin/api.go): the portal's session
// cookie, the CSRF token in a header for changes.

export class ApiError extends Error {
  constructor(
    message: string,
    public status: number,
    public reauth = false,
    // The whole answer: some refusals say more (fields of a form).
    public data: Record<string, unknown> = {},
  ) {
    super(message)
  }
}

let csrf = ''

export function setCSRF(token: string) {
  csrf = token
}

// toLogin leaves for the sign-in page and comes back to the page shown.
export function toLogin(login = '/login') {
  const back = window.location.pathname + window.location.search
  const sep = login.includes('?') ? '&' : '?'
  window.location.assign(`${login}${sep}return=${encodeURIComponent(back)}`)
}

async function call<T>(method: string, url: string, body?: unknown): Promise<T> {
  const headers: Record<string, string> = { Accept: 'application/json' }
  if (method !== 'GET') headers['X-CSRF-Token'] = csrf
  // A form (files) goes as it is; anything else as JSON.
  const form = body instanceof FormData
  if (body !== undefined && !form) headers['Content-Type'] = 'application/json'
  const payload = body === undefined ? undefined : form ? body : JSON.stringify(body)
  const res = await fetch(url, { method, headers, body: payload, credentials: 'same-origin' })
  const data = await res.json().catch(() => ({ error: `${res.status} ${res.statusText}` }))
  if (!res.ok) {
    // An ended session leaves the page; a change that needs a recent sign-in says so to the caller.
    if (res.status === 401 && data.login && !data.reauth) toLogin(data.login)
    throw new ApiError(data.error ?? `${res.status} ${res.statusText}`, res.status, !!data.reauth, data)
  }
  return data as T
}

// download fetches a file of the API and hands it to the browser to save.
export async function download(url: string, fallbackName: string): Promise<void> {
  const res = await fetch(url, { credentials: 'same-origin' })
  if (!res.ok) {
    const data = await res.json().catch(() => ({ error: `${res.status} ${res.statusText}` }))
    throw new ApiError(data.error ?? `${res.status} ${res.statusText}`, res.status, !!data.reauth, data)
  }
  const name = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')?.[1] ?? fallbackName
  const href = URL.createObjectURL(await res.blob())
  const a = document.createElement('a')
  a.href = href
  a.download = name
  a.click()
  setTimeout(() => URL.revokeObjectURL(href), 1000)
}

export const api = {
  get: <T>(url: string) => call<T>('GET', url),
  post: <T>(url: string, body?: unknown) => call<T>('POST', url, body),
  put: <T>(url: string, body?: unknown) => call<T>('PUT', url, body),
  del: <T>(url: string) => call<T>('DELETE', url),
}

// stream follows an SSE stream of the API: onData gets each event's value.
// A broken stream is opened again; an ended session goes to sign in (the
// check is a plain call, which answers 401 with JSON).
export function stream<T>(url: string, event: string, onData: (v: T) => void, onError?: (msg: string) => void): () => void {
  let es: EventSource | null = null
  let timer: ReturnType<typeof setTimeout> | undefined
  let closed = false
  const open = () => {
    es = new EventSource(url)
    es.addEventListener(event, (e) => onData(JSON.parse((e as MessageEvent).data) as T))
    es.onerror = () => {
      es?.close()
      if (closed) return
      api.get('/api/session').then(
        (s) => {
          if (!(s as { signed_in: boolean }).signed_in) toLogin()
          else onError?.('connection lost, reconnecting…')
        },
        () => onError?.('vpngw is unreachable, reconnecting…'),
      )
      timer = setTimeout(open, 5000)
    }
  }
  open()
  return () => {
    closed = true
    clearTimeout(timer)
    es?.close()
  }
}

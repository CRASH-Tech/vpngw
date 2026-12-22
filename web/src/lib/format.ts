// plural: "1 node", "3 nodes".
export function plural(n: number, one: string, many = one + 's'): string {
  return `${n} ${n === 1 ? one : many}`
}

// bytes: "512 B", "1.5 KiB", "3.2 GiB".
export function bytes(b: number): string {
  if (b < 1024) return `${b} B`
  const units = 'KMGTPE'
  let v = b / 1024
  let i = 0
  while (v >= 1024 && i < units.length - 1) {
    v /= 1024
    i++
  }
  return `${v.toFixed(1)} ${units[i]}iB`
}

// duration: "45s", "3m 5s", "2h 10m", "4d 3h".
export function duration(ms: number): string {
  const s = Math.floor(Math.abs(ms) / 1000)
  if (s < 60) return `${s}s`
  if (s < 3600) return `${Math.floor(s / 60)}m ${s % 60}s`
  if (s < 48 * 3600) return `${Math.floor(s / 3600)}h ${Math.floor(s / 60) % 60}m`
  return `${Math.floor(s / 86400)}d ${Math.floor(s / 3600) % 24}h`
}

// rate: bytes per second, "0 B/s", "1.2 MiB/s".
export function rate(bps: number): string {
  return `${bytes(Math.round(bps))}/s`
}

// ago: how long ago a time was, "45s ago"; "" for none.
export function ago(iso: string | undefined, now = Date.now()): string {
  if (!iso) return ''
  const ms = now - Date.parse(iso)
  return ms < 0 ? `in ${duration(-ms)}` : `${duration(ms)} ago`
}

const pad = (n: number) => String(n).padStart(2, '0')

// when: a time in the browser's zone, "2026-12-21 15:04"; "" for none.
export function when(iso: string | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`
}

// utc: the full time in UTC, for a tooltip.
export function utc(iso: string | undefined): string {
  return iso ? new Date(iso).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : ''
}

const protocols: Record<string, string> = { anyconnect: 'AnyConnect', openvpn: 'OpenVPN', ikev2: 'IKEv2' }

// proto: the name of a VPN protocol.
export function proto(id: string): string {
  return protocols[id] ?? id
}

// ms: a round-trip time, "4.2 ms", "37 ms"; "—" for none.
export function ms(v?: number): string {
  if (!v) return '—'
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ms`
}

// pct: a share, "0%", "2.5%", "40%".
export function pct(v?: number): string {
  if (!v) return '0%'
  return `${(v * 100).toFixed(v < 0.1 ? 1 : 0)}%`
}

// bits: a rate in bit/s, "0 bit/s", "850 kbit/s", "1.2 Gbit/s".
export function bits(bps: number): string {
  if (bps < 1000) return `${Math.round(bps)} bit/s`
  const units = 'kMGTP'
  let v = bps / 1000
  let i = 0
  while (v >= 1000 && i < units.length - 1) {
    v /= 1000
    i++
  }
  return `${v < 10 ? v.toFixed(1) : Math.round(v)} ${units[i]}bit/s`
}

// brate: bytes per second as bit/s.
export const brate = (bytesPerSec: number) => bits(bytesPerSec * 8)

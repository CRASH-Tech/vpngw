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

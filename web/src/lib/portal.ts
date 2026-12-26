// What the portal's instructions need: profile names as the device shows
// them, download links, the visitor's platform (internal/portal/profiles.go
// makes the same names).

export type Platform = 'windows' | 'macos' | 'linux' | 'ios' | 'android'
export const platforms: { id: Platform; title: string }[] = [
  { id: 'windows', title: 'Windows' },
  { id: 'macos', title: 'macOS' },
  { id: 'linux', title: 'Linux' },
  { id: 'ios', title: 'iOS' },
  { id: 'android', title: 'Android' },
]

// group is the part of a login after the last @ (user@group).
export function group(login: string): string {
  const i = login.trim().lastIndexOf('@')
  return i >= 0 ? login.trim().slice(i + 1) : ''
}

// profileName: the server's name and the group, "vpn.example.com (dc1)".
export function profileName(host: string, login: string): string {
  const g = group(login)
  return g ? `${host} (${g})` : host
}

// ipsecCommand switches a Windows IKEv2 connection to the algorithms the
// server accepts.
export function ipsecCommand(name: string): string {
  return `Set-VpnConnectionIPsecConfiguration -ConnectionName '${name.replace(/'/g, "''")}' -AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 -EncryptionMethod GCMAES256 -IntegrityCheckMethod SHA384 -DHGroup ECP384 -PfsGroup ECP384 -Force`
}

// downloadURL links a profile for a login and server; saved puts the login
// and password into an OpenVPN profile.
export function downloadURL(kind: string, host: string, login = '', saved = false, link = ''): string {
  const q = new URLSearchParams()
  if (login) q.set('login', login)
  q.set('ep', host)
  if (saved) q.set('saved', '1')
  // iOS installs profiles only from Safari: the link spares signing in there again.
  if (link && kind === 'mobileconfig') q.set('t', link)
  return `/download/${kind}?${q}`
}

// detectPlatform guesses the visitor's platform from the browser.
export function detectPlatform(ua: string, touch = 0): Platform {
  if (/android/i.test(ua)) return 'android'
  if (/iphone|ipad|ipod/i.test(ua) || (/macintosh/i.test(ua) && touch > 1)) return 'ios'
  if (/mac os x|macintosh/i.test(ua)) return 'macos'
  if (/windows/i.test(ua)) return 'windows'
  if (/linux|x11|cros/i.test(ua)) return 'linux'
  return 'windows'
}

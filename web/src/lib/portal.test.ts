import { describe, expect, it } from 'vitest'
import { detectPlatform, downloadURL, ipsecCommand, profileName } from './portal'

describe('portal', () => {
  it('names profiles by server and group', () => {
    expect(profileName('vpn.example.com', 'alice@dc1')).toBe('vpn.example.com (dc1)')
    expect(profileName('vpn.example.com', 'alice')).toBe('vpn.example.com')
  })
  it('quotes the connection name for PowerShell', () => {
    expect(ipsecCommand("a'b")).toContain("-ConnectionName 'a''b'")
  })
  it('links downloads', () => {
    expect(downloadURL('ovpn', 'vpn.example.com', 'alice@dc1', true)).toBe('/download/ovpn?login=alice%40dc1&ep=vpn.example.com&saved=1')
    expect(downloadURL('ovpn', 'vpn.example.com')).toBe('/download/ovpn?ep=vpn.example.com')
  })
  it('guesses the platform', () => {
    expect(detectPlatform('Mozilla/5.0 (Windows NT 10.0; Win64; x64)')).toBe('windows')
    expect(detectPlatform('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)')).toBe('macos')
    expect(detectPlatform('Mozilla/5.0 (Macintosh; Intel Mac OS X 14_0)', 5)).toBe('ios')
    expect(detectPlatform('Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X)')).toBe('ios')
    expect(detectPlatform('Mozilla/5.0 (Linux; Android 14)')).toBe('android')
    expect(detectPlatform('Mozilla/5.0 (X11; Linux x86_64)')).toBe('linux')
  })
})

# Manual test checklist

Run before a release with real clients. Use a test user with two groups
(one split tunnel with `vpnGateway`, one full tunnel).

## Portal

- [ ] Sign in via SSO; password shown, Show/Copy work; Credentials show the plain login; My networks lists it (all groups, no internet) and every `user@group`.
- [ ] Reissue password: confirmation, all sessions drop, new password works, old does not.
- [ ] Page works on a phone (layout, tabs, downloads); platform tab chosen automatically.

## Cisco Secure Client

- [ ] Windows: connect to the VPN host, split routes present (`route print`), allowed host reachable, other hosts not.
- [ ] macOS: same; disconnect from the admin panel ends the session.
- [ ] Full-tunnel group: all traffic and DNS through the tunnel.

## IKEv2

- [ ] Windows 10/11: PowerShell script creates the connection; connects; routes from the script; `Get-VpnConnection` shows GCMAES256/ECP384.
- [ ] macOS: `.mobileconfig` installs; password prompt; split routes applied.
- [ ] iOS: `.mobileconfig` installs from Safari; connects; split routes applied.
- [ ] iOS: the portal open in Chrome (or an app's browser): the `.mobileconfig` opens in Safari and downloads without signing in again.
- [ ] Android: strongSwan app imports `.sswan`; connects.
- [ ] Server certificate name check: connecting with a wrong server name fails.

## OpenVPN

- [ ] OpenVPN Connect on iOS and Android import `.ovpn` and connect.
- [ ] MikroTik (RouterOS 7.17+): `/import` of the `.rsc` connects; a PC behind the router reaches the VPN networks; still connected after 2 hours (key renegotiation) and after a reboot.
- [ ] After password reissue the old `.ovpn` no longer connects (tls-crypt-v2 key revoked).

## Identity provider

- [ ] Deactivate the user in the IdP: sessions end within 6 minutes (checked every 5).
- [ ] Delete the user in the IdP: the same.
- [ ] `PASSWORD_LIFETIME=10m`: the password and its sessions end after 10 minutes (journal `password.expired`); the portal's *New* gives a fresh one.
- [ ] An admin ticks *Permanent* on the portal: the password stays the same, connects past `PASSWORD_LIFETIME`, after an IdP logout and with the user deactivated in the IdP (journal `password.permanent`); another admin's *Disconnect* in the panel ends it, and the next sign-in gives a usual password.
- [ ] Remove the user from the split-tunnel group: that session ends, the full-tunnel one stays.
- [ ] Add a network to the group: firewall allows it at once, portal asks to reconnect.
- [ ] Stop the IdP (or block its address): sessions survive 15 minutes, then end; emergency admin still connects.
- [ ] Back-channel logout (if the IdP can reach the portal): logout in the IdP ends sessions immediately.

## Admin panel

- [ ] Sessions table updates every 5 s; filters and sorting; totals.
- [ ] Settings change (e.g. `SESSION_LIMIT`, typed digit by digit) applies without restart; the page stays while typing.
- [ ] 10 wrong VPN passwords: *blocked* on Users and the user's page (addresses, Unblock), a problem linked to the user, a banner in the user's portal; a new password lifts the user's block.
- [ ] Config override for openvpn.conf: diff shown, OpenVPN restarts, reset restores the generated file.
- [ ] Change a setting that openvpn.conf uses (e.g. `OPENVPN_PROTO`) after the override: *stale* on the config, a problem, *Changed since* shows the change; *Keep the edit* clears it.
- [ ] Certificate upload / file replacement: new certificate served without dropping sessions.

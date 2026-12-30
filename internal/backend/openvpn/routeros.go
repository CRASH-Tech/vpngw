package openvpn

import (
	"fmt"
	"strings"
)

// RouterOSOptions describe a connection for a MikroTik router.
type RouterOSOptions struct {
	Host, Proto     string
	Port            int
	Name            string // of the interface and of all the script adds
	Login, Password string
	CAPEM, Key      string // Key: the tls-crypt-v2 client key
}

// routerOSUp runs when the interface is up. The first connection of a new
// interface gets the default route without the server's own one (RouterOS
// 7.25): the tunnel's packets go into the tunnel. The next one is right.
// A route to the server past the tunnel lets the first one end properly,
// else its session would count against the user's limit for minutes.
// The counter stops it where that route is never made (a server on the
// router's own network needs none).
const routerOSUp = `:global vpngwRetry
:delay 1s
:local n [/interface/get $interface name]
:if ([:len [/ip/route/find where dynamic and vrf-interface=$n and dst-address=0.0.0.0/1]] = 0) do={ :return "" }
:if ([:len [/ip/route/find where dynamic and vrf-interface=$n and dst-address~"/32\$"]] > 0) do={ :set vpngwRetry 0; :return "" }
:if ([:typeof $vpngwRetry] != "num") do={ :set vpngwRetry 0 }
:if ($vpngwRetry < 3) do={
  :set vpngwRetry ($vpngwRetry + 1)
  :do {
    :local gw [/ip/route/get [:pick [/ip/route/find where dst-address=0.0.0.0/0 and active and !vpn] 0] gateway]
    :local host [/interface/ovpn-client/get $n connect-to]
    :if ([:typeof [:toip $host]] != "ip") do={ :set host [:resolve $host] }
    /ip/route/add dst-address="$host/32" gateway=$gw comment=$n
    :delay 1s
  } on-error={}
  /interface/ovpn-client/disable $n
  :delay 2s
  /ip/route/remove [find where comment=$n]
  /interface/ovpn-client/enable $n
}`

// RouterOS renders a script for "/import": RouterOS (7.17 and later) takes
// a tls-crypt-v2 key only from an .ovpn file, and only with "auth" and
// "key-direction" in it, but no password and one remote. Running a newer
// script replaces the connection.
func RouterOS(o RouterOSOptions) string {
	var p strings.Builder
	fmt.Fprintf(&p, "client\ndev tun\nproto %s\nremote %s %d\nnobind\nremote-cert-tls server\n", o.Proto, o.Host, o.Port)
	p.WriteString("cipher AES-256-GCM\nauth SHA256\nkey-direction 1\nauth-user-pass\n")
	if o.Proto != "tcp" {
		p.WriteString("explicit-exit-notify 1\n")
	}
	fmt.Fprintf(&p, "<ca>\n%s\n</ca>\n<tls-crypt-v2>\n%s\n</tls-crypt-v2>\n", strings.TrimSpace(o.CAPEM), strings.TrimSpace(o.Key))

	name, file := rosQuote(o.Name), rosQuote(o.Name+".ovpn")
	var s strings.Builder
	line := func(format string, a ...any) { fmt.Fprintf(&s, format+"\n", a...) }
	line("# vpngw: OpenVPN to %s for %s. RouterOS 7.17+: /import file-name=...", o.Host, o.Login)
	line("# Contains the VPN password: keep this file private.")
	line("/ip/firewall/nat/remove [find where comment=%s]", name)
	line("/ip/route/remove [find where comment=%s]", name)
	line("/interface/ovpn-client/remove [find where name=%s]", name)
	line("/ppp/profile/remove [find where name=%s]", name)
	line("/file/remove [find where name=%s]", file)
	line("/file/add name=%s contents=%s", file, rosQuote(p.String()))
	line(":delay 1s")
	line("/interface/ovpn-client/import-ovpn-configuration file-name=%s ovpn-user=%s ovpn-password=%s", file, rosQuote(o.Login), rosQuote(o.Password))
	line(":delay 1s")
	line("/file/remove [find where name=%s]", file)
	line("/ppp/profile/add name=%s on-up=%s", name, rosQuote(routerOSUp))
	line("/interface/ovpn-client/set [find where name~\"^ovpn-import\" and connect-to=%s] name=%s profile=%s max-mtu=1420", rosQuote(o.Host), name, name)
	line("/ip/firewall/nat/add chain=srcnat out-interface=%s action=masquerade comment=%s", name, name)
	line("/interface/ovpn-client/enable %s", name)
	return s.String()
}

// RouterOSScript is RouterOS for a login of this gateway, with a new client
// key bound to meta.
func (b *Backend) RouterOSScript(meta, host, name, login, password string) (string, error) {
	key, err := b.ClientKey(meta)
	if err != nil {
		return "", err
	}
	return RouterOS(RouterOSOptions{Host: host, Proto: b.Cfg.Str("OPENVPN_PROTO"), Port: b.Cfg.Int("OPENVPN_PORT"),
		Name: name, Login: login, Password: password, CAPEM: string(b.trust().CAPEM), Key: key}), nil
}

// rosQuote is a RouterOS string literal on one line.
func rosQuote(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`, `$`, `\$`, "\r", "", "\n", `\n`, "\t", `\t`).Replace(s) + `"`
}

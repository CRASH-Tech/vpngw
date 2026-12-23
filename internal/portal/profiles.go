package portal

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/netip"
	"strings"

	"vpngw/internal/config"
	"vpngw/internal/policy"
)

// selectors are the networks an IKEv2 client of p routes into the tunnel:
// the server's traffic selectors (nil: everything, a full tunnel).
func selectors(p *policy.Profile) []netip.Prefix {
	if p == nil || p.FullTunnel {
		return nil
	}
	ts, _, _ := config.IKEv2Selectors(p)
	return ts
}

// outside is what an internet login sends outside the VPN: the networks
// the user (or the group's "!") excluded.
func outside(p *policy.Profile) []netip.Prefix {
	if p == nil || !p.Internet || p.FullTunnel {
		return nil
	}
	return policy.Subtract([]netip.Prefix{netip.MustParsePrefix("0.0.0.0/0")}, p.Allow)
}

// uuidFrom returns a deterministic UUID for stable profile identifiers.
func uuidFrom(parts ...string) string {
	h := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	h[6] = (h[6] & 0x0f) | 0x50
	h[8] = (h[8] & 0x3f) | 0x80
	return fmt.Sprintf("%X-%X-%X-%X-%X", h[0:4], h[4:6], h[6:8], h[8:10], h[10:16])
}

// ProfileName is how a connection is shown on the device: the server's
// domain and the group, so it is clear what the profile connects to.
func ProfileName(host, login string) string {
	if _, g := policy.SplitLogin(login); g != "" {
		return host + " (" + g + ")"
	}
	return host
}

// FileBase is the download file name without extension: domain and group.
func FileBase(host, login string) string {
	name := host
	if _, g := policy.SplitLogin(login); g != "" {
		name += "-" + g
	}
	return safeName(name, ".")
}

// ConnName is an identifier for config sections (no dots): domain-group.
func ConnName(host, login string) string {
	return safeName(strings.ReplaceAll(FileBase(host, login), ".", "-"), "")
}

func safeName(s, extra string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '-' || r == '_' || strings.ContainsRune(extra, r) {
			return r
		}
		return '-'
	}, s)
}

func xmlEscape(s string) string {
	r := strings.NewReplacer("&", "&amp;", "<", "&lt;", ">", "&gt;", `"`, "&quot;", "'", "&apos;")
	return r.Replace(s)
}

// MobileConfig renders an Apple configuration profile for IKEv2/EAP.
// The password is not embedded; the device asks for it.
func MobileConfig(host, remoteID, login string, p *policy.Profile) []byte {
	id := uuidFrom("mobileconfig", host, login)
	vpnID := uuidFrom("mobileconfig-vpn", host, login)
	name := ProfileName(host, login)
	sa := `<dict>
					<key>EncryptionAlgorithm</key><string>AES-256-GCM</string>
					<key>IntegrityAlgorithm</key><string>SHA2-384</string>
					<key>DiffieHellmanGroup</key><integer>20</integer>
					<key>LifeTimeInMinutes</key><integer>1440</integer>
				</dict>`
	// IncludeAllNetworks sends everything into the tunnel, excluded
	// networks too: only for a full tunnel (an excluded network with its
	// own DNS is never one). Otherwise the device routes the server's
	// traffic selectors.
	includeAll := "<false/>"
	if p != nil && p.FullTunnel && !p.OwnDNS {
		includeAll = "<true/>"
	}
	return []byte(fmt.Sprintf(`<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
	<key>PayloadDisplayName</key><string>%[1]s</string>
	<key>PayloadIdentifier</key><string>vpngw.%[2]s</string>
	<key>PayloadUUID</key><string>%[2]s</string>
	<key>PayloadType</key><string>Configuration</string>
	<key>PayloadVersion</key><integer>1</integer>
	<key>PayloadDescription</key><string>IKEv2 VPN for %[4]s. You will be asked for your VPN password.</string>
	<key>PayloadContent</key>
	<array>
		<dict>
			<key>PayloadType</key><string>com.apple.vpn.managed</string>
			<key>PayloadIdentifier</key><string>vpngw.%[2]s.vpn</string>
			<key>PayloadUUID</key><string>%[3]s</string>
			<key>PayloadVersion</key><integer>1</integer>
			<key>PayloadDisplayName</key><string>%[1]s</string>
			<key>UserDefinedName</key><string>%[1]s</string>
			<key>VPNType</key><string>IKEv2</string>
			<key>IKEv2</key>
			<dict>
				<key>RemoteAddress</key><string>%[5]s</string>
				<key>RemoteIdentifier</key><string>%[9]s</string>
				<key>LocalIdentifier</key><string>%[4]s</string>
				<key>AuthenticationMethod</key><string>None</string>
				<key>ExtendedAuthEnabled</key><integer>1</integer>
				<key>AuthName</key><string>%[4]s</string>
				<key>EnablePFS</key><integer>1</integer>
				<key>DeadPeerDetectionRate</key><string>Medium</string>
				<key>DisableMOBIKE</key><integer>0</integer>
				<key>DisableRedirect</key><integer>1</integer>
				<key>UseConfigurationAttributeInternalIPSubnet</key><integer>0</integer>
				<key>IncludeAllNetworks</key>%[7]s
				<key>IKESecurityAssociationParameters</key>
				%[6]s
				<key>ChildSecurityAssociationParameters</key>
				%[6]s
			</dict>
			<key>IPv4</key>
			<dict><key>OverridePrimary</key><integer>%[8]d</integer></dict>%[10]s
		</dict>
	</array>
</dict>
</plist>
`, xmlEscape(name), id, vpnID, xmlEscape(login), xmlEscape(host), sa, includeAll, boolInt(p != nil && p.FullTunnel), xmlEscape(remoteID), appleDNS(p)))
}

// appleDNS sends names to the gateway's DNS server: with a split tunnel
// Apple devices use VPN resolvers only for match domains. An internet
// login less some networks matches every name (the empty domain); the
// match domains of another VPN, more specific, still go to its resolvers.
func appleDNS(p *policy.Profile) string {
	if p == nil || len(p.DNS) == 0 || p.FullTunnel {
		return ""
	}
	var match []string
	switch {
	case p.Internet:
		match = []string{""}
	case len(p.Domains) > 0:
		for _, d := range p.Domains {
			if !strings.HasPrefix(d, "!") { // excluded names are answered normally
				match = append(match, d)
			}
		}
	}
	if len(match) == 0 {
		return ""
	}
	var b strings.Builder
	b.WriteString("\n\t\t\t<key>DNS</key>\n\t\t\t<dict>\n\t\t\t\t<key>ServerAddresses</key><array>")
	for _, a := range p.DNS {
		fmt.Fprintf(&b, "<string>%s</string>", a)
	}
	b.WriteString("</array>\n\t\t\t\t<key>SupplementalMatchDomains</key><array>")
	for _, d := range match {
		fmt.Fprintf(&b, "<string>%s</string>", xmlEscape(d))
	}
	b.WriteString("</array>\n\t\t\t\t<key>SupplementalMatchDomainsNoSearch</key><integer>1</integer>\n\t\t\t</dict>")
	return b.String()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// SSwan renders a profile for the strongSwan Android app.
func SSwan(host, remoteID, login string, p *policy.Profile) []byte {
	prof := map[string]any{
		"uuid":         strings.ToLower(uuidFrom("sswan", host, login)),
		"name":         ProfileName(host, login),
		"type":         "ikev2-eap",
		"remote":       map[string]any{"addr": host, "id": remoteID},
		"local":        map[string]any{"eap_id": login},
		"ike-proposal": "aes256gcm16-prfsha384-ecp384",
		"esp-proposal": "aes256gcm16-ecp384",
	}
	// An internet login less some networks takes the server's selectors
	// and excludes those networks explicitly; a split tunnel routes the
	// selectors.
	if ex := outside(p); len(ex) > 0 {
		prof["split-tunneling"] = map[string]any{"excluded": prefixJoin(ex), "block-ipv6": true}
	} else if ts := selectors(p); len(ts) > 0 {
		prof["split-tunneling"] = map[string]any{"subnets": prefixJoin(ts), "block-ipv6": true}
	}
	b, _ := json.MarshalIndent(prof, "", "  ")
	return b
}

func prefixJoin(ps []netip.Prefix) string {
	s := make([]string, len(ps))
	for i, p := range ps {
		s[i] = p.String()
	}
	return strings.Join(s, " ")
}

// WindowsSetup wraps WindowsScript into a .cmd file that runs on a double
// click: PowerShell's execution policy blocks downloaded .ps1 scripts, but
// not a script passed to it with -ExecutionPolicy Bypass. The first line
// feeds the rest of the file to PowerShell; cmd never reads further.
func WindowsSetup(host, login string, p *policy.Profile) []byte {
	head := "@powershell -NoProfile -ExecutionPolicy Bypass -Command \"iex ((Get-Content -LiteralPath '%~f0' | Select-Object -Skip 1) -join [Environment]::NewLine)\" & pause & exit /b\r\n"
	return append([]byte(head), WindowsScript(host, login, p)...)
}

// IPsecCommand is the PowerShell command that switches a Windows IKEv2
// connection to the algorithms the server accepts (Windows' defaults use
// DH group 2, which it refuses).
func IPsecCommand(name string) string {
	return fmt.Sprintf("Set-VpnConnectionIPsecConfiguration -ConnectionName '%s' -AuthenticationTransformConstants GCMAES256 -CipherTransformConstants GCMAES256 -EncryptionMethod GCMAES256 -IntegrityCheckMethod SHA384 -DHGroup ECP384 -PfsGroup ECP384 -Force", psQuote(name))
}

// WindowsScript renders a PowerShell script that creates the IKEv2
// connection with strong parameters and the routes of the profile.
func WindowsScript(host, login string, p *policy.Profile) []byte {
	name := ProfileName(host, login)
	var b strings.Builder
	b.WriteString("# vpngw: IKEv2 connection setup for Windows 10/11\r\n")
	b.WriteString("$ErrorActionPreference = 'Stop'\r\n")
	fmt.Fprintf(&b, "$Name = '%s'\r\n", psQuote(name))
	fmt.Fprintf(&b, "$Server = '%s'\r\n", psQuote(host))
	fmt.Fprintf(&b, "$Login = '%s'\r\n", psQuote(login))
	full := p != nil && p.FullTunnel
	b.WriteString("Get-VpnConnection -Name $Name -ErrorAction SilentlyContinue | ForEach-Object { rasdial $Name /disconnect | Out-Null; Remove-VpnConnection -Name $Name -Force }\r\n")
	b.WriteString("$eap = New-EapConfiguration\r\n")
	fmt.Fprintf(&b, "Add-VpnConnection -Name $Name -ServerAddress $Server -TunnelType Ikev2 -AuthenticationMethod Eap -EapConfigXmlStream $eap.EapConfigXmlStream -EncryptionLevel Required -SplitTunneling:$%t -RememberCredential:$true -Force\r\n", !full)
	b.WriteString(IPsecCommand(name) + "\r\n")
	for _, r := range selectors(p) {
		fmt.Fprintf(&b, "Add-VpnConnectionRoute -ConnectionName $Name -DestinationPrefix '%s'\r\n", r)
	}
	if len(outside(p)) > 0 && len(p.DNS) > 0 && !p.OwnDNS {
		// Internet less some networks is a split tunnel to Windows, which
		// then prefers the resolvers of the interface with the lowest
		// metric: the VPN's first. Not when an excluded network has its
		// own DNS (another VPN's adapter resolvers).
		b.WriteString("$pbk = Join-Path $env:APPDATA 'Microsoft\\Network\\Connections\\Pbk\\rasphone.pbk'\r\n")
		b.WriteString("if (Test-Path -LiteralPath $pbk) {\r\n")
		b.WriteString("  $in = $false\r\n")
		b.WriteString("  $lines = Get-Content -LiteralPath $pbk | ForEach-Object { if ($_ -match '^\\[(.*)\\]$') { $in = ($Matches[1] -eq $Name) }; if ($in -and $_ -match '^IpInterfaceMetric=') { 'IpInterfaceMetric=1' } else { $_ } }\r\n")
		b.WriteString("  Set-Content -LiteralPath $pbk -Value $lines\r\n")
		b.WriteString("}\r\n")
	}
	b.WriteString("Write-Host \"Connection '$Name' created. Connect with user name '$Login' and your VPN password.\"\r\n")
	b.WriteString("Write-Host \"Re-run this script when the portal says your routes changed.\"\r\n")
	return []byte(b.String())
}

func psQuote(s string) string { return strings.ReplaceAll(s, "'", "''") }

// LinuxSwanctl renders a swanctl.conf snippet for Linux clients.
func LinuxSwanctl(host, remoteID, login string) []byte {
	conn := ConnName(host, login)
	return []byte(fmt.Sprintf(`# /etc/swanctl/conf.d/%[4]s.conf — connection to %[1]s
# The server certificate is checked against the system CAs; copy the root CA
# into /etc/swanctl/x509ca/ (e.g. /etc/ssl/certs/ISRG_Root_X1.pem), then run:
#   swanctl --load-all && swanctl --initiate --ike %[4]s --child vpn
connections {
  %[4]s {
    version = 2
    remote_addrs = %[1]s
    vips = 0.0.0.0
    proposals = aes256gcm16-prfsha384-ecp384
    local {
      auth = eap-mschapv2
      eap_id = %[2]s
    }
    remote {
      auth = pubkey
      id = %[3]s
    }
    children {
      vpn {
        remote_ts = 0.0.0.0/0
        esp_proposals = aes256gcm16-ecp384
      }
    }
  }
}
secrets {
  eap-%[4]s {
    id = %[2]s
    secret = "<your VPN password>"
  }
}
`, host, login, remoteID, conn))
}

package portal

import (
	"net/netip"
	"strings"
	"testing"

	"vpngw/internal/policy"
)

func TestNamesCarryTheDomain(t *testing.T) {
	host := "vpn.example.com"
	if got := ProfileName(host, "alice@vpn-dc1"); got != "vpn.example.com (vpn-dc1)" {
		t.Errorf("ProfileName = %q", got)
	}
	if got := ProfileName(host, "alice"); got != host {
		t.Errorf("ProfileName without group = %q", got)
	}
	if got := FileBase(host, "alice@vpn-dc1"); got != "vpn.example.com-vpn-dc1" {
		t.Errorf("FileBase = %q", got)
	}
	if got := ConnName(host, "alice@vpn dc1"); got != "vpn-example-com-vpn-dc1" {
		t.Errorf("ConnName = %q", got)
	}
	for name, body := range map[string]string{
		"ps1":          string(WindowsScript(host, "alice@vpn-dc1", nil)),
		"mobileconfig": string(MobileConfig(host, "example.com", "alice@vpn-dc1", nil)),
		"sswan":        string(SSwan(host, "example.com", "alice@vpn-dc1", nil)),
	} {
		if !strings.Contains(body, "vpn.example.com (vpn-dc1)") {
			t.Errorf("%s profile lacks the connection name with the domain", name)
		}
	}
	if sw := string(LinuxSwanctl(host, "example.com", "alice@vpn-dc1")); !strings.Contains(sw, "  vpn-example-com-vpn-dc1 {") || !strings.Contains(sw, "eap-vpn-example-com-vpn-dc1 {") {
		t.Errorf("swanctl connection name:\n%s", sw)
	}
}

func TestWindowsSetupRunsOnDoubleClick(t *testing.T) {
	body := string(WindowsSetup("vpn.example.com", "alice@vpn-dc1", nil))
	first, rest, _ := strings.Cut(body, "\r\n")
	if !strings.HasPrefix(first, "@powershell ") || !strings.Contains(first, "-ExecutionPolicy Bypass") || !strings.Contains(first, "-Skip 1") ||
		!strings.HasSuffix(first, "& exit /b") {
		t.Fatalf("launcher line: %q", first)
	}
	if !strings.Contains(rest, "Add-VpnConnection") || !strings.Contains(rest, "-DHGroup ECP384") || strings.Contains(rest, "\n@") {
		t.Fatalf("script body:\n%s", rest)
	}
	if strings.Contains(body, "\n") && strings.Count(body, "\r\n") != strings.Count(body, "\n") {
		t.Fatal("cmd files need CRLF line endings")
	}
}

func TestProfilesOfInternetLessANetwork(t *testing.T) {
	internet := func() *policy.Profile {
		p, err := policy.Build("vpn-internet", []policy.GroupRoutes{{Routes: []string{"0.0.0.0/0"}}}, []netip.Addr{netip.MustParseAddr("10.240.0.1")}, "")
		if err != nil {
			t.Fatal(err)
		}
		return p
	}
	p, _ := internet().WithRules(policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet", Entries: []string{"!192.168.1.0/24"}}}})
	if !p.Internet || p.FullTunnel {
		t.Fatalf("profile %+v", p)
	}
	mc := string(MobileConfig("vpn.example.com", "example.com", "alice@vpn-internet", p))
	if !strings.Contains(mc, "<key>IncludeAllNetworks</key><false/>") || !strings.Contains(mc, "<key>OverridePrimary</key><integer>0</integer>") ||
		!strings.Contains(mc, "<key>SupplementalMatchDomains</key><array><string></string></array>") {
		t.Fatalf("mobileconfig:\n%s", mc)
	}
	sw := string(SSwan("vpn.example.com", "example.com", "alice@vpn-internet", p))
	if !strings.Contains(sw, `"excluded": "`) || !strings.Contains(sw, "192.168.1.0/24") || strings.Contains(sw, `"subnets"`) {
		t.Fatalf("sswan:\n%s", sw)
	}
	ps := string(WindowsScript("vpn.example.com", "alice@vpn-internet", p))
	if !strings.Contains(ps, "-SplitTunneling:$true") || !strings.Contains(ps, "'1.0.0.0/8'") || strings.Contains(ps, "'192.168.1.0/24'") ||
		strings.Contains(ps, "'0.0.0.0/5'") || !strings.Contains(ps, "IpInterfaceMetric=1") {
		t.Fatalf("windows:\n%s", ps)
	}
	// Its own DNS: the other VPN's resolvers stay first on Windows.
	own, _ := internet().WithRules(policy.Rules{Logins: []policy.LoginRules{{Group: "vpn-internet", Entries: []string{"!10.8.0.0/16"}, OwnDNS: true}}})
	if !own.OwnDNS || strings.Contains(string(WindowsScript("vpn.example.com", "alice@vpn-internet", own)), "IpInterfaceMetric") {
		t.Fatalf("own DNS: %+v", own)
	}
	// A full tunnel stays one.
	base := internet()
	mc = string(MobileConfig("vpn.example.com", "example.com", "alice@vpn-internet", base))
	if !strings.Contains(mc, "<key>IncludeAllNetworks</key><true/>") || strings.Contains(string(SSwan("h", "h", "alice@vpn-internet", base)), "split-tunneling") {
		t.Fatalf("full tunnel:\n%s", mc)
	}
}

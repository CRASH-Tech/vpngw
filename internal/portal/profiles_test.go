package portal

import (
	"strings"
	"testing"
)

func TestNamesCarryTheDomain(t *testing.T) {
	host := "vpn-test.rhost.io"
	if got := ProfileName(host, "alice@vpn-lat"); got != "vpn-test.rhost.io (vpn-lat)" {
		t.Errorf("ProfileName = %q", got)
	}
	if got := ProfileName(host, "alice"); got != host {
		t.Errorf("ProfileName without group = %q", got)
	}
	if got := FileBase(host, "alice@vpn-lat"); got != "vpn-test.rhost.io-vpn-lat" {
		t.Errorf("FileBase = %q", got)
	}
	if got := ConnName(host, "alice@vpn lat"); got != "vpn-test-rhost-io-vpn-lat" {
		t.Errorf("ConnName = %q", got)
	}
	for name, body := range map[string]string{
		"ps1":          string(WindowsScript(host, "alice@vpn-lat", nil)),
		"mobileconfig": string(MobileConfig(host, "rhost.io", "alice@vpn-lat", nil)),
		"sswan":        string(SSwan(host, "rhost.io", "alice@vpn-lat", nil)),
	} {
		if !strings.Contains(body, "vpn-test.rhost.io (vpn-lat)") {
			t.Errorf("%s profile lacks the connection name with the domain", name)
		}
	}
	if sw := string(LinuxSwanctl(host, "rhost.io", "alice@vpn-lat")); !strings.Contains(sw, "  vpn-test-rhost-io-vpn-lat {") || !strings.Contains(sw, "eap-vpn-test-rhost-io-vpn-lat {") {
		t.Errorf("swanctl connection name:\n%s", sw)
	}
}

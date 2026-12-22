package config

import (
	"strings"
	"testing"
)

func TestParseExports(t *testing.T) {
	es, err := ParseExports("10.4.0.0/16 backup, 10.221.0.0/24 transit via vpn-test3,vpn-test4, 10.222.0.1/24 transit via vpn-test3 vpn-test4\n0.0.0.0/0")
	if err != nil {
		t.Fatal(err)
	}
	if got := FormatExports(es); got != "10.4.0.0/16 backup, 10.221.0.0/24 transit via vpn-test3,vpn-test4, 10.222.0.0/24 transit via vpn-test3,vpn-test4, 0.0.0.0/0" {
		t.Fatalf("format: %s", got)
	}
	if !es[0].Backup || es[0].Transit || !es[1].Transit || es[1].Backup || len(es[1].Via) != 2 || es[3].Prefix.Bits() != 0 {
		t.Fatalf("parsed %+v", es)
	}
	// A mark after via ends it; a plain list is still a list.
	if es, err := ParseExports("10.1.0.0/16 transit via a backup 10.2.0.0/16"); err != nil || !es[0].Backup || len(es[0].Via) != 1 || len(es) != 2 {
		t.Fatalf("via then backup: %+v %v", es, err)
	}
	if es, err := ParseExports("10.1.0.0/16 transit, 10.2.0.0/16"); err != nil || !es[0].Transit || len(es[0].Via) != 0 {
		t.Fatalf("transit without via: %+v %v", es, err)
	}
	for in, want := range map[string]string{
		"backup":                             "a network first",
		"10.1.0.0/16 spare":                  `unknown mark "spare"`,
		"10.1.0.0/16 via a":                  "write transit via",
		"10.1.0.0/16 transit via":            "via without nodes",
		"10.1.0.0/16 transit via, 0.0.0.0/0": "via without nodes",
		"0.0.0.0/0 backup":                   "takes no marks",
		"10.1.0.0/16, 10.1.0.0/16":           "listed twice",
		"10.1.0.0/33":                        "IPv4 CIDR",
		"10.1.0.0/16 transit via a, 10.2.0.0/16 transit via b": "the same via",
		"10.1.0.0/16 transit via a, 10.2.0.0/16 transit":       "the same via",
	} {
		if _, err := ParseExports(in); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%q: %v, want %q", in, err, want)
		}
	}
	cfg := NewFromMap(map[string]string{"TUNNEL_EXPORTS": "10.1.0.0/16, 10.221.0.0/24 transit via lat,nl"})
	if ts := cfg.TransitSources(); len(ts) != 1 || ts[0].String() != "10.221.0.0/24" || cfg.TransitGateway() != "lat,nl" || cfg.TransitDomainsGateway() != "lat,nl" {
		t.Fatalf("transit %v %q", ts, cfg.TransitGateway())
	}
}

package openvpn

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"vpngw/internal/config"
	"vpngw/internal/pki"
	"vpngw/internal/secret"
	"vpngw/internal/store"
	"vpngw/internal/supervisor"
)

type testCert struct {
	cert *x509.Certificate
	key  *ecdsa.PrivateKey
	pem  []byte
}

func issue(t *testing.T, cn string, ca bool, parent *testCert, dns ...string) *testCert {
	t.Helper()
	return issueUntil(t, cn, ca, parent, time.Now().Add(time.Hour), dns...)
}

func issueUntil(t *testing.T, cn string, ca bool, parent *testCert, until time.Time, dns ...string) *testCert {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(time.Now().UnixNano()), Subject: pkix.Name{CommonName: cn},
		NotBefore: time.Now().Add(-time.Hour), NotAfter: until, DNSNames: dns,
		IsCA: ca, BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	signer, signKey := tpl, key
	if parent != nil {
		signer, signKey = parent.cert, parent.key
	}
	der, err := x509.CreateCertificate(rand.Reader, tpl, signer, &key.PublicKey, signKey)
	if err != nil {
		t.Fatal(err)
	}
	c, _ := x509.ParseCertificate(der)
	return &testCert{cert: c, key: key, pem: pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})}
}

func TestPublicTrust(t *testing.T) {
	root := issue(t, "Test Root", true, nil)
	other := issue(t, "Other Root", true, nil)
	inter := issue(t, "Test Intermediate", true, root)
	leaf := issue(t, "vpn.example.com", false, inter, "vpn.example.com")
	bundle := filepath.Join(t.TempDir(), "bundle.crt")
	_ = os.WriteFile(bundle, append(append([]byte{}, other.pem...), root.pem...), 0o644)

	chain := append(append([]byte{}, leaf.pem...), inter.pem...)
	got, cn, err := publicTrust(chain, bundle)
	if err != nil || cn != "vpn.example.com" || !bytes.Equal(got, root.pem) {
		t.Fatalf("root from the bundle: %v %q", err, cn)
	}
	// A chain ending in a self-signed root needs no bundle.
	if got, _, err := publicTrust(append(chain, root.pem...), "/nonexistent"); err != nil || !bytes.Equal(got, root.pem) {
		t.Fatalf("root in the chain: %v", err)
	}
	if _, _, err := publicTrust(chain, filepath.Join(t.TempDir(), "none")); err == nil {
		t.Fatal("unknown root must fail")
	}
	_ = os.WriteFile(bundle, other.pem, 0o644)
	if _, _, err := publicTrust(chain, bundle); err == nil {
		t.Fatal("root missing from the bundle must fail")
	}
	noCN := issue(t, "", false, inter, "vpn.example.com")
	_ = os.WriteFile(bundle, root.pem, 0o644)
	if _, _, err := publicTrust(append(append([]byte{}, noCN.pem...), inter.pem...), bundle); err == nil {
		t.Fatal("a certificate without CN cannot be pinned by name")
	}
}

// The internal server certificate is renewed while OpenVPN runs once it has
// less than 30 days left, and kept otherwise.
func TestKeepCert(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, _ := secret.NewBox(secret.RandomBytes(32))
	ca, err := pki.LoadOrCreate(st, box)
	if err != nil {
		t.Fatal(err)
	}
	b := &Backend{CA: ca, Cfg: config.NewFromMap(map[string]string{"VPN_HOSTNAME": "vpn.example.com"}), Dir: t.TempDir()}
	crt := filepath.Join(b.Dir, "server.crt")
	if renewed, err := b.ensureInternalCert(); err != nil || !renewed {
		t.Fatalf("first certificate: %v %v", renewed, err)
	}
	if renewed, _ := b.ensureInternalCert(); renewed {
		t.Fatal("a valid certificate was renewed")
	}
	short, key, _ := ca.IssueServer("vpn.example.com", 10*24*time.Hour)
	_ = os.WriteFile(crt, short, 0o644)
	_ = os.WriteFile(filepath.Join(b.Dir, "server.key"), key, 0o600)
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	go b.keepCert(ctx, 10*time.Millisecond)
	deadline := time.Now().Add(3 * time.Second)
	for time.Now().Before(deadline) {
		if data, _ := os.ReadFile(crt); !bytes.Equal(data, short) && fileValid(crt, certRenewBefore) {
			return
		}
		time.Sleep(20 * time.Millisecond)
	}
	t.Fatal("a certificate with 10 days left was not renewed")
}

type fakeCert struct{ chain []byte }

func (f *fakeCert) RuntimeCert() string { return "/run/server.crt" }
func (f *fakeCert) RuntimeKey() string  { return "/run/server.key" }
func (f *fakeCert) ChainPEM() []byte    { return f.chain }
func (f *fakeCert) IsSelfSigned() bool  { return false }

// OpenVPN must follow the certificate new profiles are made for: when the
// portal's one expires, that is the internal CA's.
func TestTrustFollowsExpiry(t *testing.T) {
	st, err := store.Open(filepath.Join(t.TempDir(), "t.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	box, _ := secret.NewBox(secret.RandomBytes(32))
	ca, err := pki.LoadOrCreate(st, box)
	if err != nil {
		t.Fatal(err)
	}
	root := issue(t, "Test Root", true, nil)
	chain := func(leaf *testCert) []byte { return append(append([]byte{}, leaf.pem...), root.pem...) }
	cert := &fakeCert{chain: chain(issue(t, "vpn.example.com", false, root))}
	b := &Backend{CA: ca, Cert: cert, Cfg: config.NewFromMap(map[string]string{"VPN_HOSTNAME": "vpn.example.com"}), Dir: t.TempDir(), Proc: &supervisor.Process{}}
	if tr := b.trust(); !tr.Public {
		t.Fatalf("a valid certificate is not used: %s", tr.Note)
	}
	if b.trustChanged() {
		t.Fatal("changed before the first start")
	}
	b.used = b.trust().id()
	// A renewed one of the same name and root changes nothing for clients.
	cert.chain = chain(issue(t, "vpn.example.com", false, root))
	if b.trustChanged() {
		t.Fatal("a renewed certificate counts as another CA")
	}
	cert.chain = chain(issueUntil(t, "vpn.example.com", false, root, time.Now().Add(-time.Minute)))
	if b.trust().Public || !b.trustChanged() {
		t.Fatal("an expired certificate is still used")
	}
}

package openvpn

// Reauthenticated is reauthenticated for the tests in openvpn_test
// (testutil imports the backends' core).
func (b *Backend) Reauthenticated(env map[string]string, from, login string) bool {
	return b.reauthenticated(&event{env: env}, &client{trusted: from}, login)
}

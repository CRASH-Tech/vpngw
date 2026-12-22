package core

import (
	"crypto/rand"
	"encoding/base64"
	"sync"
)

// kvMetricsToken keeps the generated metrics token, encrypted.
const kvMetricsToken = "metrics_token"

var metricsTokenMu sync.Mutex

// MetricsToken is the token /metrics wants (?token=): METRICS_TOKEN (or
// METRICS_TOKEN_FILE) when set, else one generated once and kept in the
// database, encrypted.
func (c *Core) MetricsToken() (string, error) {
	if t := c.Cfg.Str("METRICS_TOKEN"); t != "" {
		return t, nil
	}
	metricsTokenMu.Lock()
	defer metricsTokenMu.Unlock()
	if enc, err := c.Store.GetKV(kvMetricsToken); err == nil {
		raw, err := c.Box.Open(enc, kvMetricsToken)
		if err != nil {
			return "", err
		}
		return string(raw), nil
	}
	var b [24]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	t := base64.RawURLEncoding.EncodeToString(b[:])
	if err := c.Store.PutKV(kvMetricsToken, c.Box.Seal([]byte(t), kvMetricsToken)); err != nil {
		return "", err
	}
	return t, nil
}

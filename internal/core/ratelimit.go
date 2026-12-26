package core

import (
	"slices"
	"sync"
	"time"
)

// Limiter blocks keys (logins, IPs) after too many failures in a window.
// It remembers which logins failed from which addresses, so a block can be
// shown where it hurts: at the user, with the addresses that caused it.
type Limiter struct {
	mu       sync.Mutex
	limit    int
	window   time.Duration
	block    time.Duration
	failures map[string]*tries
	blocked  map[string]Block
}

type tries struct {
	at     []time.Time
	logins []string
	addrs  []string
}

// Block is an active block of a key.
type Block struct {
	Since    time.Time
	Until    time.Time
	Failures int      // in the window that ended in the block
	Logins   []string // that failed under the key, the last few
	Addrs    []string // the addresses they failed from, the last few
}

// remembered is how many logins and addresses a key keeps.
const remembered = 8

// NewLimiter creates a limiter: limit failures within window block a key
// for block.
func NewLimiter(limit int, window, block time.Duration) *Limiter {
	return &Limiter{limit: limit, window: window, block: block, failures: map[string]*tries{}, blocked: map[string]Block{}}
}

// Blocked reports whether key is blocked and until when.
func (l *Limiter) Blocked(key string) (bool, time.Time) {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.blocked[key]
	if !ok {
		return false, time.Time{}
	}
	if time.Now().After(b.Until) {
		delete(l.blocked, key)
		return false, time.Time{}
	}
	return true, b.Until
}

// remember adds v to the end of list, once, keeping the last few.
func remember(list []string, v string) []string {
	if v == "" {
		return list
	}
	list = slices.DeleteFunc(list, func(x string) bool { return x == v })
	list = append(list, v)
	if len(list) > remembered {
		list = list[len(list)-remembered:]
	}
	return list
}

// Fail records a failure of login from addr under key (either may be
// empty); it returns true when the key just got blocked.
func (l *Limiter) Fail(key, login, addr string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	t := l.failures[key]
	if t == nil {
		t = &tries{}
		l.failures[key] = t
	}
	t.at = slices.DeleteFunc(t.at, func(x time.Time) bool { return !x.After(cutoff) })
	t.at = append(t.at, now)
	t.logins = remember(t.logins, login)
	t.addrs = remember(t.addrs, addr)
	if len(t.at) >= l.limit {
		l.blocked[key] = Block{Since: now, Until: now.Add(l.block), Failures: len(t.at), Logins: t.logins, Addrs: t.addrs}
		delete(l.failures, key)
		return true
	}
	return false
}

// Success clears failures of key.
func (l *Limiter) Success(key string) {
	l.mu.Lock()
	delete(l.failures, key)
	l.mu.Unlock()
}

// Unblock removes a block (admin action, a new password); it reports
// whether key was blocked.
func (l *Limiter) Unblock(key string) bool {
	l.mu.Lock()
	defer l.mu.Unlock()
	b, ok := l.blocked[key]
	delete(l.blocked, key)
	delete(l.failures, key)
	return ok && time.Now().Before(b.Until)
}

// BlockedKeys lists active blocks.
func (l *Limiter) BlockedKeys() map[string]Block {
	l.mu.Lock()
	defer l.mu.Unlock()
	out := map[string]Block{}
	now := time.Now()
	for k, v := range l.blocked {
		if now.Before(v.Until) {
			out[k] = v
		}
	}
	return out
}

// GC drops stale entries.
func (l *Limiter) GC() {
	l.mu.Lock()
	defer l.mu.Unlock()
	now := time.Now()
	cutoff := now.Add(-l.window)
	for k, t := range l.failures {
		if len(t.at) == 0 || t.at[len(t.at)-1].Before(cutoff) {
			delete(l.failures, k)
		}
	}
	for k, v := range l.blocked {
		if now.After(v.Until) {
			delete(l.blocked, k)
		}
	}
}

package main

import (
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Limits for everything a stranger can trigger before logging in. The gate may face
// the internet, and every login or SSH request makes a phone ask its owner: so
// requests are limited per address and per account, and an account never has more
// than a few requests waiting in its signer app ("push fatigue").
const (
	ipRequests      = 30 // POSTs that start a login or SSH request, per address ...
	ipWindow        = 10 * time.Minute
	userPushes      = 6 // signer requests per account ...
	userPushWindow  = 10 * time.Minute
	userPending     = 2 // signer requests of one account waiting at the same time
	relayConnsPerIP = 16
	relayConnsAll   = 512
	relayAuthWithin = time.Minute // a relay connection must authenticate by then
)

// limiter counts events per key in a sliding window.
type limiter struct {
	mu   sync.Mutex
	hits map[string][]time.Time
}

func newLimiter() *limiter { return &limiter{hits: map[string][]time.Time{}} }

// allow records an event for key and says whether it stays within n per window.
func (l *limiter) allow(key string, n int, window time.Duration) bool {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	kept := l.hits[key][:0]
	for _, t := range l.hits[key] {
		if now.Sub(t) < window {
			kept = append(kept, t)
		}
	}
	if len(kept) >= n {
		l.hits[key] = kept
		return false
	}
	l.hits[key] = append(kept, now)
	return true
}

// prune forgets keys without recent events.
func (l *limiter) prune(window time.Duration) {
	now := time.Now()
	l.mu.Lock()
	defer l.mu.Unlock()
	for k, v := range l.hits {
		if len(v) == 0 || now.Sub(v[len(v)-1]) >= window {
			delete(l.hits, k)
		}
	}
}

// pushGuard limits signer requests per account.
type pushGuard struct {
	lim     *limiter
	mu      sync.Mutex
	pending map[string]int
}

func newPushGuard() *pushGuard { return &pushGuard{lim: newLimiter(), pending: map[string]int{}} }

// start reserves a signer request for the account; call the returned done when
// the request is answered or timed out. It returns "" or the reason it refuses.
func (p *pushGuard) start(user string) (func(), string) {
	p.mu.Lock()
	if p.pending[user] >= userPending {
		p.mu.Unlock()
		return nil, "A request is already waiting in your signer app. Answer it there, or wait three minutes."
	}
	p.mu.Unlock()
	if !p.lim.allow(user, userPushes, userPushWindow) {
		return nil, "Too many requests for this account. Wait a few minutes."
	}
	p.mu.Lock()
	p.pending[user]++
	p.mu.Unlock()
	var once sync.Once
	return func() {
		once.Do(func() {
			p.mu.Lock()
			if p.pending[user]--; p.pending[user] <= 0 {
				delete(p.pending, user)
			}
			p.mu.Unlock()
		})
	}, ""
}

// limitedPaths start something on a phone or cost the gate work.
var limitedPaths = map[string]bool{
	"/_gate/api/start": true,
	"/_gate/api/nip07": true,
	"/_gate/api/ssh":   true,
}

// securityHeaders apply to every answer of the gate; pages get a strict CSP.
func securityHeaders(w http.ResponseWriter, r *http.Request) {
	h := w.Header()
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Referrer-Policy", "no-referrer")
	if !strings.HasPrefix(r.URL.Path, "/_gate/static/") {
		// Static files (bar.js, bar.css) are loaded into protected apps; everything
		// else belongs to the gate alone and is never framed.
		h.Set("X-Frame-Options", "DENY")
		h.Set("Cross-Origin-Opener-Policy", "same-origin")
		h.Set("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; script-src 'self'; style-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'")
	}
}

// adminReachable says whether the web admin answers a client at ip.
func (c *Config) adminReachable(ip net.IP) bool {
	switch c.AdminAccess {
	case "all":
		return ip != nil
	case "off":
		return false
	}
	if ip == nil {
		return false
	}
	if ip.IsLoopback() || ip.IsPrivate() || cgnat.Contains(ip) {
		return true
	}
	for _, n := range c.adminNets {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// cgnat is 100.64.0.0/10, where Tailscale puts its nodes.
var cgnat = &net.IPNet{IP: net.IPv4(100, 64, 0, 0).To4(), Mask: net.CIDRMask(10, 32)}

var adminAccessModes = []string{"off", "local", "all"}

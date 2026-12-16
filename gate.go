package main

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"log"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
)

type gate struct {
	conf   atomic.Pointer[Config]
	state  *store
	relay  *relay
	signer *signer

	auditMu sync.Mutex
	audits  *os.File

	attemptsMu sync.Mutex
	attempts   map[string]*attempt

	ipLimit *limiter   // login and SSH requests per client address
	push    *pushGuard // signer requests per account
}

func (g *gate) cfg() *Config { return g.conf.Load() }

func serve(cfgPath string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	g, err := newGate(cfg)
	if err != nil {
		return err
	}

	hup := make(chan os.Signal, 1)
	signal.Notify(hup, syscall.SIGHUP)
	go func() {
		for range hup {
			c, err := loadConfig(cfgPath)
			if err != nil {
				log.Printf("reload: %v (keeping the old config)", err)
				continue
			}
			g.conf.Store(c)
			warnIgnoredUsers(c)
			log.Printf("config reloaded: %d users, %d services, %d extra networks", len(c.Users), len(c.Services), len(c.networks))
		}
	}()
	go g.cleanup()

	srv := &http.Server{Addr: cfg.Listen, Handler: g.routes(), ReadHeaderTimeout: 10 * time.Second}
	log.Printf("kinko-gate listening on %s, relay %s, web admin %s", cfg.Listen, strings.Join(cfg.RelayURLs, " "), cfg.AdminAccess)
	warnIgnoredUsers(cfg)
	return srv.ListenAndServe()
}

func newGate(cfg *Config) (*gate, error) {
	st, err := openStore(cfg.StateDir)
	if err != nil {
		return nil, err
	}
	af, err := os.OpenFile(filepath.Join(cfg.StateDir, "audit.log"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	g := &gate{state: st, audits: af, attempts: map[string]*attempt{}, ipLimit: newLimiter(), push: newPushGuard()}
	g.conf.Store(cfg)
	g.relay = newRelay(g)
	g.signer = newSigner(g)
	return g, nil
}

func (g *gate) cleanup() {
	for range time.Tick(time.Minute) {
		g.attemptsMu.Lock()
		for id, a := range g.attempts {
			if time.Since(a.created) > 15*time.Minute {
				delete(g.attempts, id)
			}
		}
		g.attemptsMu.Unlock()
		g.state.mu.Lock()
		g.state.Sessions = g.state.pruned()
		g.state.mu.Unlock()
		g.ipLimit.prune(ipWindow)
		g.push.lim.prune(userPushWindow)
	}
}

// audit appends one line to audit.log and to the journal.
func (g *gate) audit(event, user, pubkey, ip, detail string) {
	rec := map[string]string{"time": time.Now().UTC().Format(time.RFC3339), "event": event, "user": user, "pubkey": pubkey, "ip": ip, "detail": detail}
	b, _ := json.Marshal(rec)
	g.auditMu.Lock()
	g.audits.Write(append(b, '\n'))
	g.auditMu.Unlock()
	log.Printf("audit %s user=%s ip=%s %s", event, user, ip, detail)
}

// remoteIP is the address of the direct peer (nginx).
func remoteIP(r *http.Request) net.IP {
	h, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil {
		h = r.RemoteAddr
	}
	return net.ParseIP(h)
}

func (g *gate) trusted(ip net.IP) bool {
	return ip != nil && (ip.IsLoopback() || g.cfg().trustedProxy(ip))
}

// clientIP walks X-Forwarded-For from the right, skipping trusted proxies.
func (g *gate) clientIP(r *http.Request) string {
	ip := remoteIP(r)
	if !g.trusted(ip) {
		return ip.String()
	}
	hops := strings.Split(r.Header.Get("X-Forwarded-For"), ",")
	for i := len(hops) - 1; i >= 0; i-- {
		h := net.ParseIP(strings.TrimSpace(hops[i]))
		if h == nil {
			break
		}
		ip = h
		if !g.trusted(h) {
			break
		}
	}
	return ip.String()
}

// publicHost is the host name the browser used. A trusted proxy (nginx of a
// protected host) names it with X-Gate-Host.
func (g *gate) publicHost(r *http.Request) string {
	if g.trusted(remoteIP(r)) {
		if h := r.Header.Get("X-Gate-Host"); h != "" {
			return strings.ToLower(h)
		}
	}
	h := r.Host
	if hh, _, err := net.SplitHostPort(h); err == nil {
		h = hh
	}
	return strings.ToLower(h)
}

func (g *gate) secure(r *http.Request) bool {
	return r.TLS != nil || (g.trusted(remoteIP(r)) && r.Header.Get("X-Forwarded-Proto") == "https")
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b)
}

func urlQueryEscape(s string) string { return url.QueryEscape(s) }

func containsFold(s, sub string) bool { return strings.Contains(strings.ToLower(s), sub) }

func absDiff(a, b int64) int64 {
	if a > b {
		return a - b
	}
	return b - a
}

// warnIgnoredUsers: once the web admin saved, users in config.json no longer count.
func warnIgnoredUsers(c *Config) {
	if c.managed && c.fileUsers > 0 {
		log.Printf("warning: the %d user(s) in the config file are ignored: users and groups come from %s (web admin or kinko-gate user)", c.fileUsers, c.accessPath())
	}
}

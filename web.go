package main

import (
	"context"
	"embed"
	"encoding/json"
	"fmt"
	"io/fs"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"rsc.io/qr"
)

//go:embed web
var webFiles embed.FS

// attempt is one login in progress, known only to the browser that started it.
type attempt struct {
	id, host, rd, ip, mode string
	created                time.Time

	mu        sync.Mutex
	status    string // scan, approve, ok, error
	msg       string
	user      *User
	uri       string
	template  *nostr.Event
	token     string
	delivered bool
}

func (a *attempt) set(status, msg string) {
	a.mu.Lock()
	a.status, a.msg = status, msg
	a.mu.Unlock()
}

func (g *gate) routes() http.Handler {
	mux := http.NewServeMux()
	static, _ := fs.Sub(webFiles, "web")
	mux.Handle("GET /_gate/static/", http.StripPrefix("/_gate/static/", http.FileServerFS(static)))
	mux.HandleFunc("GET /_gate/login", func(w http.ResponseWriter, r *http.Request) { g.page(w, "web/login.html") })
	mux.HandleFunc("GET /_gate/auth", g.handleAuth)
	mux.HandleFunc("GET /_gate/logout", g.handleLogout)
	mux.HandleFunc("GET /_gate/relay", g.relay.serve)
	mux.HandleFunc("GET /_gate/api/info", g.handleInfo)
	mux.HandleFunc("POST /_gate/api/renew", g.handleRenew)
	mux.HandleFunc("GET /_gate/admin", g.handleAdminPage)
	mux.HandleFunc("GET /_gate/api/admin", g.handleAdminGet)
	mux.HandleFunc("PUT /_gate/api/admin", g.handleAdminSave)
	mux.HandleFunc("POST /_gate/api/admin/end-sessions", g.handleAdminEndSessions)
	mux.HandleFunc("POST /_gate/api/start", g.handleStart)
	mux.HandleFunc("GET /_gate/api/attempt", g.handleAttempt)
	mux.HandleFunc("POST /_gate/api/nip07", g.handleNip07)
	mux.HandleFunc("GET /_gate/api/qr", g.handleQR)
	mux.HandleFunc("POST /_gate/api/ssh", g.handleSSHStart)
	mux.HandleFunc("GET /_gate/api/ssh", g.handleSSHPoll)

	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		ip := net.ParseIP(g.clientIP(r))
		securityHeaders(w, r)
		if !g.cfg().reachable(ip) {
			http.Error(w, "not allowed from this network", http.StatusForbidden)
			return
		}
		if r.Method == http.MethodPost && limitedPaths[r.URL.Path] && !g.ipLimit.allow(ip.String(), ipRequests, ipWindow) {
			g.audit("rate_limited", "", "", ip.String(), r.URL.Path)
			writeJSON(w, 429, map[string]string{"error": "too many requests from your address; wait a few minutes"})
			return
		}
		mux.ServeHTTP(w, r)
	})
}

// page serves an embedded HTML page in the configured design: the theme is set on
// <html> before anything renders, so the page never flashes in another design.
func (g *gate) page(w http.ResponseWriter, name string) {
	b, _ := webFiles.ReadFile(name)
	b = []byte(strings.Replace(string(b), `<html lang="en">`, `<html lang="en" data-theme="`+g.cfg().Theme+`">`, 1))
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(b)
}

func (g *gate) cookieName(r *http.Request) string {
	if g.secure(r) {
		return "__Host-kinko-gate"
	}
	return "kinko-gate"
}

func (g *gate) setCookie(w http.ResponseWriter, r *http.Request, name, value string, maxAge int) {
	http.SetCookie(w, &http.Cookie{Name: name, Value: value, Path: "/", MaxAge: maxAge, HttpOnly: true, Secure: g.secure(r), SameSite: http.SameSiteLaxMode})
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	w.WriteHeader(code)
	json.NewEncoder(w).Encode(v)
}

// currentSession returns the session of this browser for this host, if valid.
func (g *gate) currentSession(r *http.Request) (*Session, *User) {
	c, err := r.Cookie(g.cookieName(r))
	if err != nil {
		return nil, nil
	}
	s := g.state.session(c.Value)
	if s == nil || s.Host != g.publicHost(r) {
		return nil, nil
	}
	pk, err := nostr.PubKeyFromHex(s.User)
	if err != nil {
		return nil, nil
	}
	u := g.cfg().user(pk)
	if !g.cfg().mayUse(u, s.Host) {
		return nil, nil
	}
	return s, u
}

// handleAuth answers nginx auth_request: 200 with the user, or 401. With
// ?redirect=1 (Caddy forward_auth) it answers 302 to the
// login page instead of 401, back to X-Forwarded-Uri afterwards.
func (g *gate) handleAuth(w http.ResponseWriter, r *http.Request) {
	s, u := g.currentSession(r)
	if u == nil {
		if r.URL.Query().Get("redirect") == "1" {
			rd := "/"
			if g.trusted(remoteIP(r)) {
				rd = safeRedirect(r.Header.Get("X-Forwarded-Uri"))
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, "/_gate/login?rd="+urlQueryEscape(rd), http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusUnauthorized)
		return
	}
	// Pages without bar.js (API calls, reloads) also notice an end in the signer
	// app: a stale session is checked in the background, later requests see the result.
	if s.Follows && time.Now().Unix()-s.Checked >= 120 {
		ip := g.clientIP(r)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), 25*time.Second)
			defer cancel()
			g.checkSession(ctx, s, u, ip, 120)
		}()
	}
	w.Header().Set("X-Gate-User", u.Name)
	w.Header().Set("X-Gate-Roles", strings.Join(u.Roles, ","))
	w.Header().Set("X-Gate-Pubkey", u.pubkey.Hex())
	w.WriteHeader(http.StatusOK)
}

func (g *gate) handleLogout(w http.ResponseWriter, r *http.Request) {
	if c, err := r.Cookie(g.cookieName(r)); err == nil {
		if s := g.state.session(c.Value); s != nil {
			g.audit("logout", g.userName(s.User), s.User, g.clientIP(r), s.Host)
		}
		g.state.dropSession(c.Value)
	}
	g.setCookie(w, r, g.cookieName(r), "", -1)
	to := "/_gate/login"
	if rd := r.URL.Query().Get("rd"); rd != "" {
		to += "?rd=" + urlQueryEscape(safeRedirect(rd))
	}
	http.Redirect(w, r, to, http.StatusSeeOther)
}

func (g *gate) userName(hexpk string) string {
	if pk, err := nostr.PubKeyFromHex(hexpk); err == nil {
		if u := g.cfg().user(pk); u != nil {
			return u.Name
		}
	}
	return ""
}

func (g *gate) handleInfo(w http.ResponseWriter, r *http.Request) {
	cfg := g.cfg()
	host := g.publicHost(r)
	out := map[string]any{"name": cfg.Name, "host": host, "protected": cfg.service(host) != nil, "theme": cfg.Theme}
	if s, u := g.currentSession(r); u != nil {
		out["session"] = g.sessionInfo(s, u, r)
	}
	if c, err := r.Cookie("kinko-gate-hint"); err == nil {
		if pk, err := parsePubkey(c.Value); err == nil {
			if u := cfg.user(pk); u != nil {
				l := g.state.linkByUser(pk)
				out["hint"] = map[string]any{"npub": nip19.EncodeNpub(pk), "name": u.Name, "paired": l != nil, "online": l != nil && g.relay.online(pk)}
			}
		}
	}
	writeJSON(w, 200, out)
}

func (g *gate) sessionInfo(s *Session, u *User, r *http.Request) map[string]any {
	cfg := g.cfg()
	out := map[string]any{"name": u.Name, "roles": u.Roles, "expires": s.Expires, "follows": s.Follows, "now": time.Now().Unix(), "admin": false}
	// Admins see a link to the admin, on the gate's own host (where they log in again
	// if they have no session there yet).
	if cfg.isAdmin(u) && cfg.AdminAccess != "off" && cfg.adminReachable(net.ParseIP(g.clientIP(r))) {
		out["admin"] = true
		if g.publicHost(r) != cfg.AdminHost {
			out["admin_url"] = "https://" + cfg.AdminHost + "/_gate/admin"
		}
	}
	return out
}

// renewApproval asks the signer whether a session still holds. Kinko answers it
// without asking the user: signed (with the current end) while the time chosen
// for this service runs, rejected once it ran out or was ended in the app.
func (g *gate) renewApproval(host, ip string) approval {
	a := g.loginApproval(host, ip)
	a.Action = "renew"
	a.Content = strings.Replace(a.Content, "login from ", "session check from ", 1)
	return a
}

// handleRenew is called by open pages (bar.js) every few minutes. For a session
// whose end comes from the signer app, it asks the signer (at most once a minute
// per session): extended there → longer here, ended there → logged out here.
// No answer (phone offline) changes nothing.
func (g *gate) handleRenew(w http.ResponseWriter, r *http.Request) {
	s, u := g.currentSession(r)
	if u == nil {
		writeJSON(w, 401, map[string]string{"error": "not logged in"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	if !g.checkSession(ctx, s, u, g.clientIP(r), 60) {
		writeJSON(w, 401, map[string]string{"error": "the session was ended in the signer app"})
		return
	}
	writeJSON(w, 200, map[string]any{"session": g.sessionInfo(s, u, r)})
}

// checking holds the sessions whose signer is being asked right now.
var checking sync.Map

// checkSession asks the signer whether a session that follows it still holds,
// unless it was asked less than minAge seconds ago. It returns false when the
// session was ended there (and drops it), and updates s.Expires when the end
// moved. No answer (phone offline) changes nothing.
func (g *gate) checkSession(ctx context.Context, s *Session, u *User, ip string, minAge int64) bool {
	now := time.Now()
	link := g.state.linkByUser(u.pubkey)
	if !s.Follows || link == nil || now.Unix()-s.Checked < minAge {
		return true
	}
	if _, busy := checking.LoadOrStore(s.Hash, true); busy {
		return true
	}
	defer checking.Delete(s.Hash)
	g.state.updateSession(s.Hash, func(x *Session) { x.Checked = now.Unix() })
	ev, err := g.signer.approve(ctx, link, g.renewApproval(s.Host, ip))
	switch {
	case err == errDenied:
		g.state.dropSessionHash(s.Hash)
		g.audit("session_ended", u.Name, u.pubkey.Hex(), ip, s.Host+": ended in the signer app")
		return false
	case err != nil:
	default:
		if end, follows := g.sessionEnd(ev, now); follows && end != s.Expires {
			g.state.updateSession(s.Hash, func(x *Session) { x.Expires = end })
			g.audit("session_renewed", u.Name, u.pubkey.Hex(), ip, fmt.Sprintf("%s: until %s", s.Host, time.Unix(end, 0).UTC().Format(time.RFC3339)))
			s.Expires = end
		}
	}
	return true
}

// sessionEnd: the end the signer app chose (expires tag), else session_hours;
// never beyond session_hours, at least a minute.
func (g *gate) sessionEnd(ev nostr.Event, now time.Time) (int64, bool) {
	limit := now.Add(time.Duration(g.cfg().SessionHours) * time.Hour).Unix()
	e := approvalExpires(ev)
	if e == 0 {
		return limit, false
	}
	return min(max(e, now.Unix()+60), limit), true
}

func safeRedirect(rd string) string {
	if rd == "/_gate/admin" {
		return rd
	}
	if !strings.HasPrefix(rd, "/") || strings.HasPrefix(rd, "//") || strings.HasPrefix(rd, "/\\") || strings.HasPrefix(rd, "/_gate/") {
		return "/"
	}
	return rd
}

func (g *gate) newAttempt(r *http.Request, mode, rd string) (*attempt, error) {
	ip := g.clientIP(r)
	g.attemptsMu.Lock()
	defer g.attemptsMu.Unlock()
	active := 0
	for _, a := range g.attempts {
		a.mu.Lock()
		if a.ip == ip && (a.status == "scan" || a.status == "approve") {
			active++
		}
		a.mu.Unlock()
	}
	if active >= 3 {
		return nil, fmt.Errorf("too many logins in progress from your address")
	}
	a := &attempt{id: randomHex(24), host: g.publicHost(r), rd: safeRedirect(rd), ip: ip, mode: mode, created: time.Now(), status: "approve"}
	g.attempts[a.id] = a
	return a, nil
}

func (g *gate) getAttempt(id string) *attempt {
	g.attemptsMu.Lock()
	defer g.attemptsMu.Unlock()
	return g.attempts[id]
}

func (g *gate) handleStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Mode string `json:"mode"`
		Npub string `json:"npub"`
		Rd   string `json:"rd"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	cfg := g.cfg()
	host := g.publicHost(r)
	if cfg.service(host) == nil {
		writeJSON(w, 400, map[string]string{"error": "this host is not configured in the gate"})
		return
	}
	a, err := g.newAttempt(r, req.Mode, req.Rd)
	if err != nil {
		writeJSON(w, 429, map[string]string{"error": err.Error()})
		return
	}
	out := map[string]any{"attempt": a.id}
	switch req.Mode {
	case "push":
		pk, err := parsePubkey(req.Npub)
		u := cfg.user(pk)
		if err != nil || u == nil {
			g.audit("login_denied", "", req.Npub, a.ip, host+": unknown account")
			a.set("error", "This account is not allowed here.")
			break
		}
		if !cfg.mayUse(u, host) {
			g.audit("login_denied", u.Name, pk.Hex(), a.ip, host+": no role")
			a.set("error", "This account may not use "+host+".")
			break
		}
		link := g.state.linkByUser(pk)
		if link == nil {
			a.set("error", "No signer app is paired for this account yet. Pair one with the QR code.")
			break
		}
		done, why := g.push.start(pk.Hex())
		if why != "" {
			g.audit("login_limited", u.Name, pk.Hex(), a.ip, host+": "+why)
			a.set("error", why)
			break
		}
		a.user = u
		go func() {
			defer done()
			g.runPush(a, link, u)
		}()
	case "pair":
		p, uri := g.signer.startPairing()
		a.uri = uri
		a.status = "scan"
		out["uri"] = uri
		go g.runPair(a, p)
	case "nip07":
		ap := g.loginApproval(host, a.ip)
		tmpl := nostr.Event{Kind: nostr.Kind(cfg.ApprovalKind), CreatedAt: nostr.Now(), Tags: append(nostr.Tags{
			{"action", "login"}, {"target", host}, {"from", a.ip}, {"gate", cfg.Name}, {"challenge", randomHex(16)},
		}, ap.Extra...), Content: ap.Content}
		a.template = &tmpl
		out["template"] = map[string]any{"kind": tmpl.Kind, "created_at": tmpl.CreatedAt, "tags": tmpl.Tags, "content": tmpl.Content}
	default:
		writeJSON(w, 400, map[string]string{"error": "unknown mode"})
		return
	}
	writeJSON(w, 200, out)
}

// loginApproval describes a web login for the signer app: one line that reads well
// in a log ("Grafana – monitor.example.com (monitor01) – from 100.1.2.3") plus tags.
func (g *gate) loginApproval(host, ip string) approval {
	a := approval{Action: "login", Target: host, From: ip}
	parts := []string{}
	if s := g.cfg().service(host); s != nil && s.Name != "" {
		parts = append(parts, s.Name)
		a.Extra = append(a.Extra, nostr.Tag{"service", s.Name})
	}
	h := host
	if s := g.cfg().service(host); s != nil && s.Machine != "" {
		h += " (" + s.Machine + ")"
		a.Extra = append(a.Extra, nostr.Tag{"machine", s.Machine})
	}
	parts = append(parts, h, "login from "+ip)
	a.Content = strings.Join(parts, " – ")
	return a
}

func (g *gate) runPush(a *attempt, link *Link, u *User) {
	ctx, cancel := context.WithTimeout(context.Background(), 170*time.Second)
	defer cancel()
	ev, err := g.signer.approve(ctx, link, g.loginApproval(a.host, a.ip))
	if err != nil {
		g.audit("login_failed", u.Name, u.pubkey.Hex(), a.ip, a.host+": "+err.Error())
		a.set("error", errText(err))
		return
	}
	g.state.touchLink(link)
	g.finishLogin(a, u, ev)
}

func (g *gate) runPair(a *attempt, p *pairing) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()
	link, u, err := g.signer.pair(ctx, p)
	if err != nil {
		g.audit("pair_failed", "", "", a.ip, a.host+": "+err.Error())
		a.set("error", errText(err))
		return
	}
	if !g.cfg().mayUse(u, a.host) {
		g.audit("login_denied", u.Name, u.pubkey.Hex(), a.ip, a.host+": no role")
		a.set("error", "This account may not use "+a.host+".")
		return
	}
	a.mu.Lock()
	a.status, a.user = "approve", u
	a.mu.Unlock()
	// The pairing itself proves nothing about this login: ask for the approval too.
	// The temporary signer handler must keep knowing the client key meanwhile.
	g.state.addLink(link)
	g.audit("paired", u.Name, u.pubkey.Hex(), a.ip, "signer "+link.Signer)
	ev, err := g.signer.approve(ctx, link, g.loginApproval(a.host, a.ip))
	if err != nil {
		g.audit("login_failed", u.Name, u.pubkey.Hex(), a.ip, a.host+": "+err.Error())
		a.set("error", errText(err))
		return
	}
	g.finishLogin(a, u, ev)
}

func errText(err error) string {
	if err == errDenied {
		return "The request was rejected in the signer app."
	}
	s := err.Error()
	return strings.ToUpper(s[:1]) + s[1:] + "."
}

func (g *gate) finishLogin(a *attempt, u *User, ev nostr.Event) {
	token := randomHex(32)
	now := time.Now()
	end, follows := g.sessionEnd(ev, now)
	g.state.addSession(token, &Session{User: u.pubkey.Hex(), Host: a.host, IP: a.ip, Created: now.Unix(), Expires: end, Follows: follows, Checked: now.Unix()})
	g.audit("login_ok", u.Name, u.pubkey.Hex(), a.ip, fmt.Sprintf("%s via %s event %s until %s", a.host, a.mode, ev.ID.Hex(), time.Unix(end, 0).UTC().Format(time.RFC3339)))
	a.mu.Lock()
	a.token, a.status, a.msg, a.user = token, "ok", "", u
	a.mu.Unlock()
}

// handleAttempt long-polls the state of an attempt; on success it sets the cookies once.
func (g *gate) handleAttempt(w http.ResponseWriter, r *http.Request) {
	a := g.getAttempt(r.URL.Query().Get("id"))
	if a == nil || a.host != g.publicHost(r) {
		writeJSON(w, 404, map[string]string{"error": "unknown login attempt"})
		return
	}
	last := r.URL.Query().Get("last")
	deadline := time.Now().Add(20 * time.Second)
	for {
		a.mu.Lock()
		status := a.status
		a.mu.Unlock()
		if status != last || time.Now().After(deadline) {
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(400 * time.Millisecond):
		}
	}
	a.mu.Lock()
	defer a.mu.Unlock()
	out := map[string]any{"status": a.status, "message": a.msg}
	if a.user != nil {
		out["user"] = a.user.Name
	}
	if a.status == "ok" {
		if a.delivered {
			writeJSON(w, 410, map[string]string{"error": "already used"})
			return
		}
		a.delivered = true
		days := int(time.Duration(g.cfg().SessionHours) * time.Hour / time.Second)
		g.setCookie(w, r, g.cookieName(r), a.token, days)
		g.setCookie(w, r, "kinko-gate-hint", nip19.EncodeNpub(a.user.pubkey), 365*24*3600)
		out["rd"] = a.rd
	}
	writeJSON(w, 200, out)
}

func (g *gate) handleNip07(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Attempt string      `json:"attempt"`
		Event   nostr.Event `json:"event"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 16384)).Decode(&req) != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	a := g.getAttempt(req.Attempt)
	if a == nil || a.template == nil || a.host != g.publicHost(r) {
		writeJSON(w, 404, map[string]string{"error": "unknown login attempt"})
		return
	}
	a.mu.Lock()
	tmpl := *a.template
	a.template = nil // one try
	a.mu.Unlock()
	u := g.cfg().user(req.Event.PubKey)
	if err := checkApproval(req.Event, tmpl, req.Event.PubKey); err != nil || u == nil || !g.cfg().mayUse(u, a.host) {
		msg := "This account is not allowed here."
		if err != nil {
			msg = errText(err)
		}
		g.audit("login_denied", "", req.Event.PubKey.Hex(), a.ip, a.host+" via nip07: "+msg)
		a.set("error", msg)
		writeJSON(w, 403, map[string]string{"error": msg})
		return
	}
	g.finishLogin(a, u, req.Event)
	writeJSON(w, 200, map[string]string{"status": "ok"})
}

func (g *gate) handleQR(w http.ResponseWriter, r *http.Request) {
	a := g.getAttempt(r.URL.Query().Get("id"))
	if a == nil || a.uri == "" {
		http.NotFound(w, r)
		return
	}
	code, err := qr.Encode(a.uri, qr.M)
	if err != nil {
		http.Error(w, err.Error(), 500)
		return
	}
	code.Scale = 6
	w.Header().Set("Content-Type", "image/png")
	w.Header().Set("Cache-Control", "no-store")
	w.Write(code.PNG())
}

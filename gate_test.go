package main

import (
	"context"
	"crypto/ed25519"
	"crypto/rand"
	"encoding/json"
	"encoding/pem"
	"io"
	"net/http"
	"net/http/cookiejar"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
	"fiatjaf.com/nostr/nip44"
	"github.com/coder/websocket"
	"golang.org/x/crypto/ssh"
)

// fakeSigner plays a NIP-46 signer app (like Kinko) against the built-in relay.
type fakeSigner struct {
	t      *testing.T
	sk     nostr.SecretKey
	ws     *websocket.Conn
	deny   bool
	signed chan nostr.Event
	// expires, when set, is appended like Kinko does for a timed rule.
	expires atomic.Int64
}

func startSigner(t *testing.T, relayURL string, sk nostr.SecretKey) *fakeSigner {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	ws, _, err := websocket.Dial(ctx, relayURL, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSigner{t: t, sk: sk, ws: ws, signed: make(chan nostr.Event, 4)}
	authed := make(chan bool, 1)
	go f.loop(relayURL, authed)
	select {
	case ok := <-authed:
		if !ok {
			return f
		}
	case <-time.After(5 * time.Second):
		t.Fatal("no auth answer")
	}
	f.send("REQ", "s", map[string]any{"kinds": []int{24133}, "#p": []string{sk.Public().Hex()}, "since": time.Now().Unix() - 60})
	time.Sleep(100 * time.Millisecond)
	return f
}

func (f *fakeSigner) send(v ...any) {
	b, _ := json.Marshal(v)
	f.ws.Write(context.Background(), websocket.MessageText, b)
}

func (f *fakeSigner) loop(relayURL string, authed chan bool) {
	for {
		_, data, err := f.ws.Read(context.Background())
		if err != nil {
			return
		}
		var msg []json.RawMessage
		json.Unmarshal(data, &msg)
		var typ string
		json.Unmarshal(msg[0], &typ)
		switch typ {
		case "AUTH":
			var ch string
			json.Unmarshal(msg[1], &ch)
			ev := nostr.Event{Kind: 22242, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"relay", relayURL}, {"challenge", ch}}}
			ev.Sign(f.sk)
			f.send("AUTH", ev)
		case "OK":
			var ok bool
			json.Unmarshal(msg[2], &ok)
			select {
			case authed <- ok:
			default:
			}
		case "EVENT":
			var ev nostr.Event
			json.Unmarshal(msg[2], &ev)
			f.handle(ev)
		}
	}
}

func (f *fakeSigner) reply(to nostr.PubKey, id, result, errMsg string) {
	body, _ := json.Marshal(map[string]string{"id": id, "result": result, "error": errMsg})
	key, _ := nip44.GenerateConversationKey(to, f.sk)
	content, _ := nip44.Encrypt(string(body), key)
	ev := nostr.Event{Kind: 24133, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", to.Hex()}}, Content: content}
	ev.Sign(f.sk)
	f.send("EVENT", ev)
}

func (f *fakeSigner) handle(ev nostr.Event) {
	key, _ := nip44.GenerateConversationKey(ev.PubKey, f.sk)
	plain, err := nip44.Decrypt(ev.Content, key)
	if err != nil {
		f.t.Errorf("decrypt: %v", err)
		return
	}
	var req struct {
		ID     string   `json:"id"`
		Method string   `json:"method"`
		Params []string `json:"params"`
	}
	json.Unmarshal([]byte(plain), &req)
	switch req.Method {
	case "get_public_key":
		f.reply(ev.PubKey, req.ID, f.sk.Public().Hex(), "")
	case "sign_event":
		if f.deny {
			f.reply(ev.PubKey, req.ID, "", "rejected")
			return
		}
		var e nostr.Event
		json.Unmarshal([]byte(req.Params[0]), &e)
		if x := f.expires.Load(); x != 0 {
			e.Tags = append(e.Tags, nostr.Tag{"expires", strconv.FormatInt(x, 10)})
		}
		e.Sign(f.sk)
		f.signed <- e
		b, _ := json.Marshal(e)
		f.reply(ev.PubKey, req.ID, string(b), "")
	}
}

// connect answers a nostrconnect:// URI like a signer app after scanning it.
func (f *fakeSigner) connect(uri string) {
	u, err := url.Parse(uri)
	if err != nil {
		f.t.Fatal(err)
	}
	client := nostr.MustPubKeyFromHex(u.Host)
	f.reply(client, randomHex(4), u.Query().Get("secret"), "")
}

type env struct {
	t      *testing.T
	srv    *httptest.Server
	g      *gate
	relay  string
	user   nostr.SecretKey
	caPath string
}

func newEnv(t *testing.T) *env {
	dir := t.TempDir()
	user := nostr.Generate()
	_, caKey, _ := ed25519.GenerateKey(rand.Reader)
	block, _ := ssh.MarshalPrivateKey(caKey, "")
	caPath := filepath.Join(dir, "ca")
	os.WriteFile(caPath, pem.EncodeToMemory(block), 0o600)

	e := &env{t: t, user: user, caPath: caPath}
	e.srv = httptest.NewUnstartedServer(nil)
	e.relay = "ws://" + e.srv.Listener.Addr().String() + "/_gate/relay"
	cfg := &Config{
		Listen: "", Name: "Test Gate", SessionHours: 1, ApprovalKind: 21027, StateDir: dir,
		RelayURLs:       []string{e.relay},
		AllowedNetworks: []string{"100.64.0.0/10"},
		Users:           []User{{Name: "alice", Npub: nip19.EncodeNpub(user.Public()), Roles: []string{"admin"}}},
		Services:        []Service{{Host: "mgmt.test", Roles: []string{"admin"}, Name: "Handbook", Machine: "mgmt01"}, {Host: "other.test", Roles: []string{"nobody"}}},
		SSH: &SSHConfig{CAKey: caPath, ValidityMinutes: 5, Hosts: map[string]SSHHost{
			"mgmt01": {Address: "10.0.0.1", Logins: []string{"raider"}, Roles: []string{"admin"}},
		}},
	}
	if err := cfg.prepare(); err != nil {
		t.Fatal(err)
	}
	g, err := newGate(cfg)
	if err != nil {
		t.Fatal(err)
	}
	e.g = g
	e.srv.Config.Handler = g.routes()
	e.srv.Start()
	t.Cleanup(e.srv.Close)
	return e
}

// browser is an HTTP client that names the protected host like nginx would.
type browser struct {
	e    *env
	c    *http.Client
	host string
}

func (e *env) browser(host string) *browser {
	jar, _ := cookiejar.New(nil)
	return &browser{e: e, c: &http.Client{Jar: jar, Timeout: 30 * time.Second}, host: host}
}

func (b *browser) do(method, path string, body any, hdr map[string]string) (int, map[string]any, http.Header) {
	var rd io.Reader
	if body != nil {
		j, _ := json.Marshal(body)
		rd = strings.NewReader(string(j))
	}
	req, _ := http.NewRequest(method, b.e.srv.URL+path, rd)
	req.Header.Set("X-Gate-Host", b.host)
	for k, v := range hdr {
		req.Header.Set(k, v)
	}
	resp, err := b.c.Do(req)
	if err != nil {
		b.e.t.Fatal(err)
	}
	defer resp.Body.Close()
	out := map[string]any{}
	json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out, resp.Header
}

func (b *browser) wait(attempt string) map[string]any {
	last := ""
	for i := 0; i < 20; i++ {
		_, st, _ := b.do("GET", "/_gate/api/attempt?id="+attempt+"&last="+last, nil, nil)
		if s, _ := st["status"].(string); s == "ok" || s == "error" || st["error"] != nil {
			return st
		} else {
			last = s
		}
	}
	b.e.t.Fatal("attempt did not finish")
	return nil
}

func TestPairPushAndAuth(t *testing.T) {
	e := newEnv(t)
	signer := startSigner(t, e.relay, e.user)

	// First login: pair with the QR code, then approve.
	b := e.browser("mgmt.test")
	code, start, _ := b.do("POST", "/_gate/api/start", map[string]string{"mode": "pair", "rd": "/handbook"}, nil)
	if code != 200 {
		t.Fatalf("start: %d %v", code, start)
	}
	uri := start["uri"].(string)
	if !strings.Contains(uri, "perms=sign_event%3A21027") {
		t.Errorf("uri lacks perms: %s", uri)
	}
	signer.connect(uri)
	st := b.wait(start["attempt"].(string))
	if st["status"] != "ok" || st["rd"] != "/handbook" {
		t.Fatalf("pair login: %v", st)
	}
	ev := <-signer.signed
	if ev.Kind != 21027 || ev.Tags.Find("target")[1] != "mgmt.test" || ev.Tags.Find("service")[1] != "Handbook" || ev.Tags.Find("machine")[1] != "mgmt01" {
		t.Errorf("approval event: %v", ev)
	}
	if !strings.HasPrefix(ev.Content, "Handbook – mgmt.test (mgmt01) – login from ") {
		t.Errorf("approval text: %q", ev.Content)
	}
	if code, _, h := b.do("GET", "/_gate/auth", nil, nil); code != 200 || h.Get("X-Gate-User") != "alice" {
		t.Fatalf("auth after login: %d %v", code, h)
	}

	// The cookie is bound to its host.
	b.host = "other.test"
	if code, _, _ := b.do("GET", "/_gate/auth", nil, nil); code != 401 {
		t.Errorf("cookie worked on another host: %d", code)
	}

	// Second browser: push to the paired signer.
	b2 := e.browser("mgmt.test")
	_, start, _ = b2.do("POST", "/_gate/api/start", map[string]string{"mode": "push", "npub": nip19.EncodeNpub(e.user.Public())}, nil)
	if st := b2.wait(start["attempt"].(string)); st["status"] != "ok" {
		t.Fatalf("push login: %v", st)
	}
	<-signer.signed
	if code, _, _ := b2.do("GET", "/_gate/auth", nil, nil); code != 200 {
		t.Fatalf("auth after push: %d", code)
	}
	// A finished attempt hands out its cookie only once.
	if code, _, _ := e.browser("mgmt.test").do("GET", "/_gate/api/attempt?id="+start["attempt"].(string), nil, nil); code != 410 {
		t.Errorf("attempt reused: %d", code)
	}

	// Rejected in the signer.
	signer.deny = true
	b3 := e.browser("mgmt.test")
	_, start, _ = b3.do("POST", "/_gate/api/start", map[string]string{"mode": "push", "npub": nip19.EncodeNpub(e.user.Public())}, nil)
	if st := b3.wait(start["attempt"].(string)); st["status"] != "error" || !strings.Contains(st["message"].(string), "rejected") {
		t.Fatalf("deny: %v", st)
	}
	if code, _, _ := b3.do("GET", "/_gate/auth", nil, nil); code != 401 {
		t.Errorf("auth after deny: %d", code)
	}

	// Logout ends the session.
	b2.c.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	b2.do("GET", "/_gate/logout", nil, nil)
	if code, _, _ := b2.do("GET", "/_gate/auth", nil, nil); code != 401 {
		t.Errorf("auth after logout: %d", code)
	}
}

func TestUnknownSignerAndNetworks(t *testing.T) {
	e := newEnv(t)
	stranger := startSigner(t, e.relay, nostr.Generate())
	// The relay refuses the stranger's AUTH; its REQ is closed.
	stranger.send("REQ", "x", map[string]any{"kinds": []int{24133}})

	b := e.browser("mgmt.test")
	_, start, _ := b.do("POST", "/_gate/api/start", map[string]string{"mode": "push", "npub": nip19.EncodeNpub(stranger.sk.Public())}, nil)
	if st := b.wait(start["attempt"].(string)); st["status"] != "error" {
		t.Fatalf("stranger push: %v", st)
	}
	// Not from an allowed network (loopback proxy forwards a public address).
	if code, _, _ := b.do("GET", "/_gate/api/info", nil, map[string]string{"X-Forwarded-For": "8.8.8.8"}); code != 403 {
		t.Errorf("public address: %d", code)
	}
	if code, _, _ := b.do("GET", "/_gate/api/info", nil, map[string]string{"X-Forwarded-For": "100.100.1.2"}); code != 200 {
		t.Errorf("tailnet address: %d", code)
	}
	// Host not configured.
	if code, _, _ := e.browser("nope.test").do("POST", "/_gate/api/start", map[string]string{"mode": "pair"}, nil); code != 400 {
		t.Errorf("unconfigured host: %d", code)
	}
	// User without the role for other.test.
	b4 := e.browser("other.test")
	_, st, _ := b4.do("POST", "/_gate/api/start", map[string]string{"mode": "push", "npub": nip19.EncodeNpub(e.user.Public())}, nil)
	if s := b4.wait(st["attempt"].(string)); s["status"] != "error" || !strings.Contains(s["message"].(string), "may not use") {
		t.Errorf("no role: %v", s)
	}
}

func TestSSHCertificate(t *testing.T) {
	e := newEnv(t)
	signer := startSigner(t, e.relay, e.user)
	// pair once
	b := e.browser("mgmt.test")
	_, start, _ := b.do("POST", "/_gate/api/start", map[string]string{"mode": "pair"}, nil)
	signer.connect(start["uri"].(string))
	if st := b.wait(start["attempt"].(string)); st["status"] != "ok" {
		t.Fatalf("pair: %v", st)
	}
	<-signer.signed

	pub, _, _ := ed25519.GenerateKey(rand.Reader)
	sshPub, _ := ssh.NewPublicKey(pub)
	api := e.browser("")
	code, r, _ := api.do("POST", "/_gate/api/ssh", map[string]string{
		"npub": nip19.EncodeNpub(e.user.Public()), "host": "mgmt01", "pubkey": string(ssh.MarshalAuthorizedKey(sshPub)),
	}, nil)
	if code != 200 || r["principal"] != "raider@mgmt01" || r["address"] != "10.0.0.1" {
		t.Fatalf("ssh start: %d %v", code, r)
	}
	_, poll, _ := api.do("GET", "/_gate/api/ssh?id="+r["id"].(string), nil, nil)
	if poll["status"] != "ok" {
		t.Fatalf("ssh poll: %v", poll)
	}
	ev := <-signer.signed
	if ev.Tags.Find("action")[1] != "ssh" || ev.Tags.Find("key") == nil {
		t.Errorf("ssh approval event: %v", ev)
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(poll["cert"].(string)))
	if err != nil {
		t.Fatal(err)
	}
	cert := k.(*ssh.Certificate)
	caBytes, _ := os.ReadFile(e.caPath)
	ca, _ := ssh.ParsePrivateKey(caBytes)
	checker := ssh.CertChecker{IsUserAuthority: func(a ssh.PublicKey) bool { return string(a.Marshal()) == string(ca.PublicKey().Marshal()) }}
	if err := checker.CheckCert("raider@mgmt01", cert); err != nil {
		t.Fatalf("cert check: %v", err)
	}
	if checker.CheckCert("raider@other", cert) == nil {
		t.Error("cert valid for another principal")
	}
	if left := time.Until(time.Unix(int64(cert.ValidBefore), 0)); left > 6*time.Minute || left < 4*time.Minute {
		t.Errorf("validity %v", left)
	}
	// With a keys file, only registered device keys get certificates.
	keysFile := filepath.Join(t.TempDir(), "keys.json")
	cfg := *e.g.cfg()
	sshCfg := *cfg.SSH
	sshCfg.KeysFile = keysFile
	cfg.SSH = &sshCfg
	if err := cfg.prepare(); err != nil {
		t.Fatal(err)
	}
	e.g.conf.Store(&cfg)
	body := map[string]string{"npub": nip19.EncodeNpub(e.user.Public()), "host": "mgmt01", "pubkey": string(ssh.MarshalAuthorizedKey(sshPub))}
	if code, r, _ := api.do("POST", "/_gate/api/ssh", body, nil); code != 403 || r["unregistered"] != "1" {
		t.Errorf("unregistered key: %d %v", code, r)
	}
	writeJSONFile(keysFile, []SSHKey{{User: "alice", Name: "laptop", Fingerprint: ssh.FingerprintSHA256(sshPub)}})
	cfg.prepare()
	e.g.conf.Store(&cfg)
	code, r2, _ := api.do("POST", "/_gate/api/ssh", body, nil)
	if code != 200 {
		t.Fatalf("registered key: %d %v", code, r2)
	}
	api.do("GET", "/_gate/api/ssh?id="+r2["id"].(string), nil, nil)
	if ev := <-signer.signed; !strings.Contains(ev.Content, `"laptop"`) {
		t.Errorf("approval does not name the device: %q", ev.Content)
	}

	// Second fetch is refused.
	if code, _, _ := api.do("GET", "/_gate/api/ssh?id="+r["id"].(string), nil, nil); code != 410 {
		t.Errorf("cert fetched twice: %d", code)
	}
	// Login not offered / unknown host.
	if code, _, _ := api.do("POST", "/_gate/api/ssh", map[string]string{"npub": nip19.EncodeNpub(e.user.Public()), "host": "mgmt01", "login": "root", "pubkey": string(ssh.MarshalAuthorizedKey(sshPub))}, nil); code != 403 {
		t.Errorf("root login: %d", code)
	}
}

// A signer that answers the pairing before its AUTH, and authenticates two accounts
// on one connection (the first is not configured).
func TestEarlyEventAndMultiAuth(t *testing.T) {
	e := newEnv(t)
	b := e.browser("mgmt.test")
	_, start, _ := b.do("POST", "/_gate/api/start", map[string]string{"mode": "pair"}, nil)
	u, _ := url.Parse(start["uri"].(string))
	client := nostr.MustPubKeyFromHex(u.Host)

	ctx := context.Background()
	ws, _, err := websocket.Dial(ctx, e.relay, nil)
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeSigner{t: t, sk: e.user, ws: ws, signed: make(chan nostr.Event, 4)}
	// connect answer first, before any AUTH
	f.reply(client, "c1", u.Query().Get("secret"), "")
	_, data, _ := ws.Read(ctx) // AUTH challenge
	var msg []json.RawMessage
	json.Unmarshal(data, &msg)
	var ch string
	json.Unmarshal(msg[1], &ch)
	for _, sk := range []nostr.SecretKey{nostr.Generate(), e.user} {
		ev := nostr.Event{Kind: 22242, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"relay", e.relay}, {"challenge", ch}}}
		ev.Sign(sk)
		f.send("AUTH", ev)
	}
	f.send("REQ", "s", map[string]any{"kinds": []int{24133}})
	go f.loop(e.relay, make(chan bool, 4))
	if st := b.wait(start["attempt"].(string)); st["status"] != "ok" {
		t.Fatalf("pairing with early answer: %v", st)
	}
}

// A second configured account answers over a connection authenticated only for
// the first one: the relay asks for AUTH again and then takes the answer.
func TestSecondAccountReauth(t *testing.T) {
	e := newEnv(t)
	second := nostr.Generate()
	cfg := *e.g.cfg()
	cfg.Users = append(slices.Clone(cfg.Users), User{Name: "bob", Npub: nip19.EncodeNpub(second.Public()), Roles: []string{"admin"}})
	if err := cfg.prepare(); err != nil {
		t.Fatal(err)
	}
	e.g.conf.Store(&cfg)

	ctx := context.Background()
	ws, _, err := websocket.Dial(ctx, e.relay, nil)
	if err != nil {
		t.Fatal(err)
	}
	read := func() (string, []json.RawMessage) {
		_, data, err := ws.Read(ctx)
		if err != nil {
			t.Fatal(err)
		}
		var msg []json.RawMessage
		json.Unmarshal(data, &msg)
		var typ string
		json.Unmarshal(msg[0], &typ)
		return typ, msg
	}
	f := &fakeSigner{t: t, sk: e.user, ws: ws}
	auth := func(sk nostr.SecretKey, ch string) {
		ev := nostr.Event{Kind: 22242, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"relay", e.relay}, {"challenge", ch}}}
		ev.Sign(sk)
		f.send("AUTH", ev)
	}
	_, msg := read()
	var ch string
	json.Unmarshal(msg[1], &ch)
	auth(e.user, ch)
	read() // OK

	b := e.browser("mgmt.test")
	_, start, _ := b.do("POST", "/_gate/api/start", map[string]string{"mode": "pair"}, nil)
	u, _ := url.Parse(start["uri"].(string))
	f2 := &fakeSigner{t: t, sk: second, ws: ws}
	f2.reply(nostr.MustPubKeyFromHex(u.Host), "c1", u.Query().Get("secret"), "")
	if typ, _ := read(); typ != "AUTH" {
		t.Fatalf("expected a new AUTH challenge, got %s", typ)
	}
	auth(second, ch)
	got := map[string]bool{}
	for i := 0; i < 3 && !(got["ok-auth"] && got["ok-event"]); i++ {
		typ, m := read()
		if typ == "OK" {
			var ok bool
			json.Unmarshal(m[2], &ok)
			if !ok {
				t.Fatalf("rejected: %s", m)
			}
			if len(got) == 0 {
				got["ok-auth"] = true
			} else {
				got["ok-event"] = true
			}
		}
	}
	if !got["ok-event"] {
		t.Fatal("pairing answer of the second account was not accepted")
	}
}

func TestPrivateCIDR(t *testing.T) {
	for in, ok := range map[string]bool{"10.0.10.0/24": true, "192.168.1.5": true, "8.8.8.0/24": false, "10.0.0.0/4": false, "172.16.0.0/12": true} {
		if _, err := privateCIDR(in); (err == nil) != ok {
			t.Errorf("%s: %v", in, err)
		}
	}
}

// Caddy forward_auth: ?redirect=1 answers 302 to the login page.
func TestAuthRedirectMode(t *testing.T) {
	e := newEnv(t)
	c := &http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	get := func(fwdURI string) *http.Response {
		req, _ := http.NewRequest("GET", e.srv.URL+"/_gate/auth?redirect=1", nil)
		req.Header.Set("X-Gate-Host", "mgmt.test")
		req.Header.Set("X-Forwarded-Uri", fwdURI)
		resp, err := c.Do(req)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		return resp
	}
	for in, want := range map[string]string{
		"/handbook/a?b=1&c=2": "/_gate/login?rd=%2Fhandbook%2Fa%3Fb%3D1%26c%3D2",
		"//evil.example/":     "/_gate/login?rd=%2F",
		"/_gate/logout":       "/_gate/login?rd=%2F",
	} {
		resp := get(in)
		if resp.StatusCode != 302 || resp.Header.Get("Location") != want {
			t.Errorf("%q: %d %q, want 302 %q", in, resp.StatusCode, resp.Header.Get("Location"), want)
		}
	}
	// Without the flag it stays 401 (nginx auth_request).
	b := e.browser("mgmt.test")
	if code, _, _ := b.do("GET", "/_gate/auth", nil, nil); code != 401 {
		t.Errorf("plain auth: %d", code)
	}
}

// The session ends when the time chosen in the signer app ends; open pages
// renew it (extended there → longer here, ended there → logged out).
func TestSessionFollowsSigner(t *testing.T) {
	e := newEnv(t)
	signer := startSigner(t, e.relay, e.user)
	b := e.browser("mgmt.test")
	_, start, _ := b.do("POST", "/_gate/api/start", map[string]string{"mode": "pair"}, nil)
	signer.connect(start["uri"].(string))
	if st := b.wait(start["attempt"].(string)); st["status"] != "ok" {
		t.Fatalf("pair: %v", st)
	}
	<-signer.signed

	// Without an expires tag: session_hours, not following.
	_, info, _ := b.do("GET", "/_gate/api/info", nil, nil)
	sess := info["session"].(map[string]any)
	if sess["follows"] != false || int64(sess["expires"].(float64))-time.Now().Unix() < 3500 {
		t.Fatalf("plain session: %v", sess)
	}

	// With one: ends then.
	end := time.Now().Unix() + 600
	signer.expires.Store(end)
	b2 := e.browser("mgmt.test")
	_, start, _ = b2.do("POST", "/_gate/api/start", map[string]string{"mode": "push", "npub": nip19.EncodeNpub(e.user.Public())}, nil)
	if st := b2.wait(start["attempt"].(string)); st["status"] != "ok" {
		t.Fatalf("push: %v", st)
	}
	<-signer.signed
	_, info, _ = b2.do("GET", "/_gate/api/info", nil, nil)
	sess = info["session"].(map[string]any)
	if sess["follows"] != true || int64(sess["expires"].(float64)) != end {
		t.Fatalf("following session: %v (want end %d)", sess, end)
	}

	// Renew right away: not asked again (at most once a minute).
	if code, out, _ := b2.do("POST", "/_gate/api/renew", nil, nil); code != 200 || len(signer.signed) != 0 {
		t.Fatalf("early renew: %d %v", code, out)
	}
	age := func() {
		e.g.state.mu.Lock()
		for _, x := range e.g.state.Sessions {
			x.Checked -= 300
		}
		e.g.state.mu.Unlock()
	}

	// Extended in the app: longer here.
	age()
	end += 3000 // beyond session_hours (1 h) is cut to it
	signer.expires.Store(end)
	code, out, _ := b2.do("POST", "/_gate/api/renew", nil, nil)
	ev := <-signer.signed
	if ev.Tags.Find("action")[1] != "renew" || !strings.Contains(ev.Content, "session check from") {
		t.Errorf("renew request: %v", ev)
	}
	got := int64(out["session"].(map[string]any)["expires"].(float64))
	if code != 200 || got <= end-3000 || got > time.Now().Unix()+3600 {
		t.Fatalf("renew: %d %v", code, out)
	}

	// Ended in the app: logged out here, also for nginx.
	age()
	signer.deny = true
	if code, _, _ := b2.do("POST", "/_gate/api/renew", nil, nil); code != 401 {
		t.Fatalf("renew after end: %d", code)
	}
	if code, _, _ := b2.do("GET", "/_gate/auth", nil, nil); code != 401 {
		t.Fatalf("auth after end: %d", code)
	}
	// The plain session was never asked and still holds.
	if code, _, _ := b.do("GET", "/_gate/auth", nil, nil); code != 200 {
		t.Fatalf("plain session: %d", code)
	}
}

func TestApprovalExpiresTag(t *testing.T) {
	sk := nostr.Generate()
	tmpl := nostr.Event{Kind: 21027, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"action", "login"}}, Content: "x"}
	sign := func(tags nostr.Tags) nostr.Event {
		ev := tmpl
		ev.Tags = tags
		ev.Sign(sk)
		return ev
	}
	if err := checkApproval(sign(nostr.Tags{{"action", "login"}, {"expires", "123"}}), tmpl, sk.Public()); err != nil {
		t.Errorf("expires tag refused: %v", err)
	}
	if approvalExpires(sign(nostr.Tags{{"action", "login"}, {"expires", "123"}})) != 123 {
		t.Error("expires not read")
	}
	for _, tags := range []nostr.Tags{
		{{"action", "login"}, {"other", "1"}},
		{{"expires", "123"}, {"action", "login"}},
		{{"action", "ssh"}, {"expires", "123"}},
	} {
		if checkApproval(sign(tags), tmpl, sk.Public()) == nil {
			t.Errorf("accepted changed tags %v", tags)
		}
	}
}

// login pairs (first time) or pushes, and returns a logged-in browser.
func (e *env) login(signer *fakeSigner, host string, pair bool) *browser {
	b := e.browser(host)
	mode := map[string]string{"mode": "push", "npub": nip19.EncodeNpub(signer.sk.Public())}
	if pair {
		mode = map[string]string{"mode": "pair"}
	}
	_, start, _ := b.do("POST", "/_gate/api/start", mode, nil)
	if pair {
		signer.connect(start["uri"].(string))
	}
	if st := b.wait(start["attempt"].(string)); st["status"] != "ok" {
		e.t.Fatalf("login: %v", st)
	}
	<-signer.signed
	return b
}

func TestAdmin(t *testing.T) {
	e := newEnv(t)
	signer := startSigner(t, e.relay, e.user)
	b := e.login(signer, "mgmt.test", true)
	adm := map[string]string{"X-Kinko-Gate": "admin", "Content-Type": "application/json"}

	code, v, _ := b.do("GET", "/_gate/api/admin", nil, nil)
	if code != 200 || v["me"] != "alice" || v["managed"] != false {
		t.Fatalf("admin view: %d %v", code, v)
	}
	if _, info, _ := b.do("GET", "/_gate/api/info", nil, nil); info["session"].(map[string]any)["admin"] != true {
		t.Errorf("info lacks admin flag: %v", info)
	}

	bob := nostr.Generate()
	doc := map[string]any{
		"users": []map[string]any{
			{"name": "alice", "npub": nip19.EncodeNpub(e.user.Public()), "roles": []string{"admin"}},
			{"name": "bob", "npub": nip19.EncodeNpub(bob.Public()), "roles": []string{"team"}},
		},
		"groups":   []map[string]any{{"name": "admin"}, {"name": "nobody"}, {"name": "team", "description": "Handbook readers"}},
		"services": map[string][]string{"mgmt.test": {"admin", "team"}, "other.test": {"nobody"}},
		"ssh":      map[string][]string{"mgmt01": {"admin"}},
	}

	// Without the header: refused (CSRF guard).
	if code, _, _ := b.do("PUT", "/_gate/api/admin", doc, map[string]string{"Content-Type": "application/json"}); code != 400 {
		t.Errorf("save without header: %d", code)
	}
	// Rejected in the signer: nothing changes.
	signer.deny = true
	if code, out, _ := b.do("PUT", "/_gate/api/admin", doc, adm); code != 403 {
		t.Fatalf("denied save: %d %v", code, out)
	}
	if e.g.cfg().managed {
		t.Fatal("denied change was applied")
	}
	signer.deny = false
	code, out, _ := b.do("PUT", "/_gate/api/admin", doc, adm)
	if code != 200 {
		t.Fatalf("save: %d %v", code, out)
	}
	ev := <-signer.signed
	if ev.Tags.Find("action")[1] != "admin" || ev.Tags.Find("target")[1] != "admin@mgmt.test" || !strings.Contains(ev.Content, "add user bob (team)") {
		t.Errorf("approval: %v", ev)
	}
	cfg := e.g.cfg()
	if u := cfg.user(bob.Public()); u == nil || !cfg.mayUse(u, "mgmt.test") || !cfg.managed {
		t.Fatalf("bob not applied: %+v", u)
	}
	// Written to access.json and read back on load.
	a, err := readAccess(cfg.accessPath())
	if err != nil || a == nil || len(a.Users) != 2 || a.By != "alice" {
		t.Fatalf("access.json: %v %+v", err, a)
	}

	// Self-lockout and broken documents are refused before asking the signer.
	bad := func(name string, mut func(d map[string]any)) {
		d := map[string]any{}
		j, _ := json.Marshal(doc)
		json.Unmarshal(j, &d)
		mut(d)
		if code, out, _ := b.do("PUT", "/_gate/api/admin", d, adm); code != 400 {
			t.Errorf("%s: %d %v", name, code, out)
		}
	}
	bad("own admin", func(d map[string]any) { d["users"].([]any)[0].(map[string]any)["roles"] = []string{"team"} })
	bad("unknown group", func(d map[string]any) { d["users"].([]any)[1].(map[string]any)["roles"] = []string{"ghosts"} })
	bad("admin group removed", func(d map[string]any) { d["groups"] = d["groups"].([]any)[1:] })
	bad("bad npub", func(d map[string]any) { d["users"].([]any)[1].(map[string]any)["npub"] = "npub1xyz" })
	bad("same npub", func(d map[string]any) {
		d["users"].([]any)[1].(map[string]any)["npub"] = nip19.EncodeNpub(e.user.Public())
	})
	bad("unknown service", func(d map[string]any) { d["services"].(map[string]any)["evil.test"] = []string{"admin"} })
	if len(signer.signed) != 0 {
		t.Error("signer asked for an invalid change")
	}

	// A non-admin may not use the admin API.
	bobSigner := startSigner(t, e.relay, bob)
	bb := e.login(bobSigner, "mgmt.test", true)
	if code, _, _ := bb.do("GET", "/_gate/api/admin", nil, nil); code != 403 {
		t.Errorf("team member reached admin: %d", code)
	}
	// Removing bob ends his session and pairing.
	doc["users"] = doc["users"].([]map[string]any)[:1]
	if code, out, _ := b.do("PUT", "/_gate/api/admin", doc, adm); code != 200 {
		t.Fatalf("remove bob: %d %v", code, out)
	}
	<-signer.signed
	if code, _, _ := bb.do("GET", "/_gate/auth", nil, nil); code != 401 {
		t.Errorf("removed user still logged in: %d", code)
	}
	if e.g.state.linkByUser(bob.Public()) != nil {
		t.Error("removed user still paired")
	}
}

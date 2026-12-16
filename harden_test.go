package main

import (
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestLimiter(t *testing.T) {
	l := newLimiter()
	for i := 0; i < 3; i++ {
		if !l.allow("a", 3, time.Minute) {
			t.Fatal("refused too early")
		}
	}
	if l.allow("a", 3, time.Minute) {
		t.Fatal("fourth allowed")
	}
	if !l.allow("b", 3, time.Minute) {
		t.Fatal("other key refused")
	}
	if !l.allow("c", 1, time.Millisecond) || func() bool { time.Sleep(3 * time.Millisecond); return !l.allow("c", 1, time.Millisecond) }() {
		t.Fatal("window does not slide")
	}
}

func TestPushGuard(t *testing.T) {
	p := newPushGuard()
	var dones []func()
	for i := 0; i < userPending; i++ {
		d, why := p.start("u")
		if why != "" {
			t.Fatal(why)
		}
		dones = append(dones, d)
	}
	if _, why := p.start("u"); why == "" {
		t.Fatal("more pending requests than allowed")
	}
	dones[0]()
	dones[0]() // twice is harmless
	n := userPending
	for ; n < userPushes; n++ {
		d, why := p.start("u")
		if why != "" {
			t.Fatalf("request %d refused: %s", n, why)
		}
		d()
	}
	if _, why := p.start("u"); !strings.Contains(why, "Too many") {
		t.Fatalf("no rate limit: %q", why)
	}
}

func TestAdminReachable(t *testing.T) {
	c := &Config{AdminAccess: "local"}
	for ip, want := range map[string]bool{"127.0.0.1": true, "10.1.2.3": true, "192.168.1.5": true, "100.100.1.1": true, "fd7a:115c:a1e0::1": true, "8.8.8.8": false, "2001:db8::1": false} {
		if got := c.adminReachable(net.ParseIP(ip)); got != want {
			t.Errorf("local %s: %v", ip, got)
		}
	}
	c.adminNets, _ = parseNets([]string{"203.0.113.0/24"})
	if !c.adminReachable(net.ParseIP("203.0.113.9")) {
		t.Error("admin_networks ignored")
	}
	c.AdminAccess = "off"
	if c.adminReachable(net.ParseIP("127.0.0.1")) {
		t.Error("off still reachable")
	}
	c.AdminAccess = "all"
	if !c.adminReachable(net.ParseIP("8.8.8.8")) {
		t.Error("all not reachable")
	}
}

// TestUserCommand: the shell way back in after a lost admin key.
func TestUserCommand(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.json")
	old := "npub1vu0cdglzl5l40gcyg5wlfgup4c5zfgp39kaydmzjs5vmrwpz6m3sucjhpf"
	newer := "npub13ded2wql2u76u0cg7dwwprefpywwfldxp0fvrf39ze5mzsj7ezeqlms2x9"
	os.WriteFile(cfgPath, []byte(`{"relay_urls":["wss://g.example.com/_gate/relay"],"state_dir":"`+dir+`",
"users":[{"name":"alice","npub":"`+old+`","roles":["admin"]}],"services":[{"host":"g.example.com","roles":["admin"]}]}`), 0o600)
	if err := userCommand([]string{"-c", cfgPath, "rm", "alice"}); err == nil {
		t.Fatal("removed the last admin")
	}
	if err := userCommand([]string{"-c", cfgPath, "add", "alice2", newer, "--groups", "admin"}); err != nil {
		t.Fatal(err)
	}
	if err := userCommand([]string{"-c", cfgPath, "rm", old}); err != nil {
		t.Fatal(err)
	}
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if !cfg.managed || len(cfg.Users) != 1 || cfg.Users[0].Name != "alice2" || !cfg.isAdmin(&cfg.Users[0]) {
		t.Fatalf("users %+v", cfg.Users)
	}
	if err := userCommand([]string{"-c", cfgPath, "add", "x", "npub1nope"}); err == nil {
		t.Fatal("bad npub accepted")
	}
}

// TestAdminOnlyOnGateHost: a session of another protected app never reaches the admin,
// the admin answers only from allowed networks, and the pages carry the security headers.
func TestAdminOnlyOnGateHost(t *testing.T) {
	e := newEnv(t)
	cfg := e.g.cfg()
	cfg.Services[1].Roles = []string{"admin"} // alice may use other.test too
	signer := startSigner(t, e.relay, e.user)
	app := e.login(signer, "other.test", true)
	if code, _, _ := app.do("GET", "/_gate/auth", nil, nil); code != 200 {
		t.Fatalf("not logged in to the app: %d", code)
	}
	if code, _, _ := app.do("GET", "/_gate/api/admin", nil, nil); code != 403 {
		t.Errorf("admin API answered on another protected host: %d", code)
	}
	if code, _, _ := app.do("GET", "/_gate/admin", nil, nil); code != 404 {
		t.Errorf("admin page answered on another protected host: %d", code)
	}
	if code, _, _ := app.do("POST", "/_gate/api/admin/end-sessions", map[string]string{"npub": "x"}, map[string]string{"X-Kinko-Gate": "admin", "Content-Type": "application/json"}); code != 403 {
		t.Errorf("end-sessions answered on another protected host: %d", code)
	}
	_, info, _ := app.do("GET", "/_gate/api/info", nil, nil)
	if s := info["session"].(map[string]any); s["admin_url"] != "https://mgmt.test/_gate/admin" {
		t.Errorf("bar link on the app host: %v", s)
	}

	gate := e.login(signer, "mgmt.test", true)
	if code, _, _ := gate.do("GET", "/_gate/api/admin", nil, nil); code != 200 {
		t.Fatalf("admin on the gate host: %d", code)
	}
	cfg.AdminAccess = "off"
	if code, _, _ := gate.do("GET", "/_gate/api/admin", nil, nil); code != 403 {
		t.Errorf("admin_access off still answers: %d", code)
	}
	cfg.AdminAccess = "local"

	_, _, hdr := gate.do("GET", "/_gate/login", nil, nil)
	if !strings.Contains(hdr.Get("Content-Security-Policy"), "frame-ancestors 'none'") || hdr.Get("X-Frame-Options") != "DENY" {
		t.Errorf("headers: %v", hdr)
	}
}

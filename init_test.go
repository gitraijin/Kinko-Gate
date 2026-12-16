package main

import (
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestWireCaddyfile(t *testing.T) {
	cases := map[string]string{
		"empty":   "",
		"default": "# The Caddyfile\n:80 {\n\troot * /usr/share/caddy\n\tfile_server\n}\n",
		"global":  "# mine\n{\n\temail a@example.com\n\tservers {\n\t\tprotocols h1 h2\n\t}\n}\n\nexample.com {\n\trespond hi\n}\n",
		"ordered": "{\n\t" + caddyOrder + "\n}\nexample.com {\n\trespond hi\n}\n",
	}
	for name, in := range cases {
		out, changed := wireCaddyfile(in)
		if !changed || strings.Count(out, "import "+caddyGateFile) != 1 || strings.Count(out, caddyOrder) != 1 {
			t.Fatalf("%s: %v\n%s", name, changed, out)
		}
		if again, ch := wireCaddyfile(out); ch || again != out {
			t.Fatalf("%s: second run changed it", name)
		}
		// The import comes after the global options, never inside them.
		if strings.Index(out, "import ") < strings.Index(out, caddyOrder) {
			t.Fatalf("%s: import before the global options\n%s", name, out)
		}
	}
}

// TestCaddyValidates runs the real caddy on the generated files when it is installed.
func TestCaddyValidates(t *testing.T) {
	if !have("caddy") {
		t.Skip("caddy not installed")
	}
	dir := t.TempDir()
	c := &Config{Listen: "127.0.0.1:8091", Services: []Service{
		{Host: "gate.example.com", Roles: []string{"admin"}},
		{Host: "grafana.example.com", Roles: []string{"admin"}, Upstream: "127.0.0.1:3000"},
		{Host: "elsewhere.example.com", Roles: []string{"admin"}},
	}}
	gate := filepath.Join(dir, "kinko-gate.caddy")
	os.WriteFile(gate, []byte(caddySites(c)), 0o644)
	in := "{\n\temail a@example.com\n}\n\nmine.example.com {\n\timport kinko_gate\n\timport kinko_gate_protect\n\trespond hi\n}\n"
	out, _ := wireCaddyfile(in)
	out = strings.ReplaceAll(out, caddyGateFile, gate)
	cf := filepath.Join(dir, "Caddyfile")
	os.WriteFile(cf, []byte(out), 0o644)
	b, err := exec.Command("caddy", "adapt", "--config", cf, "--adapter", "caddyfile").CombinedOutput()
	if err != nil {
		t.Fatalf("caddy adapt: %v\n%s\n%s", err, b, out)
	}
	for _, want := range []string{"grafana.example.com", "127.0.0.1:3000", "mine.example.com", "/_gate/auth?redirect=1"} {
		if !strings.Contains(string(b), want) {
			t.Fatalf("adapted config lacks %q", want)
		}
	}
	if strings.Contains(string(b), "elsewhere.example.com") {
		t.Fatal("a service without upstream got a Caddy site")
	}
}

func TestThemeValidation(t *testing.T) {
	c := &Config{Theme: "kinko", Users: []User{{Name: "a", Npub: "npub1vu0cdglzl5l40gcyg5wlfgup4c5zfgp39kaydmzjs5vmrwpz6m3sucjhpf", Roles: []string{"admin"}}}}
	pk, _ := parsePubkey(c.Users[0].Npub)
	a := c.access()
	a.Theme = "nope"
	if err := a.validate(c, pk); err == nil {
		t.Fatal("unknown theme accepted")
	}
	a.Theme = "sakura"
	if err := a.validate(c, pk); err != nil {
		t.Fatal(err)
	}
	if ch := accessChanges(c.access(), a); len(ch) != 1 || ch[0] != "design sakura" {
		t.Fatalf("changes %v", ch)
	}
	c.applyAccess(a)
	if c.Theme != "sakura" {
		t.Fatal("theme not applied")
	}
}

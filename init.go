package main

import (
	"bytes"
	"embed"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"os/user"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"time"

	"fiatjaf.com/nostr/nip19"
)

// "kinko-gate init" sets up a gate host in one step: config, web server, service.
// It is what the install script, an agent or Raitaro runs; everything it needs
// comes from flags, so it never asks.

//go:embed deploy/nginx/gate-http.conf deploy/nginx/gate-host.conf deploy/nginx/protect.conf
var nginxFiles embed.FS

const (
	caddyfile     = "/etc/caddy/Caddyfile"
	caddyGateFile = "/etc/caddy/kinko-gate.caddy"
	caddyOrder    = "order request_header before forward_auth"
)

// Who may reach the gate at all. "local" is every private range plus the tailnet.
var reachNets = map[string][]string{
	"public": {"0.0.0.0/0", "::/0"},
	"local":  {"10.0.0.0/8", "172.16.0.0/12", "192.168.0.0/16", "100.64.0.0/10", "fc00::/7"},
}

var hostName = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)+$`)

type initResult struct {
	OK       bool     `json:"ok"`
	Config   string   `json:"config"`
	Host     string   `json:"host"`
	Reach    string   `json:"reach"`
	Web      string   `json:"web"`
	LoginURL string   `json:"login_url"`
	AdminURL string   `json:"admin_url"`
	Service  string   `json:"service"`
	Reached  bool     `json:"reached_over_https"`
	Warnings []string `json:"warnings"`
	Next     []string `json:"next"`
}

func initCommand(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	cfgPath := fs.String("c", defaultConfig, "config file to write")
	host := fs.String("host", "", "name of the gate host, e.g. gate.example.com (required)")
	admin := fs.String("admin", "", "npub of the first admin (required)")
	adminName := fs.String("admin-name", "admin", "user name of the first admin")
	name := fs.String("name", "Kinko Gate", "name shown on the login page and in the signer app")
	reach := fs.String("reach", "local", "who may reach the gate: local (private networks and tailnet) or public (everyone)")
	web := fs.String("web", "auto", "web server: caddy (set up completely), nginx (snippets + example), none, or auto")
	theme := fs.String("theme", defaultTheme, "design: "+strings.Join(themes, ", "))
	adminAccess := fs.String("admin-access", "local", "web admin answers from: local (private networks and tailnet), all, or off")
	force := fs.Bool("force", false, "overwrite an existing config")
	start := fs.Bool("start", true, "enable and (re)start the kinko-gate service")
	asJSON := fs.Bool("json", false, "print the result as JSON (for scripts and Raitaro)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: kinko-gate init --host <name> --admin <npub> [flags]

Writes the config, sets up the web server and starts the service. Run as root.`)
		fs.PrintDefaults()
	}
	fs.Parse(args)

	res := &initResult{Config: *cfgPath, Warnings: []string{}, Next: []string{}}
	out := func(err error) error {
		if *asJSON {
			if err != nil {
				res.Warnings = append(res.Warnings, err.Error())
			}
			enc := json.NewEncoder(os.Stdout)
			enc.SetEscapeHTML(false)
			enc.SetIndent("", "  ")
			enc.Encode(res)
			if err != nil {
				os.Exit(1)
			}
			return nil
		}
		return err
	}
	say := func(format string, a ...any) {
		if !*asJSON {
			fmt.Printf(format+"\n", a...)
		}
	}

	h := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(*host), "."))
	if h == "" || *admin == "" {
		fs.Usage()
		os.Exit(2)
	}
	if !hostName.MatchString(h) {
		return out(fmt.Errorf("--host %q: give a DNS name such as gate.example.com (not an IP or URL)", *host))
	}
	pk, err := parsePubkey(*admin)
	if err != nil {
		return out(fmt.Errorf("--admin: %v", err))
	}
	nets, ok := reachNets[*reach]
	if !ok {
		return out(fmt.Errorf("--reach must be local or public"))
	}
	if !slices.Contains(adminAccessModes, *adminAccess) {
		return out(fmt.Errorf("--admin-access: one of %s", strings.Join(adminAccessModes, ", ")))
	}
	if !slices.Contains(themes, *theme) {
		return out(fmt.Errorf("--theme: one of %s", strings.Join(themes, ", ")))
	}
	if os.Geteuid() != 0 {
		return out(fmt.Errorf("run as root (it writes /etc/kinko-gate and the web server config)"))
	}
	switch *web {
	case "auto":
		*web = "none"
		if have("caddy") {
			*web = "caddy"
		} else if have("nginx") {
			*web = "nginx"
		}
	case "caddy", "nginx", "none":
	default:
		return out(fmt.Errorf("--web must be caddy, nginx, none or auto"))
	}
	if *web == "caddy" && !have("caddy") {
		return out(fmt.Errorf("caddy is not installed (the install script installs it with --web caddy)"))
	}
	if *web == "nginx" && !have("nginx") {
		return out(fmt.Errorf("nginx is not installed"))
	}
	res.Host, res.Reach, res.Web = h, *reach, *web
	res.LoginURL = "https://" + h + "/_gate/login"
	res.AdminURL = "https://" + h + "/_gate/admin"

	if _, err := os.Stat(*cfgPath); err == nil && !*force {
		return out(fmt.Errorf("%s exists; add --force to replace it (users, pairings and sessions in /var/lib/kinko-gate stay)", *cfgPath))
	}

	dir := filepath.Dir(*cfgPath)
	cfg := &Config{
		Name:            *name,
		Theme:           *theme,
		AdminAccess:     *adminAccess,
		Listen:          "127.0.0.1:8091",
		RelayURLs:       []string{"wss://" + h + "/_gate/relay"},
		AllowedNetworks: nets,
		NetworksFile:    filepath.Join(dir, "networks.json"),
		StateDir:        "/var/lib/kinko-gate",
		SessionHours:    12,
		ApprovalKind:    21027,
		TrustedProxies:  []string{},
		Users:           []User{{Name: *adminName, Npub: nip19.EncodeNpub(pk), Roles: []string{"admin"}}},
		Groups:          []Group{{Name: "admin", Description: "Manages users, groups and the design"}},
		Services:        []Service{{Host: h, Roles: []string{"admin"}, Name: *name}},
	}
	if _, err := os.Stat(filepath.Join(dir, "ssh_ca")); err == nil {
		cfg.SSH = &SSHConfig{CAKey: filepath.Join(dir, "ssh_ca"), ValidityMinutes: 10, KeysFile: filepath.Join(dir, "ssh-keys.json"), Hosts: map[string]SSHHost{}}
	}
	if *web == "caddy" {
		cfg.CaddyFile = caddyGateFile
	}
	if err := writeConfig(*cfgPath, cfg); err != nil {
		return out(err)
	}
	if _, err := loadConfig(*cfgPath); err != nil {
		return out(fmt.Errorf("the written config does not load: %v", err))
	}
	say("config: %s (admin %s, reach %s)", *cfgPath, *adminName, *reach)

	// An existing access.json (from the web admin) wins over the config's users.
	if a, _ := readAccess(cfg.accessPath()); a != nil {
		res.Warnings = append(res.Warnings, "users and groups come from "+cfg.accessPath()+" (web admin), not from --admin")
	}

	switch *web {
	case "caddy":
		if err := setupCaddy(cfg); err != nil {
			return out(err)
		}
		say("caddy: %s, imported in %s, reloaded", caddyGateFile, caddyfile)
	case "nginx":
		files, err := setupNginx()
		if err != nil {
			return out(err)
		}
		say("nginx: %s", strings.Join(files, ", "))
		res.Next = append(res.Next, "nginx: add a server block for "+h+" with a TLS certificate and `include snippets/kinko-gate-host.conf;` (see deploy/nginx and the README), then `nginx -t && systemctl reload nginx`")
	case "none":
		res.Next = append(res.Next, "web server: proxy https://"+h+"/_gate/ (with WebSocket upgrade) to http://"+cfg.Listen+" and pass X-Forwarded-For and X-Forwarded-Proto")
	}

	if *start && have("systemctl") {
		if err := run("systemctl", "enable", "kinko-gate"); err != nil {
			return out(err)
		}
		if err := run("systemctl", "restart", "kinko-gate"); err != nil {
			return out(err)
		}
		res.Service = "running"
		if err := waitLocal(cfg.Listen, h); err != nil {
			res.Service = "failed"
			return out(fmt.Errorf("kinko-gate does not answer on %s: %v (journalctl -u kinko-gate)", cfg.Listen, err))
		}
		say("service: kinko-gate running on %s", cfg.Listen)
	} else {
		res.Service = "not started"
	}

	if *web == "caddy" && res.Service == "running" {
		say("checking https://%s (the first certificate can take a minute) ...", h)
		res.Reached = waitHTTPS(h, 90*time.Second)
		if !res.Reached {
			msg := "https://" + h + " does not answer yet: check that DNS points to this server and that ports 80 and 443 are open"
			if *reach == "local" && strings.HasSuffix(h, ".ts.net") {
				msg = "https://" + h + " does not answer yet: Caddy gets tailnet certificates from tailscaled; set TS_PERMIT_CERT_UID=caddy in /etc/default/tailscaled and restart tailscaled"
			}
			res.Warnings = append(res.Warnings, msg)
		}
	}
	if *reach == "local" {
		res.Next = append(res.Next, "the gate answers only private networks and the tailnet; allow more with `kinko-gate net add <cidr> <name>`")
	}
	res.Next = append(res.Next,
		"open "+res.LoginURL+" on a computer, choose \"Pair a signer app\" and scan the QR code with the phone of "+*adminName+" (Kinko, Amber, ...)",
	)
	switch {
	case *adminAccess == "off":
		res.Next = append(res.Next, "the web admin is off; manage users with `kinko-gate user`")
	case *adminAccess == "local" && *reach == "public":
		res.Next = append(res.Next, res.AdminURL+" (users, groups, design) answers only from private networks and the tailnet: reach the server over them (e.g. a hosts entry for "+h+" with its tailnet address), or allow it from everywhere with `kinko-gate admin-access all`")
	default:
		res.Next = append(res.Next, "after that, "+res.AdminURL+" manages users, groups and the design")
	}
	res.Next = append(res.Next, "keep a backup of the admin key (recovery words or nsec); without one, `kinko-gate user` on this server is the way back in")
	if *web == "caddy" {
		res.Next = append(res.Next, "protect another site: kinko-gate service add <host> --upstream 127.0.0.1:<port> --name <Name>")
	}
	res.OK = true
	if *asJSON {
		return out(nil)
	}
	for _, w := range res.Warnings {
		fmt.Println("warning:", w)
	}
	fmt.Println("\nKinko Gate is set up. Next:")
	for i, n := range res.Next {
		fmt.Printf("  %d. %s\n", i+1, n)
	}
	return nil
}

// writeConfig writes the config readable by the service (root:kinko-gate 0640).
func writeConfig(path string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	if g, err := user.LookupGroup("kinko-gate"); err == nil {
		gid, _ := strconv.Atoi(g.Gid)
		os.Chown(tmp, 0, gid)
	}
	return os.Rename(tmp, path)
}

// readConfigFile reads the config file as written, without access.json and defaults.
func readConfigFile(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{}
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return c, nil
}

func have(cmd string) bool {
	_, err := exec.LookPath(cmd)
	return err == nil
}

func run(name string, args ...string) error {
	out, err := exec.Command(name, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", name, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

func waitLocal(listen, host string) error {
	var err error
	for i := 0; i < 20; i++ {
		var req *http.Request
		req, _ = http.NewRequest("GET", "http://"+listen+"/_gate/api/info", nil)
		req.Host = host
		var r *http.Response
		if r, err = http.DefaultClient.Do(req); err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				return nil
			}
			err = fmt.Errorf("HTTP %d", r.StatusCode)
		}
		time.Sleep(500 * time.Millisecond)
	}
	return err
}

func waitHTTPS(host string, d time.Duration) bool {
	c := &http.Client{Timeout: 10 * time.Second}
	end := time.Now().Add(d)
	for time.Now().Before(end) {
		if r, err := c.Get("https://" + host + "/_gate/api/info"); err == nil {
			r.Body.Close()
			if r.StatusCode == 200 {
				return true
			}
		}
		time.Sleep(3 * time.Second)
	}
	return false
}

// ------------------------------------------------------------------ Caddy

// caddySites is the generated Caddy file: the two snippets, the gate site and
// one site per service with an upstream.
func caddySites(c *Config) string {
	var b strings.Builder
	fmt.Fprintf(&b, `# Written by kinko-gate (init, service add/rm). Do not edit: it is rewritten.
# %s imports it right after its global options, which hold
#   %s
# Other sites of yours can use the snippets too:
#   app.example.com {
#       import kinko_gate
#       import kinko_gate_protect
#       reverse_proxy 127.0.0.1:3000
#   }
# and need an entry in the gate: kinko-gate service add app.example.com

(kinko_gate) {
	handle /_gate/* {
		request_body {
			max_size 32KB
		}
		reverse_proxy %[3]s {
			header_up X-Gate-Host {host}
			flush_interval -1
		}
	}
}

(kinko_gate_protect) {
	request_header -X-Gate-User
	request_header -X-Gate-Roles
	request_header -X-Gate-Pubkey
	forward_auth @kinko_gate_protected %[3]s {
		uri /_gate/auth?redirect=1
		header_up X-Gate-Host {host}
		copy_headers X-Gate-User X-Gate-Roles X-Gate-Pubkey
	}
	@kinko_gate_protected not path /_gate/*
}
`, caddyfile, caddyOrder, c.Listen)
	for i, s := range c.Services {
		if i == 0 {
			// The gate's own host: login, admin, relay.
			fmt.Fprintf(&b, "\n%s {\n\timport kinko_gate\n\tredir / /_gate/admin\n}\n", s.Host)
			continue
		}
		if s.Upstream == "" {
			continue
		}
		fmt.Fprintf(&b, "\n%s {\n\timport kinko_gate\n\timport kinko_gate_protect\n\treverse_proxy %s\n}\n", s.Host, s.Upstream)
	}
	return b.String()
}

// setupCaddy writes the gate's Caddy file and imports it once in the Caddyfile.
func setupCaddy(c *Config) error {
	old, _ := os.ReadFile(caddyGateFile)
	if err := os.WriteFile(caddyGateFile, []byte(caddySites(c)), 0o644); err != nil {
		return err
	}
	cf, err := os.ReadFile(caddyfile)
	if err != nil && !os.IsNotExist(err) {
		return err
	}
	next, changed := wireCaddyfile(string(cf))
	if changed {
		if _, err := os.Stat(caddyfile + ".before-kinko-gate"); os.IsNotExist(err) && cf != nil {
			os.WriteFile(caddyfile+".before-kinko-gate", cf, 0o644)
		}
		if err := os.WriteFile(caddyfile, []byte(next), 0o644); err != nil {
			return err
		}
	}
	if err := run("caddy", "validate", "--config", caddyfile, "--adapter", "caddyfile"); err != nil {
		// Put everything back as it was.
		if changed {
			os.WriteFile(caddyfile, cf, 0o644)
		}
		if old != nil {
			os.WriteFile(caddyGateFile, old, 0o644)
		} else {
			os.Remove(caddyGateFile)
		}
		return fmt.Errorf("caddy config is not valid, nothing changed: %v", err)
	}
	return reloadCaddy()
}

func reloadCaddy() error {
	if exec.Command("systemctl", "is-active", "--quiet", "caddy").Run() == nil {
		return run("systemctl", "reload", "caddy")
	}
	return run("systemctl", "enable", "--now", "caddy")
}

// wireCaddyfile adds the order line to the global options (creating them when
// there are none) and imports the gate file right after them.
func wireCaddyfile(s string) (string, bool) {
	if strings.Contains(s, caddyGateFile) {
		return s, false
	}
	imp := "import " + caddyGateFile
	lines := strings.Split(s, "\n")
	first := -1
	for i, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		first = i
		break
	}
	if first < 0 || strings.TrimSpace(lines[first]) != "{" {
		head := "# Kinko Gate: identity headers from clients are removed before forward_auth runs.\n{\n\t" + caddyOrder + "\n}\n\n" + imp + "\n\n"
		return head + s, true
	}
	depth, end := 0, -1
	for i := first; i < len(lines); i++ {
		depth += strings.Count(lines[i], "{") - strings.Count(lines[i], "}")
		if depth == 0 {
			end = i
			break
		}
	}
	if end < 0 {
		return s, false
	}
	out := slices.Clone(lines[:first+1])
	if !strings.Contains(strings.Join(lines[first:end+1], "\n"), caddyOrder) {
		out = append(out, "\t"+caddyOrder)
	}
	out = append(out, lines[first+1:end+1]...)
	out = append(out, "", imp)
	out = append(out, lines[end+1:]...)
	return strings.Join(out, "\n"), true
}

// ------------------------------------------------------------------ nginx

func setupNginx() ([]string, error) {
	os.MkdirAll("/etc/nginx/snippets", 0o755)
	httpConf, _ := nginxFiles.ReadFile("deploy/nginx/gate-http.conf")
	// Many setups already define $connection_upgrade; a second map breaks nginx.
	if out, _ := exec.Command("grep", "-rlE", `map +\$http_upgrade +\$connection_upgrade`, "/etc/nginx").Output(); len(bytes.TrimSpace(out)) > 0 && !bytes.Contains(out, []byte("kinko-gate")) {
		httpConf = regexp.MustCompile(`(?s)map \$http_upgrade \$connection_upgrade \{.*?\n\}\n`).ReplaceAll(httpConf, nil)
	}
	hostConf, _ := nginxFiles.ReadFile("deploy/nginx/gate-host.conf")
	protect, _ := nginxFiles.ReadFile("deploy/nginx/protect.conf")
	files := map[string][]byte{
		"/etc/nginx/conf.d/kinko-gate.conf":           httpConf,
		"/etc/nginx/snippets/kinko-gate-host.conf":    hostConf,
		"/etc/nginx/snippets/kinko-gate-protect.conf": protect,
	}
	var names []string
	for p, b := range files {
		if err := os.WriteFile(p, b, 0o644); err != nil {
			return nil, err
		}
		names = append(names, p)
	}
	slices.Sort(names)
	if err := run("nginx", "-t"); err != nil {
		for p := range files {
			os.Remove(p)
		}
		return nil, fmt.Errorf("nginx -t failed, files removed again: %v", err)
	}
	if exec.Command("systemctl", "is-active", "--quiet", "nginx").Run() == nil {
		run("systemctl", "reload", "nginx")
	}
	return names, nil
}

// ------------------------------------------------------------------ services

// serviceCommand adds and removes the hosts the gate protects. With a Caddy
// setup from init, a service with --upstream gets its Caddy site as well.
func serviceCommand(args []string) error {
	fs := flag.NewFlagSet("service", flag.ExitOnError)
	cfgPath := fs.String("c", defaultConfig, "config file")
	name := fs.String("name", "", "name shown in the signer app, e.g. Grafana")
	machine := fs.String("machine", "", "machine name shown in the signer app")
	groups := fs.String("groups", "admin", "groups that may use it, comma separated")
	upstream := fs.String("upstream", "", "address Caddy proxies to, e.g. 127.0.0.1:3000 (Caddy setups only)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: kinko-gate service list
       kinko-gate service add <host> [--name N] [--groups admin,team] [--upstream 127.0.0.1:3000]
       kinko-gate service rm <host>`)
		fs.PrintDefaults()
	}
	// Flags may come after the host as well.
	var pos []string
	rest := args
	for len(rest) > 0 {
		fs.Parse(rest)
		rest = fs.Args()
		if len(rest) > 0 {
			pos = append(pos, rest[0])
			rest = rest[1:]
		}
	}
	if len(pos) == 0 {
		fs.Usage()
		os.Exit(2)
	}
	if pos[0] == "list" {
		cfg, err := loadConfig(*cfgPath)
		if err != nil {
			return err
		}
		for i, s := range cfg.Services {
			kind := ""
			if i == 0 {
				kind = "(gate)"
			} else if s.Upstream != "" {
				kind = "→ " + s.Upstream
			}
			fmt.Printf("%-32s %-14s groups %-20s %s\n", s.Host, s.Name, strings.Join(s.Roles, ","), kind)
		}
		return nil
	}
	if len(pos) != 2 || (pos[0] != "add" && pos[0] != "rm") {
		fs.Usage()
		os.Exit(2)
	}
	host := strings.ToLower(strings.TrimSuffix(pos[1], "."))
	if !hostName.MatchString(host) {
		return fmt.Errorf("%q is not a host name", pos[1])
	}
	raw, err := readConfigFile(*cfgPath)
	if err != nil {
		return err
	}
	i := slices.IndexFunc(raw.Services, func(s Service) bool { return strings.EqualFold(s.Host, host) })
	if pos[0] == "add" {
		if *upstream != "" {
			if _, _, err := net.SplitHostPort(*upstream); err != nil {
				return fmt.Errorf("--upstream: host:port, e.g. 127.0.0.1:3000")
			}
			if raw.CaddyFile == "" {
				return fmt.Errorf("--upstream needs the Caddy setup of kinko-gate init --web caddy; else add the site to your web server yourself")
			}
		}
		s := Service{Host: host, Name: *name, Machine: *machine, Upstream: *upstream, Roles: splitList(*groups)}
		if i == 0 {
			return fmt.Errorf("%s is the gate's own host", host)
		}
		if i > 0 {
			raw.Services[i] = s
		} else {
			raw.Services = append(raw.Services, s)
		}
	} else {
		if i < 0 {
			return fmt.Errorf("%s is not a service of the gate", host)
		}
		if i == 0 {
			return fmt.Errorf("%s is the gate's own host and stays", host)
		}
		raw.Services = slices.Delete(raw.Services, i, i+1)
	}
	if err := writeConfig(*cfgPath+".new", raw); err != nil {
		return err
	}
	cfg, err := loadConfig(*cfgPath + ".new")
	if err != nil {
		os.Remove(*cfgPath + ".new")
		return err
	}
	if err := os.Rename(*cfgPath+".new", *cfgPath); err != nil {
		return err
	}
	if cfg.CaddyFile != "" {
		if err := setupCaddy(cfg); err != nil {
			return err
		}
	}
	if exec.Command("systemctl", "is-active", "--quiet", "kinko-gate").Run() == nil {
		if err := run("systemctl", "reload", "kinko-gate"); err != nil {
			return err
		}
	}
	if pos[0] == "add" {
		fmt.Printf("%s added (groups %s)", host, *groups)
		if *upstream != "" {
			fmt.Printf(", Caddy proxies it to %s", *upstream)
		}
		fmt.Println()
		if cfg.managed {
			fmt.Println("note: the web admin manages groups; change who may use it there")
		}
	} else {
		fmt.Println(host, "removed")
	}
	return nil
}

func splitList(s string) []string {
	var out []string
	for _, p := range strings.Split(s, ",") {
		if p = strings.TrimSpace(p); p != "" {
			out = append(out, p)
		}
	}
	return out
}

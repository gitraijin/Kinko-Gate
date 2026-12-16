package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
)

// Access is the part of the configuration that the web admin (/_gate/admin)
// manages: users, groups, and which groups may use which service and SSH host.
// Groups are the roles of the config. Once access.json exists, its users and
// group assignments replace those in config.json; services and SSH hosts
// themselves stay in config.json.
type Access struct {
	Users    []User              `json:"users"`
	Groups   []Group             `json:"groups"`
	Services map[string][]string `json:"services"` // service host → groups
	SSH      map[string][]string `json:"ssh"`      // SSH host name → groups
	Theme    string              `json:"theme,omitempty"`
	Updated  string              `json:"updated,omitempty"`
	By       string              `json:"by,omitempty"`
}

type Group struct {
	Name        string `json:"name"`
	Description string `json:"description,omitempty"`
}

var groupName = regexp.MustCompile(`^[a-z0-9][a-z0-9_-]{0,31}$`)

func (c *Config) accessPath() string {
	if c.AccessFile != "" {
		return c.AccessFile
	}
	return filepath.Join(c.StateDir, "access.json")
}

func readAccess(path string) (*Access, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	a := &Access{}
	if err := json.Unmarshal(b, a); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return a, nil
}

// applyAccess puts the users and group assignments of a into c.
func (c *Config) applyAccess(a *Access) {
	c.Users = slices.Clone(a.Users)
	for i := range c.Users {
		c.Users[i].Roles = slices.Clone(c.Users[i].Roles)
	}
	c.Groups = slices.Clone(a.Groups)
	for i := range c.Services {
		if g, ok := a.Services[strings.ToLower(c.Services[i].Host)]; ok {
			c.Services[i].Roles = slices.Clone(g)
		}
	}
	if c.SSH != nil {
		for name, h := range c.SSH.Hosts {
			if g, ok := a.SSH[name]; ok {
				h.Roles = slices.Clone(g)
				c.SSH.Hosts[name] = h
			}
		}
	}
	if a.Theme != "" {
		c.Theme = a.Theme
	}
	c.managed = true
}

// access is the current state as an Access document (also before access.json exists).
func (c *Config) access() *Access {
	a := &Access{Users: slices.Clone(c.Users), Services: map[string][]string{}, SSH: map[string][]string{}, Theme: c.Theme}
	for _, s := range c.Services {
		a.Services[s.Host] = slices.Clone(s.Roles)
	}
	if c.SSH != nil {
		for name, h := range c.SSH.Hosts {
			a.SSH[name] = slices.Clone(h.Roles)
		}
	}
	a.Groups = c.allGroups()
	return a
}

// allGroups: the declared groups plus every role used anywhere, sorted.
func (c *Config) allGroups() []Group {
	seen := map[string]*Group{}
	for _, g := range c.Groups {
		seen[g.Name] = &Group{Name: g.Name, Description: g.Description}
	}
	add := func(roles []string) {
		for _, r := range roles {
			if seen[r] == nil {
				seen[r] = &Group{Name: r}
			}
		}
	}
	add(c.adminRoles())
	for _, u := range c.Users {
		add(u.Roles)
	}
	for _, s := range c.Services {
		add(s.Roles)
	}
	if c.SSH != nil {
		for _, h := range c.SSH.Hosts {
			add(h.Roles)
		}
	}
	out := make([]Group, 0, len(seen))
	for _, g := range seen {
		out = append(out, *g)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (c *Config) adminRoles() []string {
	if len(c.AdminRoles) > 0 {
		return c.AdminRoles
	}
	return []string{"admin"}
}

func (c *Config) isAdmin(u *User) bool { return u != nil && hasAnyRole(u.Roles, c.adminRoles()) }

// withAccess returns a copy of c with a applied, checked like a loaded config.
func (c *Config) withAccess(a *Access) (*Config, error) {
	b, err := json.Marshal(c)
	if err != nil {
		return nil, err
	}
	n := &Config{}
	if err := json.Unmarshal(b, n); err != nil {
		return nil, err
	}
	n.applyAccess(a)
	if err := n.prepare(); err != nil {
		return nil, err
	}
	return n, nil
}

// validate checks an Access document sent by the admin page; me is the admin
// who sends it (they may not take away their own admin rights).
func (a *Access) validate(c *Config, me nostr.PubKey) error {
	if a.Theme == "" {
		a.Theme = c.Theme
	}
	if !slices.Contains(themes, a.Theme) {
		return fmt.Errorf("unknown design %q", a.Theme)
	}
	groups := map[string]bool{}
	for i := range a.Groups {
		g := &a.Groups[i]
		g.Name = strings.TrimSpace(g.Name)
		g.Description = strings.TrimSpace(g.Description)
		if !groupName.MatchString(g.Name) {
			return fmt.Errorf("group name %q: lowercase letters, digits, - and _ only", g.Name)
		}
		if groups[g.Name] {
			return fmt.Errorf("group %q twice", g.Name)
		}
		if len(g.Description) > 200 {
			return fmt.Errorf("group %q: description too long", g.Name)
		}
		groups[g.Name] = true
	}
	for _, r := range c.adminRoles() {
		if !groups[r] {
			return fmt.Errorf("the admin group %q cannot be removed", r)
		}
	}
	check := func(what string, roles []string) error {
		for _, r := range roles {
			if !groups[r] {
				return fmt.Errorf("%s: unknown group %q", what, r)
			}
		}
		return nil
	}
	names, keys := map[string]bool{}, map[nostr.PubKey]bool{}
	admins, meAdmin := 0, false
	for i := range a.Users {
		u := &a.Users[i]
		u.Name = strings.TrimSpace(u.Name)
		if u.Name == "" || len(u.Name) > 40 || strings.ContainsAny(u.Name, " \t\n\"'<>/\\") {
			return fmt.Errorf("user name %q: no spaces, quotes or slashes, at most 40 characters", u.Name)
		}
		if names[strings.ToLower(u.Name)] {
			return fmt.Errorf("user %q twice", u.Name)
		}
		names[strings.ToLower(u.Name)] = true
		pk, err := parsePubkey(u.Npub)
		if err != nil {
			return fmt.Errorf("user %q: %v", u.Name, err)
		}
		if keys[pk] {
			return fmt.Errorf("user %q: this npub belongs to another user", u.Name)
		}
		keys[pk] = true
		u.Npub = nip19.EncodeNpub(pk)
		slices.Sort(u.Roles)
		u.Roles = slices.Compact(u.Roles)
		if err := check("user "+u.Name, u.Roles); err != nil {
			return err
		}
		if hasAnyRole(u.Roles, c.adminRoles()) {
			admins++
			if pk == me {
				meAdmin = true
			}
		}
	}
	if admins == 0 {
		return fmt.Errorf("at least one user must stay in the admin group")
	}
	if !meAdmin {
		return fmt.Errorf("you cannot take away your own admin rights (another admin can)")
	}
	for host, roles := range a.Services {
		if c.service(host) == nil {
			return fmt.Errorf("unknown service %q (services are set in config.json)", host)
		}
		if err := check("service "+host, roles); err != nil {
			return err
		}
	}
	for host, roles := range a.SSH {
		if c.SSH == nil {
			return fmt.Errorf("SSH is not set up")
		}
		if _, ok := c.SSH.Hosts[host]; !ok {
			return fmt.Errorf("unknown SSH host %q", host)
		}
		if err := check("SSH host "+host, roles); err != nil {
			return err
		}
	}
	return nil
}

// changes describes the difference for the audit log and the signer approval.
func accessChanges(old, new *Access) []string {
	var out []string
	ou, nu := map[string]User{}, map[string]User{}
	for _, u := range old.Users {
		ou[u.Npub] = u
	}
	for _, u := range new.Users {
		nu[u.Npub] = u
	}
	for _, u := range new.Users {
		o, ok := ou[u.Npub]
		switch {
		case !ok:
			out = append(out, fmt.Sprintf("add user %s (%s)", u.Name, strings.Join(u.Roles, ",")))
		case o.Name != u.Name:
			out = append(out, fmt.Sprintf("rename user %s to %s", o.Name, u.Name))
		}
		if ok && !slices.Equal(sorted(o.Roles), sorted(u.Roles)) {
			out = append(out, fmt.Sprintf("user %s groups: %s", u.Name, strings.Join(u.Roles, ",")))
		}
	}
	for _, u := range old.Users {
		if _, ok := nu[u.Npub]; !ok {
			out = append(out, "remove user "+u.Name)
		}
	}
	og, ng := map[string]Group{}, map[string]Group{}
	for _, g := range old.Groups {
		og[g.Name] = g
	}
	for _, g := range new.Groups {
		ng[g.Name] = g
		if o, ok := og[g.Name]; !ok {
			out = append(out, "add group "+g.Name)
		} else if o.Description != g.Description {
			out = append(out, "describe group "+g.Name)
		}
	}
	for _, g := range old.Groups {
		if _, ok := ng[g.Name]; !ok {
			out = append(out, "remove group "+g.Name)
		}
	}
	diffMap := func(kind string, o, n map[string][]string) {
		keys := []string{}
		for k := range n {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			if !slices.Equal(sorted(o[k]), sorted(n[k])) {
				out = append(out, fmt.Sprintf("%s %s: %s", kind, k, strings.Join(sorted(n[k]), ",")))
			}
		}
	}
	diffMap("service", old.Services, new.Services)
	diffMap("ssh", old.SSH, new.SSH)
	if new.Theme != "" && new.Theme != old.Theme {
		out = append(out, "design "+new.Theme)
	}
	return out
}

func sorted(s []string) []string {
	c := slices.Clone(s)
	slices.Sort(c)
	return c
}

// ------------------------------------------------------------------ HTTP

// adminUser returns the logged-in admin, or writes an error.
func (g *gate) adminUser(w http.ResponseWriter, r *http.Request) (*Session, *User, bool) {
	s, u := g.currentSession(r)
	if u == nil {
		writeJSON(w, 401, map[string]string{"error": "not logged in"})
		return nil, nil, false
	}
	if !g.adminHere(r) {
		writeJSON(w, 403, map[string]string{"error": "the web admin is not reachable here"})
		return nil, nil, false
	}
	if !g.cfg().isAdmin(u) {
		writeJSON(w, 403, map[string]string{"error": "only admins may manage users"})
		return nil, nil, false
	}
	if r.Method != http.MethodGet && (r.Header.Get("X-Kinko-Gate") != "admin" || !strings.HasPrefix(r.Header.Get("Content-Type"), "application/json")) {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return nil, nil, false
	}
	return s, u, true
}

func (g *gate) handleAdminPage(w http.ResponseWriter, r *http.Request) {
	if !g.adminHere(r) {
		http.Error(w, "The web admin of this gate is not reachable here.", http.StatusNotFound)
		return
	}
	if _, u := g.currentSession(r); u == nil {
		http.Redirect(w, r, "/_gate/login?rd=/_gate/admin", http.StatusFound)
		return
	}
	g.page(w, "web/admin.html")
}

func (g *gate) handleAdminGet(w http.ResponseWriter, r *http.Request) {
	_, me, ok := g.adminUser(w, r)
	if !ok {
		return
	}
	writeJSON(w, 200, g.adminView(me))
}

func (g *gate) adminView(me *User) map[string]any {
	cfg := g.cfg()
	a := cfg.access()
	sessions := map[string]int{}
	g.state.mu.Lock()
	now := time.Now().Unix()
	for _, s := range g.state.Sessions {
		if s.Expires > now {
			sessions[s.User]++
		}
	}
	g.state.mu.Unlock()
	users := []map[string]any{}
	for _, u := range cfg.Users {
		l := g.state.linkByUser(u.pubkey)
		users = append(users, map[string]any{
			"name": u.Name, "npub": u.Npub, "groups": u.Roles,
			"paired": l != nil, "online": l != nil && g.relay.online(u.pubkey),
			"last_used": linkUsed(l), "sessions": sessions[u.pubkey.Hex()],
		})
	}
	services := []map[string]any{}
	for _, s := range cfg.Services {
		services = append(services, map[string]any{"host": s.Host, "name": s.Name, "machine": s.Machine})
	}
	ssh := []map[string]any{}
	if cfg.SSH != nil {
		names := []string{}
		for n := range cfg.SSH.Hosts {
			names = append(names, n)
		}
		sort.Strings(names)
		for _, n := range names {
			ssh = append(ssh, map[string]any{"host": n, "logins": cfg.SSH.Hosts[n].Logins})
		}
	}
	out := map[string]any{
		"me": me.Name, "my_npub": me.Npub, "admin_groups": cfg.adminRoles(), "name": cfg.Name,
		"users": users, "groups": a.Groups, "service_groups": a.Services, "ssh_groups": a.SSH,
		"services": services, "ssh": ssh, "managed": cfg.managed,
		"theme": cfg.Theme, "themes": themes, "ignored_config_users": ignored(cfg),
	}
	if cur, _ := readAccess(cfg.accessPath()); cur != nil {
		out["updated"], out["updated_by"] = cur.Updated, cur.By
	}
	return out
}

func linkUsed(l *Link) int64 {
	if l == nil {
		return 0
	}
	return max(l.LastUsed, l.Created)
}

// handleAdminSave takes the whole Access document. The change has to be approved
// in the admin's signer app, so a stolen cookie alone cannot add users.
func (g *gate) handleAdminSave(w http.ResponseWriter, r *http.Request) {
	_, me, ok := g.adminUser(w, r)
	if !ok {
		return
	}
	var a Access
	if err := json.NewDecoder(http.MaxBytesReader(w, r.Body, 256<<10)).Decode(&a); err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	cfg := g.cfg()
	if a.Services == nil {
		a.Services = map[string][]string{}
	}
	if a.SSH == nil {
		a.SSH = map[string][]string{}
	}
	if err := a.validate(cfg, me.pubkey); err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	old := cfg.access()
	changes := accessChanges(old, &a)
	if len(changes) == 0 {
		writeJSON(w, 200, g.adminView(me))
		return
	}
	next, err := cfg.withAccess(&a)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": err.Error()})
		return
	}
	link := g.state.linkByUser(me.pubkey)
	if link == nil {
		writeJSON(w, 409, map[string]string{"error": "pair a signer app first: changes are approved there"})
		return
	}
	ip := g.clientIP(r)
	host := g.publicHost(r)
	// The signer app must show every change: a change list too long to show whole
	// could hide one behind many harmless ones, so it is refused instead of cut.
	summary := strings.Join(changes, "; ")
	if len(summary) > 600 {
		writeJSON(w, 400, map[string]string{"error": fmt.Sprintf("%d changes are too many to show in the signer app at once; save them in smaller steps", len(changes))})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 170*time.Second)
	defer cancel()
	ev, err := g.signer.approve(ctx, link, approval{
		Action: "admin", Target: "admin@" + host, From: ip,
		Content: cfg.Name + " admin – " + host + " – " + summary + " – from " + ip,
		Extra:   nostr.Tags{{"service", cfg.Name + " admin"}},
	})
	if err != nil {
		g.audit("admin_denied", me.Name, me.pubkey.Hex(), ip, summary+": "+err.Error())
		writeJSON(w, 403, map[string]string{"error": errText(err)})
		return
	}
	a.Updated = time.Now().UTC().Format(time.RFC3339)
	a.By = me.Name
	if err := writeAccess(cfg.accessPath(), &a); err != nil {
		writeJSON(w, 500, map[string]string{"error": err.Error()})
		return
	}
	g.conf.Store(next)
	// Removed users: no sessions, no signer link.
	for _, u := range old.Users {
		if pk, err := parsePubkey(u.Npub); err == nil && next.user(pk) == nil {
			g.state.dropUserSessions(pk.Hex())
			g.state.removeLinks(pk.Hex())
		}
	}
	for _, c := range changes {
		g.audit("admin_change", me.Name, me.pubkey.Hex(), ip, c+" (event "+ev.ID.Hex()+")")
	}
	writeJSON(w, 200, g.adminView(me))
}

// handleAdminEndSessions ends all browser sessions of one user.
func (g *gate) handleAdminEndSessions(w http.ResponseWriter, r *http.Request) {
	_, me, ok := g.adminUser(w, r)
	if !ok {
		return
	}
	var req struct {
		Npub string `json:"npub"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 4096)).Decode(&req) != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	pk, err := parsePubkey(req.Npub)
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "bad npub"})
		return
	}
	n := g.state.dropUserSessions(pk.Hex())
	g.audit("admin_sessions_ended", me.Name, me.pubkey.Hex(), g.clientIP(r), fmt.Sprintf("%s: %d session(s)", g.userName(pk.Hex()), n))
	writeJSON(w, 200, g.adminView(me))
}

func writeAccess(path string, a *Access) error {
	b, err := json.MarshalIndent(a, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o600); err != nil {
		return err
	}
	// "kinko-gate user" runs as root: keep the file owned like its directory.
	if st, err := os.Stat(filepath.Dir(path)); err == nil && os.Geteuid() == 0 {
		if sys, ok := st.Sys().(*syscall.Stat_t); ok {
			os.Chown(tmp, int(sys.Uid), int(sys.Gid))
		}
	}
	return os.Rename(tmp, path)
}

func ignored(c *Config) int {
	if c.managed {
		return c.fileUsers
	}
	return 0
}

// adminHere: the web admin answers only on the admin host (the gate's own), and
// only to clients allowed by admin_access. A session of another protected app
// (same browser, other host) therefore never reaches it, not even when that app
// or its upstream is compromised.
func (g *gate) adminHere(r *http.Request) bool {
	cfg := g.cfg()
	return cfg.AdminHost != "" && g.publicHost(r) == cfg.AdminHost && cfg.adminReachable(net.ParseIP(g.clientIP(r)))
}

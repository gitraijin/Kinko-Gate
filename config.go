package main

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"slices"
	"strings"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip19"
)

// Config is the server configuration (JSON). It is re-read on SIGHUP.
type Config struct {
	// Listen is the address of the HTTP server; nginx proxies to it.
	Listen string `json:"listen"`
	// RelayURLs are the URLs under which signer apps reach the built-in relay
	// (e.g. one name for the tailnet, one for a LAN). All are offered when pairing.
	RelayURLs []string `json:"relay_urls"`
	// AllowedNetworks may reach the gate at all (loopback always may). Networks
	// managed with "kinko-gate net" come from NetworksFile and are added to these.
	AllowedNetworks []string `json:"allowed_networks"`
	NetworksFile    string   `json:"networks_file"`
	// NftSet ("family table set") is kept in step with the networks file by
	// "kinko-gate net", so the firewall opens the gate port for those networks.
	NftSet string `json:"nft_set,omitempty"`
	// StateDir holds state.json (links, sessions) and audit.log.
	StateDir string `json:"state_dir"`
	// Name is shown in signer apps and on the login page.
	Name string `json:"name"`
	// Theme is the design of the login page, the web admin and the session bar
	// (see themes). The web admin can change it; then access.json holds it.
	Theme string `json:"theme,omitempty"`
	// SessionHours is how long a browser login lasts.
	SessionHours int `json:"session_hours"`
	// ApprovalKind is the event kind the signer is asked to sign. It must be a kind
	// the signer never signs without asking (NIP-98's 27235 is auto-approved by many).
	ApprovalKind int `json:"approval_kind"`
	// TrustedProxies may set X-Gate-Host to name the host they protect.
	TrustedProxies []string `json:"trusted_proxies"`

	Users    []User     `json:"users"`
	Services []Service  `json:"services"`
	SSH      *SSHConfig `json:"ssh,omitempty"`

	// Groups (the roles above) with a description; roles used anywhere count as
	// groups too. AdminRoles may use the web admin (default ["admin"]).
	Groups     []Group  `json:"groups,omitempty"`
	AdminRoles []string `json:"admin_roles,omitempty"`
	// AdminAccess says from where the web admin answers: "local" (default: loopback,
	// private networks, the tailnet and AdminNetworks), "all", or "off".
	AdminAccess   string   `json:"admin_access,omitempty"`
	AdminNetworks []string `json:"admin_networks,omitempty"`
	// AdminHost is the only host the web admin answers on (default: the first
	// service, the gate's own host). Sessions of other protected apps never reach it.
	AdminHost string `json:"admin_host,omitempty"`
	// AccessFile is written by the web admin (default <state_dir>/access.json).
	// Once it exists, its users and group assignments replace those above.
	AccessFile string `json:"access_file,omitempty"`
	// CaddyFile is the Caddy file that "kinko-gate init --web caddy" set up: the
	// gate site and every service with an upstream. It is rewritten on changes.
	CaddyFile string `json:"caddy_file,omitempty"`

	managed   bool
	fileUsers int // users in config.json (ignored once access.json exists)
	adminNets []*net.IPNet
	users     map[nostr.PubKey]*User
	proxies   []*net.IPNet
	allowed   []*net.IPNet
	networks  []Network
}

// Network is a private network that was allowed with "kinko-gate net add".
type Network struct {
	CIDR  string `json:"cidr"`
	Name  string `json:"name"`
	Added string `json:"added"`
}

type User struct {
	Name  string   `json:"name"`
	Npub  string   `json:"npub"`
	Roles []string `json:"roles"`

	pubkey nostr.PubKey
}

// Service is a host behind the gate and the roles that may use it.
type Service struct {
	Host  string   `json:"host"`
	Roles []string `json:"roles"`
	// Name ("Grafana") and Machine ("monitor01") are shown in the signer app, so
	// the approval and its log entry say what was logged in to.
	Name    string `json:"name,omitempty"`
	Machine string `json:"machine,omitempty"`
	// Upstream is the address the generated Caddy site proxies to (127.0.0.1:3000);
	// only for services added with "kinko-gate service add --upstream".
	Upstream string `json:"upstream,omitempty"`
}

type SSHConfig struct {
	CAKey           string             `json:"ca_key"`
	ValidityMinutes int                `json:"validity_minutes"`
	SourceAddresses []string           `json:"source_addresses,omitempty"`
	Hosts           map[string]SSHHost `json:"hosts"`
	// KeysFile lists the registered SSH keys (devices) per user, managed with
	// "kinko-gate key". When set, only registered keys get certificates.
	KeysFile string `json:"keys_file,omitempty"`

	keys []SSHKey
}

// SSHKey is a device key a user registered with "kinko-gate key add".
type SSHKey struct {
	User        string `json:"user"`
	Name        string `json:"name"`
	Fingerprint string `json:"fingerprint"`
	Key         string `json:"key"`
	Added       string `json:"added"`
}

// registeredKey returns the registered key of user with this fingerprint.
func (s *SSHConfig) registeredKey(user, fp string) *SSHKey {
	for i := range s.keys {
		if s.keys[i].User == user && s.keys[i].Fingerprint == fp {
			return &s.keys[i]
		}
	}
	return nil
}

func readKeys(path string) ([]SSHKey, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []SSHKey
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return list, nil
}

// SSHHost is a machine that trusts the CA. Certificates carry the principal
// "<login>@<host name>", so each host's AuthorizedPrincipalsFile decides alone.
type SSHHost struct {
	Address string   `json:"address"`
	Logins  []string `json:"logins"`
	Roles   []string `json:"roles"`
}

func loadConfig(path string) (*Config, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	c := &Config{Listen: "127.0.0.1:8091", Name: "Kinko Gate", SessionHours: 12, ApprovalKind: 21027, StateDir: "/var/lib/kinko-gate"}
	dec := json.NewDecoder(strings.NewReader(string(b)))
	dec.DisallowUnknownFields()
	if err := dec.Decode(c); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	c.fileUsers = len(c.Users)
	a, err := readAccess(c.accessPath())
	if err != nil {
		return nil, err
	}
	if a != nil {
		c.applyAccess(a)
	}
	return c, c.prepare()
}

func parseNets(list []string) ([]*net.IPNet, error) {
	var out []*net.IPNet
	for _, p := range list {
		if !strings.Contains(p, "/") {
			if strings.Contains(p, ":") {
				p += "/128"
			} else {
				p += "/32"
			}
		}
		_, n, err := net.ParseCIDR(p)
		if err != nil {
			return nil, err
		}
		out = append(out, n)
	}
	return out, nil
}

func readNetworks(path string) ([]Network, error) {
	b, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var list []Network
	if err := json.Unmarshal(b, &list); err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return list, nil
}

func (c *Config) prepare() error {
	var err error
	if len(c.RelayURLs) == 0 {
		return fmt.Errorf("relay_urls is empty")
	}
	for _, r := range c.RelayURLs {
		u, err := url.Parse(r)
		if err != nil || (u.Scheme != "wss" && u.Scheme != "ws") || u.Host == "" {
			return fmt.Errorf("relay_urls: %q is not a ws:// or wss:// URL", r)
		}
	}
	if c.Theme == "" {
		c.Theme = defaultTheme
	}
	if !slices.Contains(themes, c.Theme) {
		return fmt.Errorf("theme %q: one of %s", c.Theme, strings.Join(themes, ", "))
	}
	if c.AdminAccess == "" {
		c.AdminAccess = "local"
	}
	if !slices.Contains(adminAccessModes, c.AdminAccess) {
		return fmt.Errorf("admin_access %q: one of %s", c.AdminAccess, strings.Join(adminAccessModes, ", "))
	}
	c.AdminHost = strings.ToLower(c.AdminHost)
	if c.AdminHost == "" && len(c.Services) > 0 {
		c.AdminHost = strings.ToLower(c.Services[0].Host)
	}
	if c.adminNets, err = parseNets(c.AdminNetworks); err != nil {
		return fmt.Errorf("admin_networks: %w", err)
	}
	if c.ApprovalKind == 27235 || c.ApprovalKind == 22242 || c.ApprovalKind == 24133 {
		return fmt.Errorf("approval_kind %d is signed without asking by common signers; use a dedicated kind", c.ApprovalKind)
	}
	c.users = map[nostr.PubKey]*User{}
	for i := range c.Users {
		usr := &c.Users[i]
		pk, err := parsePubkey(usr.Npub)
		if err != nil {
			return fmt.Errorf("user %q: %w", usr.Name, err)
		}
		if usr.Name == "" {
			return fmt.Errorf("user %s has no name", usr.Npub)
		}
		usr.pubkey = pk
		c.users[pk] = usr
	}
	if c.proxies, err = parseNets(c.TrustedProxies); err != nil {
		return fmt.Errorf("trusted_proxies: %w", err)
	}
	if c.allowed, err = parseNets(c.AllowedNetworks); err != nil {
		return fmt.Errorf("allowed_networks: %w", err)
	}
	if c.NetworksFile != "" {
		c.networks, err = readNetworks(c.NetworksFile)
		if err != nil {
			return err
		}
		for _, n := range c.networks {
			_, ipn, err := net.ParseCIDR(n.CIDR)
			if err != nil {
				return fmt.Errorf("%s: %w", c.NetworksFile, err)
			}
			c.allowed = append(c.allowed, ipn)
		}
	}
	for i := range c.Services {
		c.Services[i].Host = strings.ToLower(c.Services[i].Host)
	}
	if c.SSH != nil {
		if c.SSH.ValidityMinutes <= 0 {
			c.SSH.ValidityMinutes = 10
		}
		if c.SSH.KeysFile != "" {
			if c.SSH.keys, err = readKeys(c.SSH.KeysFile); err != nil {
				return err
			}
		}
		for name, h := range c.SSH.Hosts {
			if name == "" || strings.ContainsAny(name, "@ ,") || len(h.Logins) == 0 {
				return fmt.Errorf("ssh host %q: needs a plain name and at least one login", name)
			}
		}
	}
	return nil
}

// themes are the designs of the gate's pages (web/themes.css), the same as
// RaijinNews offers plus the gold Kinko design.
var themes = []string{"kinko", "raijin", "light", "read", "fujin", "sakura", "ocean", "cyber"}

const defaultTheme = "kinko"

func parsePubkey(s string) (nostr.PubKey, error) {
	s = strings.TrimSpace(s)
	if strings.HasPrefix(s, "npub1") {
		prefix, v, err := nip19.Decode(s)
		if err != nil || prefix != "npub" {
			return nostr.ZeroPK, fmt.Errorf("invalid npub")
		}
		return v.(nostr.PubKey), nil
	}
	return nostr.PubKeyFromHex(s)
}

func (c *Config) user(pk nostr.PubKey) *User { return c.users[pk] }

func hasAnyRole(have, want []string) bool {
	for _, r := range want {
		if slices.Contains(have, r) {
			return true
		}
	}
	return false
}

// service returns the configured service for host, or nil.
func (c *Config) service(host string) *Service {
	host = strings.ToLower(host)
	for i := range c.Services {
		if c.Services[i].Host == host {
			return &c.Services[i]
		}
	}
	return nil
}

// mayUse says whether user may open host.
func (c *Config) mayUse(u *User, host string) bool {
	s := c.service(host)
	return u != nil && s != nil && hasAnyRole(u.Roles, s.Roles)
}

// reachable says whether a client at ip may use the gate at all.
func (c *Config) reachable(ip net.IP) bool {
	if ip == nil {
		return false
	}
	if ip.IsLoopback() {
		return true
	}
	for _, n := range c.allowed {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

// relayURLFor picks the configured relay URL whose host matches (for NIP-42).
func (c *Config) relayURLFor(host string) string {
	for _, r := range c.RelayURLs {
		if u, _ := url.Parse(r); u != nil && strings.EqualFold(u.Host, host) {
			return r
		}
	}
	return c.RelayURLs[0]
}

func (c *Config) trustedProxy(ip net.IP) bool {
	for _, n := range c.proxies {
		if n.Contains(ip) {
			return true
		}
	}
	return false
}

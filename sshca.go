package main

import (
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"slices"
	"strings"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"golang.org/x/crypto/ssh"
)

// SSH: the CLI on an admin machine sends a public key and the wanted login; the
// user approves in the signer app; the gate's CA signs a short-lived certificate
// with the single principal "<login>@<host>". Hosts trust the CA with
// TrustedUserCAKeys and list the principals per account in AuthorizedPrincipalsFile.

type sshRequest struct {
	id      string
	created time.Time

	mu      sync.Mutex
	status  string // approve, ok, error
	msg     string
	cert    string
	until   time.Time
	fetched bool
}

var (
	sshMu   sync.Mutex
	sshReqs = map[string]*sshRequest{}
)

func (g *gate) handleSSHStart(w http.ResponseWriter, r *http.Request) {
	var req struct {
		Npub   string `json:"npub"`
		Host   string `json:"host"`
		Login  string `json:"login"`
		Pubkey string `json:"pubkey"`
	}
	if json.NewDecoder(http.MaxBytesReader(w, r.Body, 8192)).Decode(&req) != nil {
		writeJSON(w, 400, map[string]string{"error": "bad request"})
		return
	}
	cfg := g.cfg()
	ip := g.clientIP(r)
	if cfg.SSH == nil {
		writeJSON(w, 404, map[string]string{"error": "ssh certificates are not enabled"})
		return
	}
	host, ok := cfg.SSH.Hosts[req.Host]
	if !ok {
		writeJSON(w, 404, map[string]string{"error": "unknown host " + req.Host})
		return
	}
	if req.Login == "" {
		req.Login = host.Logins[0]
	}
	if !slices.Contains(host.Logins, req.Login) {
		writeJSON(w, 403, map[string]string{"error": "login " + req.Login + " is not offered on " + req.Host})
		return
	}
	pk, err := parsePubkey(req.Npub)
	u := cfg.user(pk)
	if err != nil || u == nil || !hasAnyRole(u.Roles, host.Roles) {
		g.audit("ssh_denied", "", req.Npub, ip, req.Login+"@"+req.Host)
		writeJSON(w, 403, map[string]string{"error": "this account may not log in to " + req.Host})
		return
	}
	key, _, _, _, err := ssh.ParseAuthorizedKey([]byte(req.Pubkey))
	if err != nil {
		writeJSON(w, 400, map[string]string{"error": "invalid ssh public key"})
		return
	}
	if _, isCert := key.(*ssh.Certificate); isCert {
		writeJSON(w, 400, map[string]string{"error": "send a plain public key, not a certificate"})
		return
	}
	fp := ssh.FingerprintSHA256(key)
	keyName := ""
	if cfg.SSH.KeysFile != "" {
		rk := cfg.SSH.registeredKey(u.Name, fp)
		if rk == nil {
			g.audit("ssh_denied", u.Name, u.pubkey.Hex(), ip, req.Login+"@"+req.Host+": unregistered key "+fp)
			writeJSON(w, 403, map[string]string{"error": "this ssh key (" + fp + ") is not registered for " + u.Name, "unregistered": "1"})
			return
		}
		keyName = rk.Name
	}
	link := g.state.linkByUser(pk)
	if link == nil {
		writeJSON(w, 409, map[string]string{"error": "no signer app is paired for this account; log in once in a browser first"})
		return
	}
	done, why := g.push.start(pk.Hex())
	if why != "" {
		g.audit("ssh_limited", u.Name, u.pubkey.Hex(), ip, req.Login+"@"+req.Host+": "+why)
		writeJSON(w, 429, map[string]string{"error": why})
		return
	}
	sr := &sshRequest{id: randomHex(24), created: time.Now(), status: "approve"}
	sshMu.Lock()
	for id, o := range sshReqs {
		if time.Since(o.created) > 10*time.Minute {
			delete(sshReqs, id)
		}
	}
	sshReqs[sr.id] = sr
	sshMu.Unlock()

	principal := req.Login + "@" + req.Host
	device := fp
	if keyName != "" {
		device = "\"" + keyName + "\" " + fp
	}
	go func() {
		defer done()
		ctx, cancel := context.WithTimeout(context.Background(), 170*time.Second)
		defer cancel()
		ev, err := g.signer.approve(ctx, link, approval{
			Action: "ssh", Target: principal, From: ip,
			Content: fmt.Sprintf("SSH %s – login from %s – key %s", principal, ip, device),
			Extra:   nostr.Tags{{"machine", req.Host}, {"login", req.Login}, {"key", fp}},
		})
		if err != nil {
			g.audit("ssh_failed", u.Name, u.pubkey.Hex(), ip, principal+": "+err.Error())
			sr.mu.Lock()
			sr.status, sr.msg = "error", errText(err)
			sr.mu.Unlock()
			return
		}
		g.state.touchLink(link)
		cert, until, err := g.signCert(key, u, principal, ev.ID.Hex())
		sr.mu.Lock()
		defer sr.mu.Unlock()
		if err != nil {
			g.audit("ssh_failed", u.Name, u.pubkey.Hex(), ip, principal+": "+err.Error())
			sr.status, sr.msg = "error", "The gate could not sign the certificate."
			return
		}
		g.audit("ssh_cert", u.Name, u.pubkey.Hex(), ip, fmt.Sprintf("%s key %s until %s event %s", principal, fp, until.UTC().Format(time.RFC3339), ev.ID.Hex()))
		sr.status, sr.cert, sr.until = "ok", cert, until
	}()
	writeJSON(w, 200, map[string]string{"id": sr.id, "principal": principal, "fingerprint": fp, "address": host.Address})
}

func (g *gate) handleSSHPoll(w http.ResponseWriter, r *http.Request) {
	sshMu.Lock()
	sr := sshReqs[r.URL.Query().Get("id")]
	sshMu.Unlock()
	if sr == nil {
		writeJSON(w, 404, map[string]string{"error": "unknown request"})
		return
	}
	deadline := time.Now().Add(20 * time.Second)
	for {
		sr.mu.Lock()
		st := sr.status
		sr.mu.Unlock()
		if st != "approve" || time.Now().After(deadline) {
			break
		}
		select {
		case <-r.Context().Done():
			return
		case <-time.After(400 * time.Millisecond):
		}
	}
	sr.mu.Lock()
	defer sr.mu.Unlock()
	out := map[string]any{"status": sr.status, "message": sr.msg}
	if sr.status == "ok" {
		if sr.fetched {
			writeJSON(w, 410, map[string]string{"error": "already fetched"})
			return
		}
		sr.fetched = true
		out["cert"] = sr.cert
		out["valid_until"] = sr.until.Unix()
	}
	writeJSON(w, 200, out)
}

func (g *gate) signCert(key ssh.PublicKey, u *User, principal, eventID string) (string, time.Time, error) {
	cfg := g.cfg().SSH
	b, err := os.ReadFile(cfg.CAKey)
	if err != nil {
		return "", time.Time{}, err
	}
	ca, err := ssh.ParsePrivateKey(b)
	if err != nil {
		return "", time.Time{}, err
	}
	var serial [8]byte
	rand.Read(serial[:])
	now := time.Now()
	until := now.Add(time.Duration(cfg.ValidityMinutes) * time.Minute)
	perms := ssh.Permissions{Extensions: map[string]string{"permit-pty": ""}}
	if len(cfg.SourceAddresses) > 0 {
		perms.CriticalOptions = map[string]string{"source-address": strings.Join(cfg.SourceAddresses, ",")}
	}
	cert := &ssh.Certificate{
		Key:             key,
		Serial:          binary.BigEndian.Uint64(serial[:]),
		CertType:        ssh.UserCert,
		KeyId:           fmt.Sprintf("%s %s event:%s", u.Name, u.Npub, eventID[:16]),
		ValidPrincipals: []string{principal},
		ValidAfter:      uint64(now.Add(-time.Minute).Unix()),
		ValidBefore:     uint64(until.Unix()),
		Permissions:     perms,
	}
	if err := cert.SignCert(rand.Reader, ca); err != nil {
		return "", time.Time{}, err
	}
	return string(ssh.MarshalAuthorizedKey(cert)), until, nil
}

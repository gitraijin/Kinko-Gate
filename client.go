package main

import (
	"bytes"
	"context"
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
)

// "kinko-gate ssh <host>" asks the gate for a short-lived certificate (approved
// in the signer app) and then runs ssh with it.

type clientConfig struct {
	URL     string `json:"url"`     // https://mgmt.raijinhub.com
	Connect string `json:"connect"` // optional host:port to dial instead (TLS name stays the URL's)
	Npub    string `json:"npub"`
}

func sshCommand(args []string) error {
	fs := flag.NewFlagSet("ssh", flag.ExitOnError)
	login := fs.String("l", "", "login name (default: the host's first login)")
	cfgPath := fs.String("c", filepath.Join(userConfigDir(), "kinko-gate", "client.json"), "client config")
	keyPath := fs.String("i", filepath.Join(homeDir(), ".ssh", "kinko-gate_ed25519"), "ssh key to certify (created if missing)")
	only := fs.Bool("cert-only", false, "fetch the certificate, do not run ssh")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, "usage: kinko-gate ssh [flags] <host> [ssh arguments...]")
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() < 1 {
		fs.Usage()
		os.Exit(2)
	}
	host := fs.Arg(0)
	var cc clientConfig
	b, err := os.ReadFile(*cfgPath)
	if err != nil {
		return fmt.Errorf("%w\nwrite it like: {\"url\": \"https://mgmt.example.com\", \"npub\": \"npub1...\"}", err)
	}
	if err := json.Unmarshal(b, &cc); err != nil {
		return fmt.Errorf("%s: %w", *cfgPath, err)
	}
	if _, err := os.Stat(*keyPath); os.IsNotExist(err) {
		out, err := exec.Command("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-C", "kinko-gate", "-f", *keyPath).CombinedOutput()
		if err != nil {
			return fmt.Errorf("ssh-keygen: %s", out)
		}
	}
	pub, err := os.ReadFile(*keyPath + ".pub")
	if err != nil {
		return err
	}
	certPath := *keyPath + "-cert.pub"
	client := gateClient(cc)

	var start struct {
		ID, Principal, Fingerprint, Address, Error, Unregistered string
	}
	body, _ := json.Marshal(map[string]string{"npub": cc.Npub, "host": host, "login": *login, "pubkey": string(pub)})
	if err := postJSON(client, cc.URL+"/_gate/api/ssh", body, &start); err != nil {
		return err
	}
	if start.Unregistered != "" {
		return fmt.Errorf("%s\nregister it on the gate host:\n  sudo kinko-gate key add <user> '%s' %s", start.Error, strings.TrimSpace(string(pub)), shortHostname())
	}
	if start.Error != "" {
		return fmt.Errorf("%s", start.Error)
	}
	fmt.Fprintf(os.Stderr, "Approve \"SSH login %s\" in your signer app (key %s) ...\n", start.Principal, start.Fingerprint)
	deadline := time.Now().Add(3 * time.Minute)
	for {
		var poll struct {
			Status, Message, Cert, Error string
			ValidUntil                   int64 `json:"valid_until"`
		}
		if err := getJSON(client, cc.URL+"/_gate/api/ssh?id="+url.QueryEscape(start.ID), &poll); err != nil {
			return err
		}
		if poll.Error != "" {
			return fmt.Errorf("%s", poll.Error)
		}
		switch poll.Status {
		case "ok":
			if err := os.WriteFile(certPath, []byte(poll.Cert), 0o644); err != nil {
				return err
			}
			fmt.Fprintf(os.Stderr, "Certificate valid until %s.\n", time.Unix(poll.ValidUntil, 0).Format("15:04:05"))
		case "error":
			return fmt.Errorf("%s", poll.Message)
		default:
			if time.Now().After(deadline) {
				return fmt.Errorf("no approval in time")
			}
			continue
		}
		break
	}
	if *only {
		return nil
	}
	addr := start.Address
	if addr == "" {
		addr = host
	}
	user := *login
	if user == "" {
		user = principalLogin(certPath)
	}
	sshArgs := []string{"ssh", "-o", "IdentitiesOnly=yes", "-o", "IdentityFile=" + *keyPath, "-o", "CertificateFile=" + certPath, "-l", user, addr}
	sshArgs = append(sshArgs, fs.Args()[1:]...)
	bin, err := exec.LookPath("ssh")
	if err != nil {
		return err
	}
	return syscall.Exec(bin, sshArgs, os.Environ())
}

// principalLogin reads "<login>@<host>" from the certificate.
func principalLogin(certPath string) string {
	b, err := os.ReadFile(certPath)
	if err != nil {
		return ""
	}
	k, _, _, _, err := ssh.ParseAuthorizedKey(b)
	if err != nil {
		return ""
	}
	if c, ok := k.(*ssh.Certificate); ok && len(c.ValidPrincipals) > 0 {
		p := c.ValidPrincipals[0]
		if i := slices.Index([]byte(p), '@'); i > 0 {
			return p[:i]
		}
	}
	return ""
}

func gateClient(cc clientConfig) *http.Client {
	tr := http.DefaultTransport.(*http.Transport).Clone()
	if cc.Connect != "" {
		d := &net.Dialer{Timeout: 10 * time.Second}
		tr.DialContext = func(ctx context.Context, network, _ string) (net.Conn, error) {
			return d.DialContext(ctx, network, cc.Connect)
		}
	}
	return &http.Client{Transport: tr, Timeout: 40 * time.Second}
}

func postJSON(c *http.Client, u string, body []byte, out any) error {
	resp, err := c.Post(u, "application/json", bytes.NewReader(body))
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return decodeResp(resp, out)
}

func getJSON(c *http.Client, u string, out any) error {
	resp, err := c.Get(u)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	return decodeResp(resp, out)
}

func decodeResp(resp *http.Response, out any) error {
	if err := json.NewDecoder(resp.Body).Decode(out); err != nil {
		return fmt.Errorf("gate answered %s", resp.Status)
	}
	return nil
}

func shortHostname() string {
	h, _ := os.Hostname()
	if i := strings.IndexByte(h, '.'); i > 0 {
		h = h[:i]
	}
	return h
}

func homeDir() string {
	h, _ := os.UserHomeDir()
	return h
}

func userConfigDir() string {
	d, err := os.UserConfigDir()
	if err != nil {
		return filepath.Join(homeDir(), ".config")
	}
	return d
}

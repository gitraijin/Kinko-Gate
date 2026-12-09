package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"time"

	"golang.org/x/crypto/ssh"
)

// "kinko-gate key" manages the SSH keys (devices) registered per user.

func keyCommand(args []string) error {
	fs := flag.NewFlagSet("key", flag.ExitOnError)
	cfgPath := fs.String("c", defaultConfig, "config file")
	reload := fs.Bool("reload", true, "reload the gate service afterwards")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: kinko-gate key [flags] list [user]
       kinko-gate key [flags] add <user> <public key or .pub file> [device name...]
       kinko-gate key [flags] rm <user> <fingerprint or device name>`)
		fs.PrintDefaults()
	}
	fs.Parse(args)
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		os.Exit(2)
	}
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.SSH == nil || cfg.SSH.KeysFile == "" {
		return fmt.Errorf("ssh.keys_file is not set in %s", *cfgPath)
	}
	list := cfg.SSH.keys
	known := func(name string) error {
		for _, u := range cfg.Users {
			if u.Name == name {
				return nil
			}
		}
		return fmt.Errorf("no user %q in the config", name)
	}
	switch rest[0] {
	case "list":
		n := 0
		for _, k := range list {
			if len(rest) > 1 && k.User != rest[1] {
				continue
			}
			n++
			fmt.Printf("%-12s %-16s %s  added %s\n", k.User, k.Name, k.Fingerprint, k.Added)
		}
		if n == 0 {
			fmt.Println("no registered keys")
		}
		return nil
	case "add":
		if len(rest) < 3 {
			fs.Usage()
			os.Exit(2)
		}
		if err := known(rest[1]); err != nil {
			return err
		}
		text := rest[2]
		if b, err := os.ReadFile(text); err == nil {
			text = string(b)
		}
		key, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(text))
		if err != nil {
			return fmt.Errorf("not an ssh public key: %w", err)
		}
		if _, isCert := key.(*ssh.Certificate); isCert {
			return fmt.Errorf("give the plain public key, not a certificate")
		}
		fp := ssh.FingerprintSHA256(key)
		name := strings.Join(rest[3:], " ")
		if name == "" {
			name = comment
		}
		for _, k := range list {
			if k.User == rest[1] && k.Fingerprint == fp {
				return fmt.Errorf("%s is already registered for %s", fp, rest[1])
			}
		}
		list = append(list, SSHKey{User: rest[1], Name: name, Fingerprint: fp, Key: strings.TrimSpace(string(ssh.MarshalAuthorizedKey(key))), Added: time.Now().Format("2006-01-02 15:04")})
		fmt.Printf("registered %s for %s (%s)\n", fp, rest[1], name)
	case "rm":
		if len(rest) < 3 {
			fs.Usage()
			os.Exit(2)
		}
		kept, n := list[:0], 0
		for _, k := range list {
			if k.User == rest[1] && (k.Fingerprint == rest[2] || k.Name == rest[2]) {
				n++
				fmt.Printf("removed %s (%s)\n", k.Fingerprint, k.Name)
			} else {
				kept = append(kept, k)
			}
		}
		if n == 0 {
			return fmt.Errorf("no such key for %s", rest[1])
		}
		list = kept
	default:
		fs.Usage()
		os.Exit(2)
	}
	if list == nil {
		list = []SSHKey{}
	}
	if err := writeJSONFile(cfg.SSH.KeysFile, list); err != nil {
		return err
	}
	if *reload {
		if out, err := exec.Command("systemctl", "reload", "kinko-gate").CombinedOutput(); err != nil {
			fmt.Fprintln(os.Stderr, "warning: reload failed:", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// Kinko Gate: log in to your own servers with a Nostr signer app.
//
// One binary:
//
//	kinko-gate serve [-c config.json]   relay + login page + nginx auth_request + SSH CA
//	kinko-gate ssh <host> [args...]     get a short-lived SSH certificate, then run ssh
//	kinko-gate net list|add|rm|sync     private networks that may reach the gate
//	kinko-gate key list|add|rm          registered SSH keys (devices) per user
//	kinko-gate init --host --admin      set up a gate host: config, web server, service
//	kinko-gate service list|add|rm      the hosts the gate protects
//	kinko-gate user list|add|groups|rm  users, from the shell (lost admin key)
//	kinko-gate admin-access [mode]      web admin: local (default), all, off
//	kinko-gate check [-c config.json]   validate the config
//	kinko-gate unpair <npub>            forget the paired signer app(s) and sessions of a user
package main

import (
	"flag"
	"fmt"
	"os"

	"fiatjaf.com/nostr/nip19"
)

const defaultConfig = "/etc/kinko-gate/config.json"

var version = "0.1.0"

func main() {
	if len(os.Args) < 2 {
		usage()
	}
	var err error
	switch os.Args[1] {
	case "serve":
		fs := flag.NewFlagSet("serve", flag.ExitOnError)
		c := fs.String("c", defaultConfig, "config file")
		fs.Parse(os.Args[2:])
		err = serve(*c)
	case "check":
		fs := flag.NewFlagSet("check", flag.ExitOnError)
		c := fs.String("c", defaultConfig, "config file")
		fs.Parse(os.Args[2:])
		var cfg *Config
		if cfg, err = loadConfig(*c); err == nil {
			fmt.Printf("ok: %d users, %d services, %d extra networks, ssh %v\n", len(cfg.Users), len(cfg.Services), len(cfg.networks), cfg.SSH != nil)
			if cfg.managed {
				fmt.Printf("users and groups come from %s (web admin); those in the config file are ignored\n", cfg.accessPath())
			}
		}
	case "unpair":
		fs := flag.NewFlagSet("unpair", flag.ExitOnError)
		c := fs.String("c", defaultConfig, "config file")
		fs.Parse(os.Args[2:])
		if fs.NArg() != 1 {
			usage()
		}
		err = unpair(*c, fs.Arg(0))
	case "init":
		err = initCommand(os.Args[2:])
	case "service":
		err = serviceCommand(os.Args[2:])
	case "user":
		err = userCommand(os.Args[2:])
	case "admin-access":
		err = adminAccessCommand(os.Args[2:])
	case "ssh":
		err = sshCommand(os.Args[2:])
	case "net":
		err = netCommand(os.Args[2:])
	case "key":
		err = keyCommand(os.Args[2:])
	case "version":
		fmt.Println("kinko-gate", version)
	default:
		usage()
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "kinko-gate:", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprintln(os.Stderr, `usage: kinko-gate init|serve|service|user|admin-access|ssh|net|key|check|unpair|version [flags]

  init --host gate.example.com --admin npub1...   set up this server (as root)
  service add <host> --upstream 127.0.0.1:3000    protect another site
  user add <name> <npub> --groups admin           add a user (also when the admin key is lost)
  admin-access local|all|off                      from where the web admin answers
  ssh <host>                                      SSH with a certificate after approval`)
	os.Exit(2)
}

// unpair edits state.json directly; run it while the service is stopped or
// restart the service afterwards.
func unpair(cfgPath, who string) error {
	cfg, err := loadConfig(cfgPath)
	if err != nil {
		return err
	}
	pk, err := parsePubkey(who)
	if err != nil {
		return err
	}
	st, err := openStore(cfg.StateDir)
	if err != nil {
		return err
	}
	l := st.removeLinks(pk.Hex())
	s := st.dropUserSessions(pk.Hex())
	fmt.Printf("%s: removed %d signer link(s), %d session(s); restart kinko-gate\n", nip19.EncodeNpub(pk), l, s)
	return nil
}

package main

import (
	"flag"
	"fmt"
	"os"
	"os/exec"
	"slices"
	"strings"
	"time"

	"fiatjaf.com/nostr/nip19"
)

// "kinko-gate user" manages users from the shell: for scripts, agents, and the
// day an admin lost their key. It edits access.json when the web admin manages
// users, else config.json, and reloads the service.

func userCommand(args []string) error {
	fs := flag.NewFlagSet("user", flag.ExitOnError)
	cfgPath := fs.String("c", defaultConfig, "config file")
	groups := fs.String("groups", "", "groups, comma separated (add: default none)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: kinko-gate user list
       kinko-gate user add <name> <npub> [--groups admin,team]
       kinko-gate user groups <name|npub> <group,group>
       kinko-gate user rm <name|npub>

Lost key? Restore it in the signer app from the recovery words and pair again on
the login page. Without a backup, as root on the server:
  kinko-gate user add alice2 <new npub> --groups admin
  kinko-gate user rm alice`)
		fs.PrintDefaults()
	}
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
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if pos[0] == "list" {
		for _, u := range cfg.Users {
			fmt.Printf("%-20s %s  %s\n", u.Name, u.Npub, strings.Join(u.Roles, ","))
		}
		if cfg.managed {
			fmt.Printf("(from %s)\n", cfg.accessPath())
		}
		return nil
	}
	a := cfg.access()
	find := func(who string) int {
		return slices.IndexFunc(a.Users, func(u User) bool {
			if strings.EqualFold(u.Name, who) || u.Npub == who {
				return true
			}
			pk, err := parsePubkey(who)
			return err == nil && nip19.EncodeNpub(pk) == u.Npub
		})
	}
	ensureGroups := func(list []string) {
		for _, g := range list {
			if !slices.ContainsFunc(a.Groups, func(x Group) bool { return x.Name == g }) {
				a.Groups = append(a.Groups, Group{Name: g})
			}
		}
	}
	var change string
	switch {
	case pos[0] == "add" && len(pos) == 3:
		name := pos[1]
		pk, err := parsePubkey(pos[2])
		if err != nil {
			return err
		}
		if find(name) >= 0 || find(pos[2]) >= 0 {
			return fmt.Errorf("a user with this name or npub exists (kinko-gate user list)")
		}
		roles := splitList(*groups)
		ensureGroups(roles)
		a.Users = append(a.Users, User{Name: name, Npub: nip19.EncodeNpub(pk), Roles: roles})
		change = "add user " + name
	case pos[0] == "groups" && len(pos) == 3:
		i := find(pos[1])
		if i < 0 {
			return fmt.Errorf("no user %q", pos[1])
		}
		roles := splitList(pos[2])
		ensureGroups(roles)
		a.Users[i].Roles = roles
		change = "user " + a.Users[i].Name + " groups: " + pos[2]
	case pos[0] == "rm" && len(pos) == 2:
		i := find(pos[1])
		if i < 0 {
			return fmt.Errorf("no user %q", pos[1])
		}
		change = "remove user " + a.Users[i].Name
		a.Users = slices.Delete(a.Users, i, i+1)
	default:
		fs.Usage()
		os.Exit(2)
	}
	// The same checks as the web admin, except "not yourself": the shell is the
	// way back in. One admin must stay.
	admins := 0
	for _, u := range a.Users {
		if hasAnyRole(u.Roles, cfg.adminRoles()) {
			admins++
		}
	}
	if admins == 0 {
		return fmt.Errorf("at least one user must stay in the admin group")
	}
	var me User
	for _, u := range a.Users {
		if hasAnyRole(u.Roles, cfg.adminRoles()) {
			me = u
			break
		}
	}
	mePK, _ := parsePubkey(me.Npub)
	if err := a.validate(cfg, mePK); err != nil {
		return err
	}
	if _, err := cfg.withAccess(a); err != nil {
		return err
	}
	a.Updated = time.Now().UTC().Format(time.RFC3339)
	a.By = "shell"
	if err := writeAccess(cfg.accessPath(), a); err != nil {
		return err
	}
	fmt.Println(change, "→", cfg.accessPath())
	if !cfg.managed && cfg.fileUsers > 0 {
		fmt.Println("users and groups are managed in", cfg.accessPath(), "from now on (the web admin edits it too); users in the config file are ignored")
	}
	reloadService()
	return nil
}

// adminAccessCommand shows or sets from where the web admin answers.
func adminAccessCommand(args []string) error {
	fs := flag.NewFlagSet("admin-access", flag.ExitOnError)
	cfgPath := fs.String("c", defaultConfig, "config file")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: kinko-gate admin-access [off|local|all]

local (default): loopback, private networks, the tailnet and admin_networks
all:   from everywhere the gate is reachable (every change is still approved in the signer)
off:   no web admin; manage users with kinko-gate user`)
		fs.PrintDefaults()
	}
	fs.Parse(args)
	if fs.NArg() == 0 {
		cfg, err := loadConfig(*cfgPath)
		if err != nil {
			return err
		}
		fmt.Println(cfg.AdminAccess)
		return nil
	}
	mode := fs.Arg(0)
	if fs.NArg() != 1 || !slices.Contains(adminAccessModes, mode) {
		fs.Usage()
		os.Exit(2)
	}
	raw, err := readConfigFile(*cfgPath)
	if err != nil {
		return err
	}
	raw.AdminAccess = mode
	if err := writeConfig(*cfgPath+".new", raw); err != nil {
		return err
	}
	if _, err := loadConfig(*cfgPath + ".new"); err != nil {
		os.Remove(*cfgPath + ".new")
		return err
	}
	if err := os.Rename(*cfgPath+".new", *cfgPath); err != nil {
		return err
	}
	fmt.Println("web admin:", mode)
	reloadService()
	return nil
}

func reloadService() {
	if exec.Command("systemctl", "is-active", "--quiet", "kinko-gate").Run() == nil {
		if err := run("systemctl", "reload", "kinko-gate"); err != nil {
			fmt.Fprintln(os.Stderr, "kinko-gate:", err)
		}
	}
}

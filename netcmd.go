package main

import (
	"encoding/json"
	"flag"
	"fmt"
	"net"
	"os"
	"os/exec"
	"os/user"
	"strconv"
	"strings"
	"time"
)

// "kinko-gate net" manages the private networks that may reach the gate: one
// list (networks_file) that the gate itself checks, and the same networks as
// elements of an nftables set that opens the firewall port.

func netCommand(args []string) error {
	fs := flag.NewFlagSet("net", flag.ExitOnError)
	cfgPath := fs.String("c", defaultConfig, "config file")
	set := fs.String("nft-set", "", "nftables set \"family table set\" (default: nft_set from the config)")
	reload := fs.Bool("reload", true, "reload the gate service afterwards (systemctl reload kinko-gate)")
	fs.Usage = func() {
		fmt.Fprintln(os.Stderr, `usage: kinko-gate net [flags] list
       kinko-gate net [flags] add <cidr> [name...]
       kinko-gate net [flags] rm <cidr>
       kinko-gate net [flags] sync      (fill the nft set from the file, e.g. at boot)`)
		fs.PrintDefaults()
	}
	fs.Parse(args)
	cfg, err := loadConfig(*cfgPath)
	if err != nil {
		return err
	}
	if cfg.NetworksFile == "" {
		return fmt.Errorf("networks_file is not set in %s", *cfgPath)
	}
	if *set == "" {
		*set = cfg.NftSet
	}
	list := cfg.networks
	rest := fs.Args()
	if len(rest) == 0 {
		fs.Usage()
		os.Exit(2)
	}
	switch rest[0] {
	case "list":
		if len(list) == 0 {
			fmt.Println("no extra networks (built-in: " + strings.Join(cfg.AllowedNetworks, ", ") + ")")
		}
		for _, n := range list {
			fmt.Printf("%-20s %-24s added %s\n", n.CIDR, n.Name, n.Added)
		}
		return nil
	case "add", "rm":
		if len(rest) < 2 {
			fs.Usage()
			os.Exit(2)
		}
		cidr, err := privateCIDR(rest[1])
		if err != nil {
			return err
		}
		if rest[0] == "add" {
			for _, n := range list {
				if n.CIDR == cidr {
					return fmt.Errorf("%s is already allowed", cidr)
				}
			}
			name := strings.Join(rest[2:], " ")
			list = append(list, Network{CIDR: cidr, Name: name, Added: time.Now().Format("2006-01-02 15:04")})
			if err := nft("add", *set, cidr); err != nil {
				return err
			}
		} else {
			kept, found := list[:0], false
			for _, n := range list {
				if n.CIDR == cidr {
					found = true
				} else {
					kept = append(kept, n)
				}
			}
			if !found {
				return fmt.Errorf("%s is not in the list", cidr)
			}
			list = kept
			if err := nft("delete", *set, cidr); err != nil {
				fmt.Fprintln(os.Stderr, "warning:", err)
			}
		}
		if err := writeNetworks(cfg.NetworksFile, list); err != nil {
			return err
		}
		fmt.Printf("%s %s\n", map[string]string{"add": "allowed", "rm": "removed"}[rest[0]], cidr)
	case "sync":
		if *set == "" {
			fmt.Println("no nft_set configured, nothing to sync")
			return nil
		}
		parts := strings.Fields(*set)
		if len(parts) != 3 {
			return fmt.Errorf("-nft-set needs: family table set")
		}
		if out, err := exec.Command("nft", "flush", "set", parts[0], parts[1], parts[2]).CombinedOutput(); err != nil {
			return fmt.Errorf("nft flush: %s", strings.TrimSpace(string(out)))
		}
		for _, n := range list {
			if err := nft("add", *set, n.CIDR); err != nil {
				return err
			}
		}
		fmt.Printf("nft set filled with %d networks\n", len(list))
		return nil
	default:
		fs.Usage()
		os.Exit(2)
	}
	if *reload {
		if out, err := exec.Command("systemctl", "reload", "kinko-gate").CombinedOutput(); err != nil {
			fmt.Fprintln(os.Stderr, "warning: reload failed:", strings.TrimSpace(string(out)))
		}
	}
	return nil
}

// privateCIDR accepts only RFC 1918 / ULA networks: the gate is not meant to be opened to the internet.
func privateCIDR(s string) (string, error) {
	if !strings.Contains(s, "/") {
		s += "/32"
	}
	ip, n, err := net.ParseCIDR(s)
	if err != nil {
		return "", err
	}
	if ip.To4() == nil {
		return "", fmt.Errorf("only IPv4 networks are supported")
	}
	if !n.IP.IsPrivate() {
		return "", fmt.Errorf("%s is not a private network", s)
	}
	if ones, _ := n.Mask.Size(); ones < 8 {
		return "", fmt.Errorf("%s is too large", s)
	}
	return n.String(), nil
}

func nft(op, set, cidr string) error {
	if set == "" {
		return nil // firewall managed elsewhere
	}
	parts := strings.Fields(set)
	if len(parts) != 3 {
		return fmt.Errorf("-nft-set needs: family table set")
	}
	cmd := exec.Command("nft", op, "element", parts[0], parts[1], parts[2], "{ "+cidr+" }")
	if out, err := cmd.CombinedOutput(); err != nil {
		return fmt.Errorf("nft %s element: %s", op, strings.TrimSpace(string(out)))
	}
	return nil
}

func writeNetworks(path string, list []Network) error {
	if list == nil {
		list = []Network{}
	}
	return writeJSONFile(path, list)
}

// writeJSONFile writes atomically, readable by the service group only.
func writeJSONFile(path string, v any) error {
	b, _ := json.MarshalIndent(v, "", "  ")
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, append(b, '\n'), 0o640); err != nil {
		return err
	}
	// The service runs as group kinko-gate and must be able to read the file.
	if grp, err := user.LookupGroup("kinko-gate"); err == nil && os.Geteuid() == 0 {
		if gid, err := strconv.Atoi(grp.Gid); err == nil {
			os.Chown(tmp, 0, gid)
		}
	}
	return os.Rename(tmp, path)
}

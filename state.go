package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"syscall"
	"time"

	"fiatjaf.com/nostr"
)

// Link is a paired signer app: the gate's client key for it and whose it is.
type Link struct {
	User         string `json:"user"`
	Signer       string `json:"signer"`
	ClientSecret string `json:"client_secret"`
	Created      int64  `json:"created"`
	LastUsed     int64  `json:"last_used,omitempty"`
}

func (l *Link) user() nostr.PubKey   { return nostr.MustPubKeyFromHex(l.User) }
func (l *Link) signer() nostr.PubKey { return nostr.MustPubKeyFromHex(l.Signer) }
func (l *Link) clientSK() nostr.SecretKey {
	return nostr.MustSecretKeyFromHex(l.ClientSecret)
}

// Session is a browser login, stored by the hash of its cookie value.
type Session struct {
	Hash    string `json:"hash"`
	User    string `json:"user"`
	Host    string `json:"host"`
	IP      string `json:"ip"`
	Created int64  `json:"created"`
	Expires int64  `json:"expires"`
	// Follows: the end comes from the signer app (the time the user chose there);
	// open pages ask the signer now and then whether it still holds.
	Follows bool  `json:"follows,omitempty"`
	Checked int64 `json:"checked,omitempty"`
}

type store struct {
	path string

	mu       sync.Mutex
	Links    []*Link    `json:"links"`
	Sessions []*Session `json:"sessions"`
}

func openStore(dir string) (*store, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return nil, err
	}
	s := &store{path: filepath.Join(dir, "state.json")}
	b, err := os.ReadFile(s.path)
	if err == nil {
		err = json.Unmarshal(b, s)
	} else if os.IsNotExist(err) {
		err = nil
	}
	return s, err
}

// save must be called with mu held.
func (s *store) save() {
	b, _ := json.MarshalIndent(s, "", " ")
	tmp := s.path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err == nil {
		// Admin commands (unpair) run as root: keep the file owned like its directory,
		// so the service user can still read it.
		if st, err := os.Stat(filepath.Dir(s.path)); err == nil && os.Geteuid() == 0 {
			if sys, ok := st.Sys().(*syscall.Stat_t); ok {
				os.Chown(tmp, int(sys.Uid), int(sys.Gid))
			}
		}
		os.Rename(tmp, s.path)
	}
}

func hashToken(t string) string {
	h := sha256.Sum256([]byte(t))
	return hex.EncodeToString(h[:])
}

func (s *store) linkByClient(pk nostr.PubKey) *Link {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, l := range s.Links {
		if l.clientSK().Public() == pk {
			return l
		}
	}
	return nil
}

func (s *store) linkByUser(pk nostr.PubKey) *Link {
	s.mu.Lock()
	defer s.mu.Unlock()
	var best *Link
	for _, l := range s.Links {
		if l.User == pk.Hex() && (best == nil || l.Created > best.Created) {
			best = l
		}
	}
	return best
}

// addLink keeps one link per user and signer: a new pairing replaces the old one.
func (s *store) addLink(l *Link) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.Links[:0]
	for _, o := range s.Links {
		if !(o.User == l.User && o.Signer == l.Signer) {
			kept = append(kept, o)
		}
	}
	s.Links = append(kept, l)
	s.save()
}

func (s *store) removeLinks(user string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept, n := s.Links[:0], 0
	for _, o := range s.Links {
		if o.User == user {
			n++
		} else {
			kept = append(kept, o)
		}
	}
	s.Links = kept
	s.save()
	return n
}

func (s *store) touchLink(l *Link) {
	s.mu.Lock()
	defer s.mu.Unlock()
	l.LastUsed = time.Now().Unix()
	s.save()
}

func (s *store) addSession(token string, sess *Session) {
	s.mu.Lock()
	defer s.mu.Unlock()
	sess.Hash = hashToken(token)
	s.Sessions = append(s.pruned(), sess)
	s.save()
}

func (s *store) session(token string) *Session {
	h := hashToken(token)
	now := time.Now().Unix()
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.Sessions {
		if x.Hash == h && x.Expires > now {
			c := *x
			return &c
		}
	}
	return nil
}

func (s *store) dropSession(token string) {
	h := hashToken(token)
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.Sessions[:0]
	for _, x := range s.Sessions {
		if x.Hash != h && x.Expires > time.Now().Unix() {
			kept = append(kept, x)
		}
	}
	s.Sessions = kept
	s.save()
}

// updateSession changes a session in place (by its hash) and saves.
func (s *store) updateSession(hash string, f func(*Session)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, x := range s.Sessions {
		if x.Hash == hash {
			f(x)
		}
	}
	s.save()
}

// dropSessionHash ends one session by its hash.
func (s *store) dropSessionHash(hash string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept := s.Sessions[:0]
	for _, x := range s.Sessions {
		if x.Hash != hash {
			kept = append(kept, x)
		}
	}
	s.Sessions = kept
	s.save()
}

// dropUserSessions ends all sessions of a user (e.g. after removing them).
func (s *store) dropUserSessions(user string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	kept, n := s.Sessions[:0], 0
	for _, x := range s.Sessions {
		if x.User == user {
			n++
		} else {
			kept = append(kept, x)
		}
	}
	s.Sessions = kept
	s.save()
	return n
}

// pruned returns the unexpired sessions; mu must be held.
func (s *store) pruned() []*Session {
	now := time.Now().Unix()
	kept := s.Sessions[:0]
	for _, x := range s.Sessions {
		if x.Expires > now {
			kept = append(kept, x)
		}
	}
	return kept
}

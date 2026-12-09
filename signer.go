package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
)

// signer is the NIP-46 client side of the gate. Each user's signer app is paired
// once (nostrconnect://); the gate keeps the client key of that pairing (a Link)
// and later sends approval requests to the same signer over the built-in relay.

type signer struct {
	g *gate

	mu       sync.Mutex
	pairings map[nostr.PubKey]*pairing
	pending  map[string]chan rpcResponse
}

type pairing struct {
	sk     nostr.SecretKey
	secret string
	done   chan nostr.PubKey // the remote signer's pubkey
}

type rpcResponse struct {
	ID     string `json:"id"`
	Result string `json:"result"`
	Error  string `json:"error"`
}

var errDenied = errors.New("denied in the signer app")

func newSigner(g *gate) *signer {
	return &signer{g: g, pairings: map[nostr.PubKey]*pairing{}, pending: map[string]chan rpcResponse{}}
}

// clientKey returns the secret key for one of the gate's client pubkeys.
func (s *signer) clientKey(pk nostr.PubKey) (nostr.SecretKey, bool) {
	s.mu.Lock()
	p := s.pairings[pk]
	s.mu.Unlock()
	if p != nil {
		return p.sk, true
	}
	if l := s.g.state.linkByClient(pk); l != nil {
		return l.clientSK(), true
	}
	return nostr.SecretKey{}, false
}

func (s *signer) ownsTag(ev nostr.Event) bool {
	_, _, ok := s.target(ev)
	return ok
}

func (s *signer) target(ev nostr.Event) (nostr.PubKey, nostr.SecretKey, bool) {
	for _, t := range ev.Tags {
		if len(t) >= 2 && t[0] == "p" {
			if pk, err := nostr.PubKeyFromHex(t[1]); err == nil {
				if sk, ok := s.clientKey(pk); ok {
					return pk, sk, true
				}
			}
		}
	}
	return nostr.ZeroPK, nostr.SecretKey{}, false
}

// receive handles a NIP-46 message from a signer.
func (s *signer) receive(ev nostr.Event) {
	client, sk, ok := s.target(ev)
	if !ok {
		return
	}
	key, err := nip44.GenerateConversationKey(ev.PubKey, sk)
	if err != nil {
		return
	}
	plain, err := nip44.Decrypt(ev.Content, key)
	if err != nil {
		return
	}
	var resp rpcResponse
	if json.Unmarshal([]byte(plain), &resp) != nil {
		return
	}
	s.mu.Lock()
	p := s.pairings[client]
	ch := s.pending[resp.ID]
	s.mu.Unlock()
	if p != nil && resp.Result == p.secret && resp.Error == "" {
		select {
		case p.done <- ev.PubKey:
		default:
		}
		return
	}
	if ch != nil {
		select {
		case ch <- resp:
		default:
		}
	}
}

// startPairing creates a client key and the nostrconnect:// URI for it.
func (s *signer) startPairing() (*pairing, string) {
	cfg := s.g.cfg()
	p := &pairing{sk: nostr.Generate(), secret: randomHex(16), done: make(chan nostr.PubKey, 1)}
	pk := p.sk.Public()
	s.mu.Lock()
	s.pairings[pk] = p
	s.mu.Unlock()
	q := ""
	for _, r := range cfg.RelayURLs {
		q += "relay=" + urlQueryEscape(r) + "&"
	}
	q += "secret=" + p.secret + "&name=" + urlQueryEscape(cfg.Name) + "&perms=" + urlQueryEscape(fmt.Sprintf("sign_event:%d", cfg.ApprovalKind))
	return p, "nostrconnect://" + pk.Hex() + "?" + q
}

func (s *signer) endPairing(p *pairing) {
	s.mu.Lock()
	delete(s.pairings, p.sk.Public())
	s.mu.Unlock()
}

// call sends one NIP-46 request and waits for the answer.
func (s *signer) call(ctx context.Context, sk nostr.SecretKey, remote nostr.PubKey, method string, params ...string) (string, error) {
	if params == nil {
		params = []string{}
	}
	id := randomHex(8)
	body, _ := json.Marshal(map[string]any{"id": id, "method": method, "params": params})
	key, err := nip44.GenerateConversationKey(remote, sk)
	if err != nil {
		return "", err
	}
	content, err := nip44.Encrypt(string(body), key)
	if err != nil {
		return "", err
	}
	ev := nostr.Event{Kind: kindNip46, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", remote.Hex()}}, Content: content}
	if err := ev.Sign(sk); err != nil {
		return "", err
	}
	ch := make(chan rpcResponse, 1)
	s.mu.Lock()
	s.pending[id] = ch
	s.mu.Unlock()
	defer func() {
		s.mu.Lock()
		delete(s.pending, id)
		s.mu.Unlock()
	}()
	s.g.relay.publish(ev)
	select {
	case <-ctx.Done():
		return "", fmt.Errorf("no answer from the signer app")
	case r := <-ch:
		if r.Error != "" {
			if r.Error == "unauthorized" || containsFold(r.Error, "reject") || containsFold(r.Error, "denied") {
				return "", errDenied
			}
			return "", fmt.Errorf("signer: %s", r.Error)
		}
		return r.Result, nil
	}
}

// approval is what the user is asked to confirm.
type approval struct {
	Action  string // "login" or "ssh"
	Target  string // host, or login@host for ssh
	From    string // client IP
	Content string
	Extra   nostr.Tags
}

// approve asks the user's signer to sign an approval event and checks the result.
func (s *signer) approve(ctx context.Context, link *Link, a approval) (nostr.Event, error) {
	cfg := s.g.cfg()
	tmpl := nostr.Event{
		Kind:      nostr.Kind(cfg.ApprovalKind),
		CreatedAt: nostr.Now(),
		Tags: append(nostr.Tags{
			{"action", a.Action},
			{"target", a.Target},
			{"from", a.From},
			{"gate", cfg.Name},
			{"challenge", randomHex(16)},
		}, a.Extra...),
		Content: a.Content,
	}
	unsigned, _ := json.Marshal(map[string]any{
		"kind": tmpl.Kind, "created_at": tmpl.CreatedAt, "tags": tmpl.Tags, "content": tmpl.Content,
		"pubkey": link.user().Hex(),
	})
	res, err := s.call(ctx, link.clientSK(), link.signer(), "sign_event", string(unsigned))
	if err != nil {
		return nostr.Event{}, err
	}
	var ev nostr.Event
	if err := json.Unmarshal([]byte(res), &ev); err != nil {
		return nostr.Event{}, fmt.Errorf("signer sent no event")
	}
	if err := checkApproval(ev, tmpl, link.user()); err != nil {
		return nostr.Event{}, err
	}
	return ev, nil
}

// approvalExpires is the end of the time the user chose in the signer app: an
// ["expires", "<unix seconds>"] tag the signer may append (Kinko does for timed
// rules). 0: none.
func approvalExpires(ev nostr.Event) int64 {
	if n := len(ev.Tags); n > 0 && len(ev.Tags[n-1]) == 2 && ev.Tags[n-1][0] == "expires" {
		if v, err := strconv.ParseInt(ev.Tags[n-1][1], 10, 64); err == nil && v > 0 {
			return v
		}
	}
	return 0
}

func checkApproval(ev, tmpl nostr.Event, user nostr.PubKey) error {
	tags := ev.Tags
	// The only thing a signer may add: the expires tag, at the end.
	if n := len(tags); n == len(tmpl.Tags)+1 && len(tags[n-1]) == 2 && tags[n-1][0] == "expires" {
		tags = tags[:n-1]
	}
	switch {
	case ev.PubKey != user:
		return fmt.Errorf("signed by another key")
	case ev.Kind != tmpl.Kind || ev.Content != tmpl.Content:
		return fmt.Errorf("signer changed the request")
	case !slices.EqualFunc(tags, tmpl.Tags, func(a, b nostr.Tag) bool { return slices.Equal(a, b) }):
		return fmt.Errorf("signer changed the request")
	case absDiff(int64(ev.CreatedAt), int64(tmpl.CreatedAt)) > 300:
		return fmt.Errorf("wrong timestamp")
	case !ev.CheckID() || !ev.VerifySignature():
		return fmt.Errorf("bad signature")
	}
	return nil
}

// pair runs a nostrconnect pairing to the end: wait for the signer, learn the
// user's pubkey, check it is configured. It returns the new link (not saved yet).
func (s *signer) pair(ctx context.Context, p *pairing) (*Link, *User, error) {
	defer s.endPairing(p)
	var remote nostr.PubKey
	select {
	case <-ctx.Done():
		return nil, nil, fmt.Errorf("the link was not scanned in time")
	case remote = <-p.done:
	}
	cctx, cancel := context.WithTimeout(ctx, 2*time.Minute)
	defer cancel()
	res, err := s.call(cctx, p.sk, remote, "get_public_key")
	if err != nil {
		return nil, nil, err
	}
	upk, err := nostr.PubKeyFromHex(res)
	if err != nil {
		return nil, nil, fmt.Errorf("signer sent no pubkey")
	}
	u := s.g.cfg().user(upk)
	if u == nil {
		return nil, nil, fmt.Errorf("this Nostr account is not allowed here")
	}
	link := &Link{User: upk.Hex(), Signer: remote.Hex(), ClientSecret: p.sk.Hex(), Created: time.Now().Unix()}
	return link, u, nil
}

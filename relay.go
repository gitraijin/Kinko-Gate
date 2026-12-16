package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
	"slices"
	"sync"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip42"
	"github.com/coder/websocket"
)

// The built-in relay carries only NIP-46 traffic (kind 24133) between the gate and
// the signers of configured users. Nothing is stored; a short buffer lets a signer
// that just reconnected pick up a request. Every connection must authenticate
// (NIP-42) with the pubkey of a configured user before it may read or write.

const (
	kindNip46      = 24133
	bufferFor      = 2 * time.Minute
	maxMessageSize = 128 << 10
)

type relay struct {
	g *gate

	mu     sync.Mutex
	conns  map[*relayConn]struct{}
	buffer []nostr.Event
}

type relayConn struct {
	ws        *websocket.Conn
	ip        string
	relayURL  string
	challenge string
	out       chan []byte

	mu      sync.Mutex
	pubkeys []nostr.PubKey             // authenticated (NIP-42 allows several per connection)
	subs    map[string]nostr.Timestamp // sub id -> since
	early   []nostr.Event              // EVENTs from pubkeys not (yet) authenticated, handled after their AUTH
	asked   map[nostr.PubKey]bool      // pubkeys a fresh AUTH was requested for
}

func newRelay(g *gate) *relay {
	return &relay{g: g, conns: map[*relayConn]struct{}{}}
}

func (r *relay) serve(w http.ResponseWriter, req *http.Request) {
	ip := r.g.clientIP(req)
	r.mu.Lock()
	fromIP := 0
	for o := range r.conns {
		if o.ip == ip {
			fromIP++
		}
	}
	full := fromIP >= relayConnsPerIP || len(r.conns) >= relayConnsAll
	r.mu.Unlock()
	if full {
		http.Error(w, "too many connections", http.StatusTooManyRequests)
		return
	}
	ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(maxMessageSize)
	c := &relayConn{ws: ws, ip: ip, relayURL: r.g.cfg().relayURLFor(r.g.publicHost(req)), challenge: randomHex(16), out: make(chan []byte, 64), subs: map[string]nostr.Timestamp{}}
	r.mu.Lock()
	r.conns[c] = struct{}{}
	r.mu.Unlock()
	defer func() {
		r.mu.Lock()
		delete(r.conns, c)
		r.mu.Unlock()
		ws.CloseNow()
	}()

	ctx, cancel := context.WithCancel(req.Context())
	defer cancel()
	// Only configured users may use the relay: whoever has not authenticated
	// within a minute is dropped.
	authTimer := time.AfterFunc(relayAuthWithin, func() {
		if len(c.authed()) == 0 {
			cancel()
		}
	})
	defer authTimer.Stop()
	go func() {
		ping := time.NewTicker(30 * time.Second)
		defer ping.Stop()
		for {
			select {
			case <-ctx.Done():
				return
			case msg := <-c.out:
				wctx, wcancel := context.WithTimeout(ctx, 10*time.Second)
				err := ws.Write(wctx, websocket.MessageText, msg)
				wcancel()
				if err != nil {
					cancel()
					return
				}
			case <-ping.C:
				pctx, pcancel := context.WithTimeout(ctx, 10*time.Second)
				err := ws.Ping(pctx)
				pcancel()
				if err != nil {
					cancel()
					return
				}
			}
		}
	}()

	log.Printf("relay: %s connected", c.ip)
	defer log.Printf("relay: %s disconnected", c.ip)
	c.send("AUTH", c.challenge)
	for {
		_, data, err := ws.Read(ctx)
		if err != nil {
			return
		}
		r.handle(c, data)
	}
}

func (c *relayConn) send(v ...any) {
	b, _ := json.Marshal(v)
	select {
	case c.out <- b:
	default: // slow reader: drop
	}
}

func (c *relayConn) authed() []nostr.PubKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return slices.Clone(c.pubkeys)
}

func (c *relayConn) has(pk nostr.PubKey) bool {
	return slices.Contains(c.authed(), pk)
}

func taggedToAny(ev nostr.Event, pks []nostr.PubKey) bool {
	for _, pk := range pks {
		if taggedTo(ev, pk) {
			return true
		}
	}
	return false
}

func (r *relay) handle(c *relayConn, data []byte) {
	var msg []json.RawMessage
	if json.Unmarshal(data, &msg) != nil || len(msg) < 2 {
		c.send("NOTICE", "invalid message")
		return
	}
	var typ string
	json.Unmarshal(msg[0], &typ)
	switch typ {
	case "AUTH":
		var ev nostr.Event
		if json.Unmarshal(msg[1], &ev) != nil {
			c.send("NOTICE", "invalid auth event")
			return
		}
		id := ev.ID.Hex()
		if !ev.CheckID() || !ev.VerifySignature() {
			c.send("OK", id, false, "invalid: bad signature")
			return
		}
		pk, err := nip42.ValidateAuthEvent(ev, c.challenge, c.relayURL)
		if err != nil {
			c.send("OK", id, false, "invalid: "+err.Error())
			return
		}
		if r.g.cfg().user(pk) == nil {
			r.g.audit("relay_denied", "", pk.Hex(), c.ip, "pubkey not configured")
			c.send("OK", id, false, "restricted: this relay is for configured users only")
			return
		}
		c.mu.Lock()
		if !slices.Contains(c.pubkeys, pk) {
			c.pubkeys = append(c.pubkeys, pk)
		}
		var ready, waiting []nostr.Event
		for _, ev := range c.early {
			if slices.Contains(c.pubkeys, ev.PubKey) {
				ready = append(ready, ev)
			} else {
				waiting = append(waiting, ev)
			}
		}
		c.early = waiting
		c.mu.Unlock()
		c.send("OK", id, true, "")
		log.Printf("relay: %s authenticated as %s (%s)", c.ip, r.g.cfg().user(pk).Name, pk.Hex()[:12])
		for _, ev := range ready {
			r.handleEvent(c, ev)
		}

	case "REQ":
		var sub string
		json.Unmarshal(msg[1], &sub)
		pks := c.authed()
		if len(pks) == 0 {
			c.send("CLOSED", sub, "auth-required: authenticate with a configured pubkey")
			return
		}
		var since nostr.Timestamp
		for _, raw := range msg[2:] {
			var f struct {
				Since *int64 `json:"since"`
			}
			if json.Unmarshal(raw, &f) == nil && f.Since != nil {
				since = nostr.Timestamp(*f.Since)
			}
		}
		c.mu.Lock()
		if len(c.subs) >= 8 {
			c.mu.Unlock()
			c.send("CLOSED", sub, "error: too many subscriptions")
			return
		}
		c.subs[sub] = since
		c.mu.Unlock()
		r.mu.Lock()
		var replay []nostr.Event
		for _, ev := range r.buffer {
			if ev.CreatedAt >= since && taggedToAny(ev, pks) {
				replay = append(replay, ev)
			}
		}
		r.mu.Unlock()
		for _, ev := range replay {
			c.send("EVENT", sub, ev)
		}
		c.send("EOSE", sub)

	case "CLOSE":
		var sub string
		json.Unmarshal(msg[1], &sub)
		c.mu.Lock()
		delete(c.subs, sub)
		c.mu.Unlock()

	case "EVENT":
		var ev nostr.Event
		if json.Unmarshal(msg[1], &ev) != nil {
			c.send("NOTICE", "invalid event")
			return
		}
		// Signers often answer right after connecting, before their AUTH is through,
		// or from an account they have not authenticated on this connection yet
		// (a second account paired over an existing connection): keep the event,
		// ask for AUTH again (allowed any time by NIP-42) and handle it afterwards.
		if !c.has(ev.PubKey) && r.g.cfg().user(ev.PubKey) != nil {
			c.mu.Lock()
			queued := len(c.early) < 16
			if queued {
				c.early = append(c.early, ev)
			}
			again := len(c.pubkeys) > 0 && !c.asked[ev.PubKey]
			if again {
				if c.asked == nil {
					c.asked = map[nostr.PubKey]bool{}
				}
				c.asked[ev.PubKey] = true
			}
			c.mu.Unlock()
			if !queued {
				c.send("OK", ev.ID.Hex(), false, "auth-required: authenticate first")
			} else if again {
				log.Printf("relay: %s sent as %s without AUTH, asking for AUTH again", c.ip, ev.PubKey.Hex()[:12])
				c.send("AUTH", c.challenge)
			}
			return
		}
		if len(c.authed()) == 0 {
			c.send("OK", ev.ID.Hex(), false, "auth-required: authenticate first")
			return
		}
		r.handleEvent(c, ev)

	default:
		c.send("NOTICE", "unsupported: "+typ)
	}
}

func (r *relay) handleEvent(c *relayConn, ev nostr.Event) {
	id := ev.ID.Hex()
	reject := func(reason string) {
		log.Printf("relay: %s event %s from %s rejected: %s", c.ip, id[:8], ev.PubKey.Hex()[:12], reason)
		c.send("OK", id, false, reason)
	}
	switch {
	case !c.has(ev.PubKey):
		reject("restricted: publish only your own events (AUTH with this pubkey first)")
	case ev.Kind != kindNip46:
		reject("blocked: only NIP-46 messages")
	case !ev.CheckID() || !ev.VerifySignature():
		reject("invalid: bad signature")
	case !r.g.signer.ownsTag(ev):
		reject("blocked: not addressed to this gate")
	default:
		c.send("OK", id, true, "")
		r.g.signer.receive(ev)
	}
}

func taggedTo(ev nostr.Event, pk nostr.PubKey) bool {
	for _, t := range ev.Tags {
		if len(t) >= 2 && t[0] == "p" && t[1] == pk.Hex() {
			return true
		}
	}
	return false
}

// publish delivers an event of the gate to every authenticated connection of
// the tagged pubkey and keeps it for a short while.
func (r *relay) publish(ev nostr.Event) {
	r.mu.Lock()
	cutoff := nostr.Timestamp(time.Now().Add(-bufferFor).Unix())
	kept := r.buffer[:0]
	for _, e := range r.buffer {
		if e.CreatedAt >= cutoff {
			kept = append(kept, e)
		}
	}
	r.buffer = append(kept, ev)
	conns := make([]*relayConn, 0, len(r.conns))
	for c := range r.conns {
		conns = append(conns, c)
	}
	r.mu.Unlock()

	delivered := 0
	for _, c := range conns {
		if !taggedToAny(ev, c.authed()) {
			continue
		}
		c.mu.Lock()
		subs := make([]string, 0, len(c.subs))
		for s, since := range c.subs {
			if ev.CreatedAt >= since {
				subs = append(subs, s)
			}
		}
		c.mu.Unlock()
		for _, s := range subs {
			c.send("EVENT", s, ev)
			delivered++
		}
	}
	if delivered == 0 {
		log.Printf("relay: event %s buffered, signer not connected", ev.ID.Hex()[:8])
	}
}

// online says whether a signer of pk is connected and subscribed.
func (r *relay) online(pk nostr.PubKey) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	for c := range r.conns {
		if c.has(pk) {
			c.mu.Lock()
			n := len(c.subs)
			c.mu.Unlock()
			if n > 0 {
				return true
			}
		}
	}
	return false
}

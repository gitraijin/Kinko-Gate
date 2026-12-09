package main

import (
	"context"
	"encoding/json"
	"log"
	"net/http"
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

	mu     sync.Mutex
	pubkey *nostr.PubKey
	subs   map[string]nostr.Timestamp // sub id -> since
}

func newRelay(g *gate) *relay {
	return &relay{g: g, conns: map[*relayConn]struct{}{}}
}

func (r *relay) serve(w http.ResponseWriter, req *http.Request) {
	ws, err := websocket.Accept(w, req, &websocket.AcceptOptions{InsecureSkipVerify: true})
	if err != nil {
		return
	}
	ws.SetReadLimit(maxMessageSize)
	c := &relayConn{ws: ws, ip: r.g.clientIP(req), relayURL: r.g.cfg().relayURLFor(r.g.publicHost(req)), challenge: randomHex(16), out: make(chan []byte, 64), subs: map[string]nostr.Timestamp{}}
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

func (c *relayConn) authed() *nostr.PubKey {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.pubkey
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
		c.pubkey = &pk
		c.mu.Unlock()
		c.send("OK", id, true, "")

	case "REQ":
		var sub string
		json.Unmarshal(msg[1], &sub)
		pk := c.authed()
		if pk == nil {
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
			if ev.CreatedAt >= since && taggedTo(ev, *pk) {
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
		id := ev.ID.Hex()
		pk := c.authed()
		switch {
		case pk == nil:
			c.send("OK", id, false, "auth-required: authenticate first")
		case ev.PubKey != *pk:
			c.send("OK", id, false, "restricted: publish only your own events")
		case ev.Kind != kindNip46:
			c.send("OK", id, false, "blocked: only NIP-46 messages")
		case !ev.CheckID() || !ev.VerifySignature():
			c.send("OK", id, false, "invalid: bad signature")
		case !r.g.signer.ownsTag(ev):
			c.send("OK", id, false, "blocked: not addressed to this gate")
		default:
			c.send("OK", id, true, "")
			r.g.signer.receive(ev)
		}

	default:
		c.send("NOTICE", "unsupported: "+typ)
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
		pk := c.authed()
		if pk == nil || !taggedTo(ev, *pk) {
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
		if p := c.authed(); p != nil && *p == pk {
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

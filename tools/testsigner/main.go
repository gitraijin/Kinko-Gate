// testsigner plays a NIP-46 signer app against a Kinko Gate relay, for end-to-end
// tests without a phone. It approves every sign_event request (or rejects with -deny).
//
//	go run ./tools/testsigner -nsec <hex> -relay wss://gate.example.com/_gate/relay [-connect ip:443] [-pair 'nostrconnect://...']
package main

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net"
	"net/http"
	"net/url"
	"time"

	"fiatjaf.com/nostr"
	"fiatjaf.com/nostr/nip44"
	"github.com/coder/websocket"
)

func main() {
	nsec := flag.String("nsec", "", "secret key (hex)")
	relay := flag.String("relay", "", "relay URL")
	connect := flag.String("connect", "", "dial this host:port instead of the relay host")
	pair := flag.String("pair", "", "nostrconnect:// URI to answer")
	deny := flag.Bool("deny", false, "reject sign_event requests")
	expires := flag.Duration("expires", 0, "append an expires tag this far ahead, like Kinko for a timed rule")
	flag.Parse()
	sk := nostr.MustSecretKeyFromHex(*nsec)

	opts := &websocket.DialOptions{}
	if *connect != "" {
		u, _ := url.Parse(*relay)
		d := &net.Dialer{Timeout: 10 * time.Second}
		opts.HTTPClient = &http.Client{Transport: &http.Transport{
			DialContext:     func(ctx context.Context, n, _ string) (net.Conn, error) { return d.DialContext(ctx, n, *connect) },
			TLSClientConfig: &tls.Config{ServerName: u.Hostname()},
		}}
	}
	ws, _, err := websocket.Dial(context.Background(), *relay, opts)
	if err != nil {
		log.Fatal(err)
	}
	send := func(v ...any) {
		b, _ := json.Marshal(v)
		ws.Write(context.Background(), websocket.MessageText, b)
	}
	reply := func(to nostr.PubKey, id, result, errMsg string) {
		body, _ := json.Marshal(map[string]string{"id": id, "result": result, "error": errMsg})
		key, _ := nip44.GenerateConversationKey(to, sk)
		content, _ := nip44.Encrypt(string(body), key)
		ev := nostr.Event{Kind: 24133, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"p", to.Hex()}}, Content: content}
		ev.Sign(sk)
		send("EVENT", ev)
	}
	log.Printf("signer %s", sk.Public().Hex())
	subscribed := false
	for {
		_, data, err := ws.Read(context.Background())
		if err != nil {
			log.Fatal(err)
		}
		var msg []json.RawMessage
		json.Unmarshal(data, &msg)
		var typ string
		json.Unmarshal(msg[0], &typ)
		switch typ {
		case "AUTH":
			var ch string
			json.Unmarshal(msg[1], &ch)
			ev := nostr.Event{Kind: 22242, CreatedAt: nostr.Now(), Tags: nostr.Tags{{"relay", *relay}, {"challenge", ch}}}
			ev.Sign(sk)
			send("AUTH", ev)
		case "OK", "CLOSED", "NOTICE":
			log.Printf("relay: %s", data)
			if typ == "OK" && !subscribed && len(msg) > 2 && string(msg[2]) == "true" {
				subscribed = true
				send("REQ", "s", map[string]any{"kinds": []int{24133}, "#p": []string{sk.Public().Hex()}, "since": time.Now().Unix() - 60})
				if *pair != "" {
					u, _ := url.Parse(*pair)
					reply(nostr.MustPubKeyFromHex(u.Host), "c1", u.Query().Get("secret"), "")
					log.Printf("answered nostrconnect")
					*pair = ""
				}
			}
		case "EVENT":
			var ev nostr.Event
			json.Unmarshal(msg[2], &ev)
			key, _ := nip44.GenerateConversationKey(ev.PubKey, sk)
			plain, err := nip44.Decrypt(ev.Content, key)
			if err != nil {
				continue
			}
			var req struct {
				ID     string   `json:"id"`
				Method string   `json:"method"`
				Params []string `json:"params"`
			}
			json.Unmarshal([]byte(plain), &req)
			log.Printf("request %s %v", req.Method, req.Params)
			switch req.Method {
			case "get_public_key":
				reply(ev.PubKey, req.ID, sk.Public().Hex(), "")
			case "sign_event":
				if *deny {
					reply(ev.PubKey, req.ID, "", "rejected")
					continue
				}
				var e nostr.Event
				json.Unmarshal([]byte(req.Params[0]), &e)
				if *expires > 0 {
					e.Tags = append(e.Tags, nostr.Tag{"expires", fmt.Sprint(time.Now().Add(*expires).Unix())})
				}
				e.Sign(sk)
				b, _ := json.Marshal(e)
				reply(ev.PubKey, req.ID, string(b), "")
			}
		}
	}
}

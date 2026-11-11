package sub

import (
	"bytes"
	"encoding/base64"
	"io"
	"net/url"
	"strings"
	"testing"

	"github.com/quic-go/quic-go/quicvarint"

	"github.com/mhsanaei/3x-ui/v3/internal/database"
	"github.com/mhsanaei/3x-ui/v3/internal/database/model"
)

func TestTLSProxySubscriptionUsesNormalizedClientAndHost(t *testing.T) {
	for _, protocol := range []model.Protocol{model.AnyTLS, model.ShadowTLS, model.TrustTunnel} {
		t.Run(string(protocol), func(t *testing.T) {
			initSubDB(t)
			db := database.GetDB()
			ib := &model.Inbound{Protocol: protocol, Port: 8443, Listen: "127.0.0.1", Tag: "native-proxy", Enable: true, Settings: `{"certificate":"cert","private_key":"key","server_name":"vpn.example","handshake_server":"front.example:443","shadowsocks_password":"inner","clients":[{"email":"alice","password":"stale","enable":true,"subId":"subscription"}]}`}
			if err := db.Create(ib).Error; err != nil {
				t.Fatal(err)
			}
			client := &model.ClientRecord{Email: "alice", Password: "current", SubID: "subscription", Enable: true}
			if err := db.Create(client).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Create(&model.ClientInbound{ClientId: client.Id, InboundId: ib.Id}).Error; err != nil {
				t.Fatal(err)
			}
			if err := db.Create(&model.Host{InboundId: ib.Id, Remark: "edge", Address: "edge.example", Port: 443, Security: "same"}).Error; err != nil {
				t.Fatal(err)
			}
			links, _, _, _, err := NewSubService("").GetSubs(client.SubID, "sub.example")
			if err != nil {
				t.Fatal(err)
			}
			if len(links) != 1 {
				t.Fatalf("subscription emitted %d links, want one: %v", len(links), links)
			}
			if protocol == model.TrustTunnel {
				if !strings.HasPrefix(links[0], "tt://?") {
					t.Fatalf("wrong TrustTunnel scheme: %s", links[0])
				}
				raw, err := base64.RawURLEncoding.DecodeString(strings.TrimPrefix(links[0], "tt://?"))
				if err != nil {
					t.Fatal(err)
				}
				reader := bytes.NewReader(raw)
				fields := map[uint64][]byte{}
				for reader.Len() > 0 {
					tag, err := quicvarint.Read(reader)
					if err != nil {
						t.Fatal(err)
					}
					size, err := quicvarint.Read(reader)
					if err != nil {
						t.Fatal(err)
					}
					data := make([]byte, int(size))
					if _, err = io.ReadFull(reader, data); err != nil {
						t.Fatal(err)
					}
					fields[tag] = data
				}
				if string(fields[2]) != "edge.example:443" || string(fields[5]) != "alice" || string(fields[6]) != "current" || !bytes.Equal(fields[0], []byte{2}) {
					t.Fatalf("wrong TrustTunnel endpoint or identity: %v", fields)
				}
				return
			}
			link, err := url.Parse(links[0])
			if err != nil {
				t.Fatal(err)
			}
			if link.Host != "edge.example:443" {
				t.Fatalf("host=%q", link.Host)
			}
			if protocol == model.AnyTLS {
				if link.Scheme != "anytls" || link.User.Username() != "current" || link.Query().Get("insecure") != "0" {
					t.Fatalf("AnyTLS identity=%s", link)
				}
			} else {
				credentials, err := base64.RawURLEncoding.DecodeString(link.User.Username())
				if err != nil {
					t.Fatal(err)
				}
				if string(credentials) != "chacha20-ietf-poly1305:inner" || link.Query().Get("plugin") != "shadow-tls;version=3;host=vpn.example;password=current" {
					t.Fatalf("ShadowTLS encryption or identity=%s", link)
				}
			}
		})
	}
}

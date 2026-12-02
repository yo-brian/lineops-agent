package release

import (
	"encoding/binary"
	"encoding/json"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

func TestSocks5ValidationAndRender(t *testing.T) {
	priv, pub, sid, err := NewRealityKey()
	if err != nil {
		t.Fatal(err)
	}
	base := Node{
		ID:                "n1",
		GroupID:           "g1",
		CredentialID:      "c1",
		UUID:              "11111111-2222-3333-4444-555555555555",
		Listen:            "0.0.0.0",
		Port:              20443,
		ServerName:        "www.microsoft.com",
		RealityPrivateKey: priv,
		ProtocolOptions: ProtocolOptions{
			Protocol:             "vless",
			Security:             "reality",
			Transport:            "tcp",
			Flow:                 "xtls-rprx-vision",
			RealityHandshake:     "www.microsoft.com",
			RealityHandshakePort: 443,
			RealityPublicKey:     pub,
			RealityShortID:       sid,
		},
	}

	for _, addr := range []string{"203.0.113.10", "socks.example.com", "192.168.1.25", "10.0.0.8", "127.0.0.1", "::1"} {
		n := base
		n.Socks5Address = addr
		n.Socks5Port = 1080
		n.Socks5Username = "isp-user"
		n.Socks5Password = "isp-pass"
		if err := n.validateProtocol(); err != nil {
			t.Fatalf("expected valid socks5 host %s, got %v", addr, err)
		}
	}

	invalidCases := []func(*Node){
		func(n *Node) { n.Socks5Address = "169.254.169.254"; n.Socks5Port = 1080 },
		func(n *Node) { n.Socks5Address = "fe80::1"; n.Socks5Port = 1080 },
		func(n *Node) { n.Socks5Address = "0.0.0.0"; n.Socks5Port = 1080 },
		func(n *Node) { n.Socks5Address = "224.0.0.1"; n.Socks5Port = 1080 },
		func(n *Node) { n.Socks5Address = "127.0.0.1"; n.Socks5Port = n.Port },
		func(n *Node) { n.Socks5Address = "203.0.113.10"; n.Socks5Port = 1080; n.Socks5Password = "secret-only" },
		func(n *Node) { n.Socks5Password = "orphan-password" },
		func(n *Node) {
			n.RelayAddress = "198.51.100.9"
			n.RelayPort = 443
			n.Socks5Address = "203.0.113.10"
			n.Socks5Port = 1080
		},
	}
	for i, mutate := range invalidCases {
		n := base
		mutate(&n)
		if err := n.validateProtocol(); err == nil {
			t.Fatalf("case %d: expected validation error", i)
		}
	}

	socksNode := base
	socksNode.Socks5Address = "127.0.0.1"
	socksNode.Socks5Port = 11080
	socksNode.Socks5Username = "home-user"
	socksNode.Socks5Password = "home-pass"

	directNode := base
	directNode.ID = "n2"
	directNode.CredentialID = "c2"
	directNode.UUID = "22222222-3333-4444-5555-666666666666"
	directNode.Port = 20444

	m := Model{
		Schema:   1,
		Template: ModelTemplate([]Node{socksNode, directNode}),
		Nodes:    []Node{socksNode, directNode},
	}
	if err := validateShape(m); err != nil {
		t.Fatalf("validateShape failed: %v", err)
	}

	raw, err := Render(m, "/var/lib/lineops/v1")
	if err != nil {
		t.Fatalf("Render failed: %v", err)
	}
	text := string(raw)
	if !strings.Contains(text, `"tag": "socks-n1"`) || !strings.Contains(text, `"server_port": 11080`) || !strings.Contains(text, `"password": "home-pass"`) {
		t.Fatalf("rendered config missing socks5 outbound: %s", text)
	}
	if strings.Contains(text, `"socks-n2"`) {
		t.Fatalf("direct node should not render socks outbound: %s", text)
	}

	clientJSON, _ := json.Marshal(ClientOutbound(socksNode, "edge.example.com"))
	mihomoJSON, _ := json.Marshal(MihomoProxy(socksNode, "edge.example.com"))
	for _, leaked := range []string{"11080", "home-user", "home-pass", "socks"} {
		if strings.Contains(string(clientJSON), leaked) || strings.Contains(string(mihomoJSON), leaked) {
			t.Fatalf("client config leaked upstream socks5 secret/address %q", leaked)
		}
	}
}

func TestTrialSocks5TargetsAuthAndForward(t *testing.T) {
	origin, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer origin.Close()
	go func() {
		for {
			c, err := origin.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	originAddr := origin.Addr().(*net.TCPAddr)

	m := Model{
		Nodes: []Node{{
			ID: "n1",
			ProtocolOptions: ProtocolOptions{
				Socks5Address:  "203.0.113.55",
				Socks5Port:     1080,
				Socks5Username: "u1",
			},
			Socks5Password: "p1",
		}},
	}
	stop, err := trialSocks5Targets(&m)
	if err != nil {
		t.Fatal(err)
	}
	defer stop()

	dialTrial := func(user, pass string) (string, error) {
		c, err := net.DialTimeout("tcp4", (&net.TCPAddr{IP: net.IPv4(127, 0, 0, 1), Port: int(m.Nodes[0].Socks5Port)}).String(), time.Second)
		if err != nil {
			return "", err
		}
		defer c.Close()
		_ = c.SetDeadline(time.Now().Add(2 * time.Second))
		if _, err := c.Write([]byte{0x05, 0x01, 0x02}); err != nil {
			return "", err
		}
		methodResp := make([]byte, 2)
		if _, err := io.ReadFull(c, methodResp); err != nil {
			return "", err
		}
		authReq := append([]byte{0x01, byte(len(user))}, []byte(user)...)
		authReq = append(authReq, byte(len(pass)))
		authReq = append(authReq, []byte(pass)...)
		if _, err := c.Write(authReq); err != nil {
			return "", err
		}
		authResp := make([]byte, 2)
		if _, err := io.ReadFull(c, authResp); err != nil || authResp[1] != 0x00 {
			return "", io.ErrUnexpectedEOF
		}
		req := []byte{0x05, 0x01, 0x00, 0x01, 127, 0, 0, 1, 0, 0}
		binary.BigEndian.PutUint16(req[8:], uint16(originAddr.Port))
		if _, err := c.Write(req); err != nil {
			return "", err
		}
		connResp := make([]byte, 10)
		if _, err := io.ReadFull(c, connResp); err != nil || connResp[1] != 0x00 {
			return "", io.ErrUnexpectedEOF
		}
		if _, err := c.Write([]byte("ping-socks5")); err != nil {
			return "", err
		}
		buf := make([]byte, 11)
		if _, err := io.ReadFull(c, buf); err != nil {
			return "", err
		}
		return string(buf), nil
	}

	if _, err := dialTrial("u1", "wrong-pass"); err == nil {
		t.Fatal("expected wrong socks5 password to fail")
	}
	got, err := dialTrial("u1", "p1")
	if err != nil || got != "ping-socks5" {
		t.Fatalf("expected ping-socks5 roundtrip, got %q err=%v", got, err)
	}
}

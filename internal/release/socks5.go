// Package release 上游 SOCKS5 链式出口参数校验、sing-box 出站渲染与隔离命名空间试运行桩。
package release

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"time"
)

// HasSocks5Outbound 判断节点是否启用了上游 SOCKS5 链式落地出口。
func (o ProtocolOptions) HasSocks5Outbound() bool {
	return o.Socks5Address != "" || o.Socks5Port != 0 || o.Socks5Username != ""
}

func (o ProtocolOptions) validateSocks5() error {
	if !o.HasSocks5Outbound() {
		return nil
	}
	if o.RelayAddress != "" || o.RelayPort != 0 {
		return errors.New("TCP 中转模式不能同时配置上游 SOCKS5 出口，请使用直连模式配置上游 SOCKS5")
	}
	if !validSocks5Host(o.Socks5Address) || o.Socks5Port == 0 {
		return errors.New("上游 SOCKS5 需要有效的地址与端口（1–65535）")
	}
	if len(o.Socks5Username) > 255 || strings.ContainsAny(o.Socks5Username, "\r\n\x00") {
		return errors.New("上游 SOCKS5 账号长度不能超过 255 字节且不能包含控制字符")
	}
	return nil
}

// validSocks5Host 允许公网 IP/域名、局域网内网 IP（同网段设备）及本机回环 IP（frpc 反向穿透映射端口），
// 同时严格阻断未指定地址、组播及云厂商链路本地元数据网段（169.254.0.0/16 / fe80::/10）。
func validSocks5Host(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		ip = ip.Unmap()
		return ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast() && !ip.IsLinkLocalMulticast()
	}
	return len(host) <= 253 && serverNamePattern.MatchString(host) && !strings.Contains(host, "..")
}

func (n Node) validateSocks5Credentials() error {
	if !n.HasSocks5Outbound() {
		if n.Socks5Password != "" {
			return errors.New("未启用上游 SOCKS5 时不能包含 SOCKS5 密码")
		}
		return nil
	}
	if len(n.Socks5Password) > 255 || strings.ContainsAny(n.Socks5Password, "\r\n\x00") {
		return errors.New("上游 SOCKS5 密码长度不能超过 255 字节且不能包含控制字符")
	}
	if n.Socks5Password != "" && n.Socks5Username == "" {
		return errors.New("填写上游 SOCKS5 密码时须同时填写 SOCKS5 账号")
	}
	// 防止本机回环 SOCKS5 误指向节点自身入站监听端口造成转发死循环。
	if n.Port > 0 && n.Socks5Port == n.Port {
		if ip, err := netip.ParseAddr(n.Socks5Address); err == nil && (ip.IsLoopback() || n.Socks5Address == n.Listen) {
			return errors.New("本机 SOCKS5 端口不能与当前节点入站监听端口相同")
		}
	}
	return nil
}

func socks5Outbound(n Node, tag string) map[string]any {
	out := map[string]any{
		"type":        "socks",
		"tag":         tag,
		"server":      n.Socks5Address,
		"server_port": n.Socks5Port,
		"version":     "5",
	}
	if n.Socks5Username != "" {
		out["username"] = n.Socks5Username
	}
	if n.Socks5Password != "" {
		out["password"] = n.Socks5Password
	}
	return out
}

func validHandshake(host string) bool {
	if ip, err := netip.ParseAddr(host); err == nil {
		return ip.Zone() == "" && !ip.IsUnspecified() && !ip.IsMulticast() && !ip.IsLinkLocalUnicast()
	}
	return serverNamePattern.MatchString(host) && !strings.Contains(host, "..")
}

func NewRealityKey() (private, public, shortID string, err error) {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	if err != nil {
		return "", "", "", err
	}
	id := make([]byte, 8)
	if _, err = rand.Read(id); err != nil {
		return "", "", "", err
	}
	return base64.RawURLEncoding.EncodeToString(key.Bytes()), base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()), hex.EncodeToString(id), nil
}

func PublicRelayIP(host string) bool {
	ip, err := netip.ParseAddr(host)
	if err != nil {
		return false
	}
	ip = ip.Unmap()
	return ip.Zone() == "" && ip.IsGlobalUnicast() && !ip.IsPrivate() && !ip.IsLoopback() && !ip.IsLinkLocalUnicast() && !netip.MustParsePrefix("100.64.0.0/10").Contains(ip)
}

// trialSocks5Targets 仅在隔离网络命名空间（PrivateNetwork=yes）试运行阶段调用：
// 在命名空间本机启动最小 RFC 1928/1929 SOCKS5 服务端，验证 sing-box 出站握手、账号密码认证与本地探针转发。
func trialSocks5Targets(m *Model) (func(), error) {
	var listeners []net.Listener
	cleanup := func() {
		for _, l := range listeners {
			_ = l.Close()
		}
	}
	for i := range m.Nodes {
		if !m.Nodes[i].HasSocks5Outbound() {
			continue
		}
		l, err := net.Listen("tcp4", "127.0.0.1:0")
		if err != nil {
			cleanup()
			return nil, err
		}
		listeners = append(listeners, l)
		wantUser := m.Nodes[i].Socks5Username
		wantPass := m.Nodes[i].Socks5Password
		m.Nodes[i].Socks5Address = "127.0.0.1"
		m.Nodes[i].Socks5Port = uint16(l.Addr().(*net.TCPAddr).Port)
		go serveTrialSocks5(l, wantUser, wantPass)
	}
	return cleanup, nil
}

func serveTrialSocks5(l net.Listener, wantUser, wantPass string) {
	for {
		c, err := l.Accept()
		if err != nil {
			return
		}
		go handleTrialSocks5Conn(c, wantUser, wantPass)
	}
}

func handleTrialSocks5Conn(c net.Conn, wantUser, wantPass string) {
	defer c.Close()
	if err := c.SetDeadline(time.Now().Add(8 * time.Second)); err != nil {
		return
	}
	if !negotiateTrialSocks5Auth(c, wantUser, wantPass) {
		return
	}
	target, err := readTrialSocks5Target(c)
	if err != nil {
		return
	}
	upstream, err := net.DialTimeout("tcp", target, 3*time.Second)
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer upstream.Close()
	if _, err := c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0}); err != nil {
		return
	}
	done := make(chan struct{}, 2)
	go func() { _, _ = io.Copy(upstream, c); done <- struct{}{} }()
	go func() { _, _ = io.Copy(c, upstream); done <- struct{}{} }()
	<-done
}

func negotiateTrialSocks5Auth(c net.Conn, wantUser, wantPass string) bool {
	hdr := make([]byte, 2)
	if _, err := io.ReadFull(c, hdr); err != nil || hdr[0] != 0x05 {
		return false
	}
	methods := make([]byte, int(hdr[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return false
	}
	if wantUser == "" {
		_, err := c.Write([]byte{0x05, 0x00})
		return err == nil
	}
	if _, err := c.Write([]byte{0x05, 0x02}); err != nil {
		return false
	}
	authHdr := make([]byte, 2)
	if _, err := io.ReadFull(c, authHdr); err != nil || authHdr[0] != 0x01 {
		return false
	}
	uBuf := make([]byte, int(authHdr[1]))
	if _, err := io.ReadFull(c, uBuf); err != nil {
		return false
	}
	pLen := make([]byte, 1)
	if _, err := io.ReadFull(c, pLen); err != nil {
		return false
	}
	pBuf := make([]byte, int(pLen[0]))
	if _, err := io.ReadFull(c, pBuf); err != nil {
		return false
	}
	if string(uBuf) != wantUser || string(pBuf) != wantPass {
		_, _ = c.Write([]byte{0x01, 0x01})
		return false
	}
	_, err := c.Write([]byte{0x01, 0x00})
	return err == nil
}

func readTrialSocks5Target(c net.Conn) (string, error) {
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[1] != 0x01 {
		return "", errors.New("invalid socks5 connect request")
	}
	var host string
	switch req[3] {
	case 0x01:
		ip := make([]byte, 4)
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	case 0x03:
		dLen := make([]byte, 1)
		if _, err := io.ReadFull(c, dLen); err != nil {
			return "", err
		}
		dBuf := make([]byte, int(dLen[0]))
		if _, err := io.ReadFull(c, dBuf); err != nil {
			return "", err
		}
		host = string(dBuf)
	case 0x04:
		ip := make([]byte, 16)
		if _, err := io.ReadFull(c, ip); err != nil {
			return "", err
		}
		host = net.IP(ip).String()
	default:
		return "", errors.New("unsupported socks5 address type")
	}
	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(c, portBuf); err != nil {
		return "", err
	}
	port := binary.BigEndian.Uint16(portBuf)
	return net.JoinHostPort(host, strconv.Itoa(int(port))), nil
}

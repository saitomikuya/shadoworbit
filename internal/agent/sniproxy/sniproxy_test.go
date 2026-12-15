package sniproxy

import (
	"bytes"
	"context"
	"encoding/binary"
	"io"
	"net"
	"strconv"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"snell-panel/internal/protocol"
)

type recordedDial struct {
	Host string
	Port int
	User string
	Pass string
}

type mockSocks5Server struct {
	addr     string
	ln       net.Listener
	requireU string
	requireP string
	reply    string
	dials    atomic.Int64
	mu       sync.Mutex
	recorded []recordedDial
}

func startMockSocks5Server(t *testing.T, user, pass, reply string) *mockSocks5Server {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen mock socks5: %v", err)
	}
	m := &mockSocks5Server{
		addr:     ln.Addr().String(),
		ln:       ln,
		requireU: user,
		requireP: pass,
		reply:    reply,
	}
	go m.serve()
	t.Cleanup(func() { _ = ln.Close() })
	return m
}

func (m *mockSocks5Server) serve() {
	for {
		c, err := m.ln.Accept()
		if err != nil {
			return
		}
		go m.handle(c)
	}
}

func (m *mockSocks5Server) handle(c net.Conn) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(5 * time.Second))

	var hdr [2]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil || hdr[0] != 0x05 {
		return
	}
	methods := make([]byte, hdr[1])
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}

	var gotUser, gotPass string
	if m.requireU != "" {
		hasAuth := false
		for _, mm := range methods {
			if mm == 0x02 {
				hasAuth = true
				break
			}
		}
		if !hasAuth {
			_, _ = c.Write([]byte{0x05, 0xFF})
			return
		}
		_, _ = c.Write([]byte{0x05, 0x02})

		var authHdr [2]byte
		if _, err := io.ReadFull(c, authHdr[:]); err != nil || authHdr[0] != 0x01 {
			return
		}
		uBuf := make([]byte, authHdr[1])
		if _, err := io.ReadFull(c, uBuf); err != nil {
			return
		}
		var pLen [1]byte
		if _, err := io.ReadFull(c, pLen[:]); err != nil {
			return
		}
		pBuf := make([]byte, pLen[0])
		if _, err := io.ReadFull(c, pBuf); err != nil {
			return
		}
		gotUser, gotPass = string(uBuf), string(pBuf)
		if gotUser != m.requireU || gotPass != m.requireP {
			_, _ = c.Write([]byte{0x01, 0x01})
			return
		}
		_, _ = c.Write([]byte{0x01, 0x00})
	} else {
		_, _ = c.Write([]byte{0x05, 0x00})
	}

	var reqHdr [4]byte
	if _, err := io.ReadFull(c, reqHdr[:]); err != nil || reqHdr[0] != 0x05 || reqHdr[1] != 0x01 || reqHdr[3] != 0x03 {
		return
	}
	var hostLen [1]byte
	if _, err := io.ReadFull(c, hostLen[:]); err != nil {
		return
	}
	hostBuf := make([]byte, hostLen[0])
	if _, err := io.ReadFull(c, hostBuf); err != nil {
		return
	}
	var portBuf [2]byte
	if _, err := io.ReadFull(c, portBuf[:]); err != nil {
		return
	}
	targetPort := int(binary.BigEndian.Uint16(portBuf[:]))

	m.dials.Add(1)
	m.mu.Lock()
	m.recorded = append(m.recorded, recordedDial{
		Host: string(hostBuf),
		Port: targetPort,
		User: gotUser,
		Pass: gotPass,
	})
	m.mu.Unlock()

	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0})
	_ = c.SetDeadline(time.Time{})

	// Read client's forwarded initial payload and echo a fixed reply + initial payload length.
	buf := make([]byte, 4096)
	n, _ := c.Read(buf)
	if n > 0 {
		_, _ = c.Write([]byte(m.reply + ":" + strconv.Itoa(n)))
	}
}

func (m *mockSocks5Server) Records() []recordedDial {
	m.mu.Lock()
	defer m.mu.Unlock()
	out := make([]recordedDial, len(m.recorded))
	copy(out, m.recorded)
	return out
}

func buildTestTLSClientHello(sni string) []byte {
	var ext bytes.Buffer
	if sni != "" {
		nameBytes := []byte(sni)
		listLen := 1 + 2 + len(nameBytes)
		extPayloadLen := 2 + listLen
		_ = binary.Write(&ext, binary.BigEndian, uint16(0x0000))
		_ = binary.Write(&ext, binary.BigEndian, uint16(extPayloadLen))
		_ = binary.Write(&ext, binary.BigEndian, uint16(listLen))
		ext.WriteByte(0x00)
		_ = binary.Write(&ext, binary.BigEndian, uint16(len(nameBytes)))
		ext.Write(nameBytes)
	}

	var helloBody bytes.Buffer
	helloBody.Write([]byte{0x03, 0x03})                 // client version TLS 1.2
	helloBody.Write(make([]byte, 32))                   // random
	helloBody.WriteByte(0x00)                           // session_id length
	helloBody.Write([]byte{0x00, 0x02, 0x13, 0x01})     // cipher suites
	helloBody.Write([]byte{0x01, 0x00})                 // compression methods
	_ = binary.Write(&helloBody, binary.BigEndian, uint16(ext.Len()))
	helloBody.Write(ext.Bytes())

	var handshake bytes.Buffer
	handshake.WriteByte(0x01)
	hsLen := helloBody.Len()
	handshake.WriteByte(byte(hsLen >> 16))
	handshake.WriteByte(byte(hsLen >> 8))
	handshake.WriteByte(byte(hsLen))
	handshake.Write(helloBody.Bytes())

	var rec bytes.Buffer
	rec.WriteByte(0x16)
	rec.Write([]byte{0x03, 0x01})
	_ = binary.Write(&rec, binary.BigEndian, uint16(handshake.Len()))
	rec.Write(handshake.Bytes())
	return rec.Bytes()
}

func splitHostPort(t *testing.T, addr string) (string, int) {
	t.Helper()
	h, pStr, err := net.SplitHostPort(addr)
	if err != nil {
		t.Fatalf("SplitHostPort(%q): %v", addr, err)
	}
	p, err := strconv.Atoi(pStr)
	if err != nil {
		t.Fatalf("Atoi(%q): %v", pStr, err)
	}
	return h, p
}

func TestSNIProxy_TLSAndHTTPForwardingAndFiltering(t *testing.T) {
	socks := startMockSocks5Server(t, "alice", "s3cr3t", "PROXIED")
	s5Host, s5Port := splitHostPort(t, socks.addr)

	srv := New(Options{
		HTTPAddr:  "127.0.0.1:0",
		HTTPSAddr: "127.0.0.1:0",
	})
	t.Cleanup(func() { _ = srv.Stop(context.Background()) })

	active, err := srv.ApplyConfig(Config{
		Enabled: true,
		Socks5: protocol.Socks5UnlockConfig{
			Server:   s5Host,
			Port:     s5Port,
			Username: "alice",
			Password: "s3cr3t",
		},
		Rules: []string{"netflix.com", "^openai.com"},
	})
	if err != nil || !active {
		t.Fatalf("ApplyConfig failed: active=%v err=%v", active, err)
	}

	// 1. HTTPS TLS ClientHello matching netflix.com -> forwarded with target port 443.
	ch := buildTestTLSClientHello("www.netflix.com")
	c1, err := net.DialTimeout("tcp", srv.HTTPSAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial https: %v", err)
	}
	if _, err := c1.Write(ch); err != nil {
		t.Fatal(err)
	}
	resp1, err := io.ReadAll(c1)
	_ = c1.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(resp1) != "PROXIED:"+strconv.Itoa(len(ch)) {
		t.Fatalf("unexpected TLS forward response: %q", string(resp1))
	}

	// 2. HTTP Host header matching ^openai.com -> forwarded with target port 80 (even if Host has :8080).
	httpReq := "GET / HTTP/1.1\r\nHost: openai.com:8080\r\nConnection: close\r\n\r\n"
	c2, err := net.DialTimeout("tcp", srv.HTTPAddr(), 2*time.Second)
	if err != nil {
		t.Fatalf("dial http: %v", err)
	}
	if _, err := c2.Write([]byte(httpReq)); err != nil {
		t.Fatal(err)
	}
	resp2, err := io.ReadAll(c2)
	_ = c2.Close()
	if err != nil {
		t.Fatal(err)
	}
	if string(resp2) != "PROXIED:"+strconv.Itoa(len(httpReq)) {
		t.Fatalf("unexpected HTTP forward response: %q", string(resp2))
	}

	// 3. Unmatched domain rejected without dialing SOCKS5.
	c3, err := net.DialTimeout("tcp", srv.HTTPSAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, _ = c3.Write(buildTestTLSClientHello("google.com"))
	resp3, _ := io.ReadAll(c3)
	_ = c3.Close()
	if len(resp3) != 0 {
		t.Fatalf("expected unmatched domain closed without reply, got %q", string(resp3))
	}

	recs := socks.Records()
	if len(recs) != 2 {
		t.Fatalf("expected 2 SOCKS5 dials, got %d: %+v", len(recs), recs)
	}
	if recs[0] != (recordedDial{Host: "www.netflix.com", Port: 443, User: "alice", Pass: "s3cr3t"}) {
		t.Fatalf("unexpected first dial: %+v", recs[0])
	}
	if recs[1] != (recordedDial{Host: "openai.com", Port: 80, User: "alice", Pass: "s3cr3t"}) {
		t.Fatalf("unexpected second dial: %+v", recs[1])
	}

	// 4. Hot-reload updates rules and SOCKS5 upstream without closing listeners.
	oldHTTPSAddr := srv.HTTPSAddr()
	socks2 := startMockSocks5Server(t, "", "", "SECOND")
	s5Host2, s5Port2 := splitHostPort(t, socks2.addr)
	active, err = srv.ApplyConfig(Config{
		Enabled: true,
		Socks5:  protocol.Socks5UnlockConfig{Server: s5Host2, Port: s5Port2},
		Rules:   []string{"disneyplus.com"},
	})
	if err != nil || !active {
		t.Fatalf("hot-reload failed: active=%v err=%v", active, err)
	}
	if srv.HTTPSAddr() != oldHTTPSAddr {
		t.Fatalf("expected listener address preserved on hot-reload: got %s want %s", srv.HTTPSAddr(), oldHTTPSAddr)
	}

	c4, err := net.DialTimeout("tcp", srv.HTTPSAddr(), 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	ch4 := buildTestTLSClientHello("www.disneyplus.com")
	_, _ = c4.Write(ch4)
	resp4, _ := io.ReadAll(c4)
	_ = c4.Close()
	if string(resp4) != "SECOND:"+strconv.Itoa(len(ch4)) {
		t.Fatalf("unexpected hot-reloaded response: %q", string(resp4))
	}

	// 5. Disable stops listeners cleanly.
	active, err = srv.ApplyConfig(Config{Enabled: false})
	if err != nil || active || srv.Active() {
		t.Fatalf("expected disabled sniproxy, got active=%v err=%v", active, err)
	}
}

func TestSNIProxy_BindConflictRollbackAndPeekGuards(t *testing.T) {
	occupied, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer occupied.Close()

	srv := New(Options{
		HTTPAddr:  "127.0.0.1:0",
		HTTPSAddr: occupied.Addr().String(), // deliberately fails second bind
	})
	defer srv.Stop(context.Background())

	active, err := srv.ApplyConfig(Config{
		Enabled: true,
		Socks5:  protocol.Socks5UnlockConfig{Server: "127.0.0.1", Port: 1080},
		Rules:   []string{"netflix.com"},
	})
	if err == nil || active || srv.Active() {
		t.Fatalf("expected bind conflict error and inactive server, got active=%v err=%v", active, err)
	}

	// Malformed TLS & HTTP inputs never panic and return errors.
	if _, _, err := parseTLSClientHelloSNI([]byte{0x17, 0x03, 0x03, 0x00, 0x05, 1, 2, 3, 4, 5}); err == nil {
		t.Fatal("expected non-handshake TLS record error")
	}
	if _, _, err := parseTLSClientHelloSNI(buildTestTLSClientHello("")); err == nil {
		t.Fatal("expected missing SNI error")
	}
	if _, _, err := parseHTTPHost([]byte("GET / HTTP/1.1\r\nHost: 127.0.0.1\r\n\r\n")); err == nil {
		t.Fatal("expected IP literal Host rejection")
	}
	if _, _, err := parseHTTPHost([]byte("GET / HTTP/1.1\r\nHost: a.com\r\nHost: b.com\r\n\r\n")); err == nil {
		t.Fatal("expected duplicate Host rejection")
	}
}

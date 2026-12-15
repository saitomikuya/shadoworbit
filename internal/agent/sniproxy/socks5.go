package sniproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"time"
)

func dialSocks5(
	ctx context.Context,
	proxyAddr string,
	username string,
	password string,
	targetHost string,
	targetPort int,
	dialTimeout time.Duration,
) (net.Conn, error) {
	if len(targetHost) == 0 || len(targetHost) > 255 {
		return nil, fmt.Errorf("sniproxy: invalid target host length %d", len(targetHost))
	}
	if targetPort < 1 || targetPort > 65535 {
		return nil, fmt.Errorf("sniproxy: invalid target port %d", targetPort)
	}
	if len(username) > 255 || len(password) > 255 {
		return nil, errors.New("sniproxy: socks5 credentials exceed 255 bytes")
	}

	if dialTimeout <= 0 {
		dialTimeout = DefaultDialTimeout
	}

	dialer := &net.Dialer{Timeout: dialTimeout}
	conn, err := dialer.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("sniproxy: dial socks5 %s: %w", proxyAddr, err)
	}

	stopWatch := context.AfterFunc(ctx, func() {
		_ = conn.Close()
	})
	cleanup := func(cause error) (net.Conn, error) {
		stopWatch()
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, cause
	}

	deadline := time.Now().Add(dialTimeout)
	if ctxDeadline, ok := ctx.Deadline(); ok && ctxDeadline.Before(deadline) {
		deadline = ctxDeadline
	}
	if err := conn.SetDeadline(deadline); err != nil {
		return cleanup(fmt.Errorf("sniproxy: set socks5 deadline: %w", err))
	}

	// RFC 1928 method negotiation.
	var greeting []byte
	if username == "" {
		greeting = []byte{0x05, 0x01, 0x00}
	} else {
		greeting = []byte{0x05, 0x02, 0x00, 0x02}
	}
	if _, err := conn.Write(greeting); err != nil {
		return cleanup(fmt.Errorf("sniproxy: write socks5 greeting: %w", err))
	}

	var methodResp [2]byte
	if _, err := io.ReadFull(conn, methodResp[:]); err != nil {
		return cleanup(fmt.Errorf("sniproxy: read socks5 method selection: %w", err))
	}
	if methodResp[0] != 0x05 {
		return cleanup(fmt.Errorf("sniproxy: unexpected socks version %d", methodResp[0]))
	}
	switch methodResp[1] {
	case 0x00:
		// No authentication required.
	case 0x02:
		if username == "" {
			return cleanup(errors.New("sniproxy: socks5 server requires authentication"))
		}
		authReq := make([]byte, 0, 3+len(username)+len(password))
		authReq = append(authReq, 0x01, byte(len(username)))
		authReq = append(authReq, username...)
		authReq = append(authReq, byte(len(password)))
		authReq = append(authReq, password...)
		if _, err := conn.Write(authReq); err != nil {
			return cleanup(fmt.Errorf("sniproxy: write socks5 auth: %w", err))
		}
		var authResp [2]byte
		if _, err := io.ReadFull(conn, authResp[:]); err != nil {
			return cleanup(fmt.Errorf("sniproxy: read socks5 auth reply: %w", err))
		}
		if authResp[0] != 0x01 || authResp[1] != 0x00 {
			return cleanup(fmt.Errorf("sniproxy: socks5 authentication failed (status=%d)", authResp[1]))
		}
	case 0xFF:
		return cleanup(errors.New("sniproxy: socks5 server rejected all auth methods"))
	default:
		return cleanup(fmt.Errorf("sniproxy: unsupported socks5 auth method 0x%02x", methodResp[1]))
	}

	// RFC 1928 CONNECT request using domain name (ATYP=0x03) so the remote SOCKS5 node resolves DNS.
	req := make([]byte, 0, 7+len(targetHost))
	req = append(req, 0x05, 0x01, 0x00, 0x03, byte(len(targetHost)))
	req = append(req, targetHost...)
	req = append(req, byte(targetPort>>8), byte(targetPort&0xFF))
	if _, err := conn.Write(req); err != nil {
		return cleanup(fmt.Errorf("sniproxy: write socks5 connect: %w", err))
	}

	var repHdr [4]byte
	if _, err := io.ReadFull(conn, repHdr[:]); err != nil {
		return cleanup(fmt.Errorf("sniproxy: read socks5 connect reply: %w", err))
	}
	if repHdr[0] != 0x05 {
		return cleanup(fmt.Errorf("sniproxy: unexpected socks5 reply version %d", repHdr[0]))
	}
	if repHdr[1] != 0x00 {
		return cleanup(fmt.Errorf("sniproxy: socks5 connect rejected (rep=0x%02x)", repHdr[1]))
	}

	switch repHdr[3] {
	case 0x01:
		var rest [6]byte
		if _, err := io.ReadFull(conn, rest[:]); err != nil {
			return cleanup(fmt.Errorf("sniproxy: read socks5 ipv4 bind addr: %w", err))
		}
	case 0x04:
		var rest [18]byte
		if _, err := io.ReadFull(conn, rest[:]); err != nil {
			return cleanup(fmt.Errorf("sniproxy: read socks5 ipv6 bind addr: %w", err))
		}
	case 0x03:
		var lenBuf [1]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return cleanup(fmt.Errorf("sniproxy: read socks5 domain bind len: %w", err))
		}
		rest := make([]byte, int(lenBuf[0])+2)
		if _, err := io.ReadFull(conn, rest); err != nil {
			return cleanup(fmt.Errorf("sniproxy: read socks5 domain bind addr: %w", err))
		}
	default:
		return cleanup(fmt.Errorf("sniproxy: unsupported socks5 reply atyp 0x%02x", repHdr[3]))
	}

	if !stopWatch() {
		_ = conn.Close()
		if ctxErr := ctx.Err(); ctxErr != nil {
			return nil, ctxErr
		}
		return nil, context.Canceled
	}
	if err := conn.SetDeadline(time.Time{}); err != nil {
		_ = conn.Close()
		return nil, fmt.Errorf("sniproxy: clear socks5 deadline: %w", err)
	}
	return conn, nil
}

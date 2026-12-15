package sniproxy

import (
	"bytes"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"time"
)

const maxPeekBytes = 16 * 1024

type protoMode uint8

const (
	protoHTTPS protoMode = iota + 1
	protoHTTP
)

func readAndExtractHost(conn net.Conn, mode protoMode, timeout time.Duration) (string, []byte, error) {
	if timeout <= 0 {
		timeout = DefaultPeekTimeout
	}
	if err := conn.SetReadDeadline(time.Now().Add(timeout)); err != nil {
		return "", nil, fmt.Errorf("sniproxy: set read deadline: %w", err)
	}
	defer func() {
		_ = conn.SetReadDeadline(time.Time{})
	}()

	buf := make([]byte, 0, 2048)
	tmp := make([]byte, 2048)

	for {
		n, err := conn.Read(tmp)
		if n > 0 {
			if len(buf)+n > maxPeekBytes {
				return "", nil, errors.New("sniproxy: initial client payload exceeds peek limit")
			}
			buf = append(buf, tmp[:n]...)

			var (
				host     string
				needMore bool
				parseErr error
			)
			switch mode {
			case protoHTTPS:
				host, needMore, parseErr = parseTLSClientHelloSNI(buf)
			case protoHTTP:
				host, needMore, parseErr = parseHTTPHost(buf)
			default:
				return "", nil, errors.New("sniproxy: unknown protocol mode")
			}
			if parseErr != nil {
				return "", nil, parseErr
			}
			if !needMore {
				return host, buf, nil
			}
		}
		if err != nil {
			if errors.Is(err, io.EOF) {
				return "", nil, errors.New("sniproxy: unexpected EOF before host header")
			}
			return "", nil, fmt.Errorf("sniproxy: read initial payload: %w", err)
		}
		if len(buf) >= maxPeekBytes {
			return "", nil, errors.New("sniproxy: host header not found within peek limit")
		}
	}
}

func parseTLSClientHelloSNI(buf []byte) (string, bool, error) {
	off := 0
	var hs []byte
	expectedTotal := -1

	for {
		if len(buf)-off < 5 {
			return "", true, nil
		}
		if buf[off] != 0x16 {
			return "", false, errors.New("sniproxy: not a TLS handshake record")
		}
		if buf[off+1] != 0x03 {
			return "", false, fmt.Errorf("sniproxy: unsupported TLS record major version 0x%02x", buf[off+1])
		}
		recLen := int(binary.BigEndian.Uint16(buf[off+3 : off+5]))
		if recLen == 0 || recLen > 16384 {
			return "", false, fmt.Errorf("sniproxy: invalid TLS record length %d", recLen)
		}
		if off+5+recLen > maxPeekBytes {
			return "", false, errors.New("sniproxy: TLS ClientHello exceeds peek limit")
		}
		if len(buf)-off < 5+recLen {
			return "", true, nil
		}

		hs = append(hs, buf[off+5:off+5+recLen]...)
		off += 5 + recLen

		if len(hs) >= 4 && expectedTotal < 0 {
			if hs[0] != 0x01 {
				return "", false, fmt.Errorf("sniproxy: expected TLS ClientHello (0x01), got 0x%02x", hs[0])
			}
			hsLen := int(hs[1])<<16 | int(hs[2])<<8 | int(hs[3])
			if hsLen < 38 || 4+hsLen > maxPeekBytes {
				return "", false, fmt.Errorf("sniproxy: invalid TLS ClientHello length %d", hsLen)
			}
			expectedTotal = 4 + hsLen
		}
		if expectedTotal > 0 && len(hs) >= expectedTotal {
			return extractSNIFromClientHello(hs[4:expectedTotal])
		}
		if off == len(buf) {
			return "", true, nil
		}
	}
}

func extractSNIFromClientHello(body []byte) (string, bool, error) {
	// client_version (2) + random (32) + session_id_length (1)
	if len(body) < 35 {
		return "", false, errors.New("sniproxy: truncated TLS ClientHello")
	}
	pos := 34
	sessLen := int(body[pos])
	pos++
	if pos+sessLen > len(body) {
		return "", false, errors.New("sniproxy: truncated TLS ClientHello session_id")
	}
	pos += sessLen

	if pos+2 > len(body) {
		return "", false, errors.New("sniproxy: truncated TLS ClientHello cipher_suites length")
	}
	csLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if csLen == 0 || csLen%2 != 0 || pos+csLen > len(body) {
		return "", false, errors.New("sniproxy: invalid TLS ClientHello cipher_suites")
	}
	pos += csLen

	if pos+1 > len(body) {
		return "", false, errors.New("sniproxy: truncated TLS ClientHello compression_methods length")
	}
	compLen := int(body[pos])
	pos++
	if compLen == 0 || pos+compLen > len(body) {
		return "", false, errors.New("sniproxy: invalid TLS ClientHello compression_methods")
	}
	pos += compLen

	if pos == len(body) {
		return "", false, errors.New("sniproxy: TLS ClientHello has no extensions")
	}
	if pos+2 > len(body) {
		return "", false, errors.New("sniproxy: truncated TLS ClientHello extensions length")
	}
	extTotal := int(binary.BigEndian.Uint16(body[pos : pos+2]))
	pos += 2
	if pos+extTotal > len(body) {
		return "", false, errors.New("sniproxy: truncated TLS ClientHello extensions")
	}
	extEnd := pos + extTotal

	for pos < extEnd {
		if pos+4 > extEnd {
			return "", false, errors.New("sniproxy: truncated TLS extension header")
		}
		extType := binary.BigEndian.Uint16(body[pos : pos+2])
		extLen := int(binary.BigEndian.Uint16(body[pos+2 : pos+4]))
		pos += 4
		if pos+extLen > extEnd {
			return "", false, errors.New("sniproxy: truncated TLS extension payload")
		}
		if extType == 0x0000 {
			if extLen < 2 {
				return "", false, errors.New("sniproxy: truncated TLS SNI extension")
			}
			listLen := int(binary.BigEndian.Uint16(body[pos : pos+2]))
			sniPos := pos + 2
			if sniPos+listLen > pos+extLen {
				return "", false, errors.New("sniproxy: truncated TLS SNI list")
			}
			sniEnd := sniPos + listLen
			for sniPos < sniEnd {
				if sniPos+3 > sniEnd {
					return "", false, errors.New("sniproxy: truncated TLS SNI entry")
				}
				nameType := body[sniPos]
				nameLen := int(binary.BigEndian.Uint16(body[sniPos+1 : sniPos+3]))
				sniPos += 3
				if sniPos+nameLen > sniEnd {
					return "", false, errors.New("sniproxy: truncated TLS SNI host_name")
				}
				if nameType == 0x00 {
					host, err := normalizeExtractedHost(string(body[sniPos : sniPos+nameLen]))
					if err != nil {
						return "", false, err
					}
					return host, false, nil
				}
				sniPos += nameLen
			}
			return "", false, errors.New("sniproxy: TLS SNI extension contains no host_name")
		}
		pos += extLen
	}

	return "", false, errors.New("sniproxy: TLS ClientHello missing SNI extension")
}

func parseHTTPHost(buf []byte) (string, bool, error) {
	if len(buf) == 0 {
		return "", true, nil
	}
	// Reject obvious binary/non-HTTP payloads early before waiting for \r\n\r\n.
	if b := buf[0]; (b < 'A' || b > 'Z') && (b < 'a' || b > 'z') {
		return "", false, errors.New("sniproxy: invalid HTTP request line")
	}

	headerEnd := bytes.Index(buf, []byte("\r\n\r\n"))
	if headerEnd < 0 {
		headerEnd = bytes.Index(buf, []byte("\n\n"))
	}
	if headerEnd < 0 {
		if len(buf) >= maxPeekBytes {
			return "", false, errors.New("sniproxy: HTTP headers exceed peek limit")
		}
		return "", true, nil
	}

	headerBlock := string(buf[:headerEnd])
	lines := strings.Split(headerBlock, "\n")
	if len(lines) == 0 {
		return "", false, errors.New("sniproxy: empty HTTP request")
	}
	reqLine := strings.TrimRight(lines[0], "\r")
	parts := strings.Split(reqLine, " ")
	if len(parts) != 3 || parts[0] == "" || parts[1] == "" || !strings.HasPrefix(parts[2], "HTTP/") {
		return "", false, errors.New("sniproxy: malformed HTTP request line")
	}

	var rawHost string
	hostCount := 0
	for _, line := range lines[1:] {
		line = strings.TrimRight(line, "\r")
		if len(line) >= 5 && strings.EqualFold(line[:5], "host:") {
			hostCount++
			if hostCount > 1 {
				return "", false, errors.New("sniproxy: multiple HTTP Host headers")
			}
			rawHost = strings.TrimSpace(line[5:])
		}
	}
	if hostCount == 0 || rawHost == "" {
		return "", false, errors.New("sniproxy: HTTP request missing Host header")
	}

	hostOnly := rawHost
	if h, portStr, err := net.SplitHostPort(rawHost); err == nil {
		if p, convErr := strconv.Atoi(portStr); convErr != nil || p < 1 || p > 65535 {
			return "", false, fmt.Errorf("sniproxy: invalid port in HTTP Host %q", rawHost)
		}
		hostOnly = h
	}
	host, err := normalizeExtractedHost(hostOnly)
	if err != nil {
		return "", false, err
	}
	return host, false, nil
}

func normalizeExtractedHost(raw string) (string, error) {
	h := strings.ToLower(strings.TrimSpace(raw))
	h = strings.TrimSuffix(h, ".")
	if h == "" || len(h) > 253 {
		return "", errors.New("sniproxy: empty or oversized hostname")
	}
	for i := 0; i < len(h); i++ {
		c := h[i]
		if c <= 0x20 || c >= 0x7f {
			return "", errors.New("sniproxy: invalid character in hostname")
		}
	}
	if strings.ContainsAny(h, "/\\[]@") {
		return "", fmt.Errorf("sniproxy: invalid hostname %q", raw)
	}
	if net.ParseIP(h) != nil || h == "localhost" {
		return "", fmt.Errorf("sniproxy: literal IP or localhost not allowed (%q)", raw)
	}
	return h, nil
}

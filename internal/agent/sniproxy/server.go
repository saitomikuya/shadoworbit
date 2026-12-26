package sniproxy

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"snell-panel/internal/agent/dnsproxy"
	"snell-panel/internal/protocol"
)

const (
	DefaultHTTPAddr    = "127.0.0.1:80"
	DefaultHTTPSAddr   = "127.0.0.1:443"
	DefaultDialTimeout = 10 * time.Second
	DefaultPeekTimeout = 5 * time.Second
	maxConcurrentConns = 512
	relayDrainTimeout  = 10 * time.Second
)

// Options configures the loopback SNI/HTTP-to-SOCKS5 forwarder.
type Options struct {
	HTTPAddr    string
	HTTPSAddr   string
	DialTimeout time.Duration
	PeekTimeout time.Duration
	Logger      *slog.Logger
}

// Config configures the active SOCKS5 upstream and domain rule matcher.
type Config struct {
	Enabled bool
	Socks5  protocol.Socks5UnlockConfig
	Rules   []string
}

type runtimeState struct {
	matcher      *dnsproxy.RuleMatcher
	proxyAddr    string
	username     string
	password     string
	bypassDomain string
}

// Server listens on loopback HTTP (80) and HTTPS (443) to forward matched
// Snell SNI/Host traffic through an upstream SOCKS5 proxy.
type Server struct {
	opts  Options
	state atomic.Pointer[runtimeState]

	mu        sync.Mutex
	active    bool
	httpLn    net.Listener
	httpsLn   net.Listener
	runCtx    context.Context
	runCancel context.CancelFunc
	sem       chan struct{}
	wg        sync.WaitGroup
}

// New constructs a loopback SNI/HTTP-to-SOCKS5 forwarder.
func New(opts Options) *Server {
	if strings.TrimSpace(opts.HTTPAddr) == "" {
		opts.HTTPAddr = DefaultHTTPAddr
	}
	if strings.TrimSpace(opts.HTTPSAddr) == "" {
		opts.HTTPSAddr = DefaultHTTPSAddr
	}
	if opts.DialTimeout <= 0 {
		opts.DialTimeout = DefaultDialTimeout
	}
	if opts.PeekTimeout <= 0 {
		opts.PeekTimeout = DefaultPeekTimeout
	}
	if opts.Logger == nil {
		opts.Logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		opts: opts,
		sem:  make(chan struct{}, maxConcurrentConns),
	}
}

// Active reports whether both loopback HTTP and HTTPS listeners are currently running.
func (s *Server) Active() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.active
}

// HTTPAddr returns the bound HTTP listener address, or "" if inactive.
func (s *Server) HTTPAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || s.httpLn == nil {
		return ""
	}
	return s.httpLn.Addr().String()
}

// HTTPSAddr returns the bound HTTPS listener address, or "" if inactive.
func (s *Server) HTTPSAddr() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	if !s.active || s.httpsLn == nil {
		return ""
	}
	return s.httpsLn.Addr().String()
}

// ApplyConfig reconciles listener lifecycle and hot-reloads rules/SOCKS5 settings.
// Returns (true, nil) when active, (false, nil) when intentionally disabled, or
// (false, err) when binding 127.0.0.1:80/443 fails.
func (s *Server) ApplyConfig(cfg Config) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if !cfg.Enabled {
		s.stopLocked()
		return false, nil
	}

	s5 := cfg.Socks5
	if err := protocol.NormalizeAndValidateSocks5Unlock(&s5, true); err != nil {
		s.stopLocked()
		return false, err
	}

	matcher := dnsproxy.ParseRules(cfg.Rules)
	if matcher.Len() == 0 {
		s.stopLocked()
		return false, nil
	}

	var bypassDomain string
	if net.ParseIP(s5.Server) == nil {
		bypassDomain = strings.ToLower(strings.TrimSuffix(strings.TrimSpace(s5.Server), "."))
	}

	next := &runtimeState{
		matcher:      matcher,
		proxyAddr:    net.JoinHostPort(s5.Server, strconv.Itoa(s5.Port)),
		username:     s5.Username,
		password:     s5.Password,
		bypassDomain: bypassDomain,
	}

	if s.active {
		s.state.Store(next)
		return true, nil
	}

	httpLn, err := net.Listen("tcp", s.opts.HTTPAddr)
	if err != nil {
		return false, fmt.Errorf("sniproxy: bind %s: %w", s.opts.HTTPAddr, err)
	}
	httpsLn, err := net.Listen("tcp", s.opts.HTTPSAddr)
	if err != nil {
		_ = httpLn.Close()
		return false, fmt.Errorf("sniproxy: bind %s: %w", s.opts.HTTPSAddr, err)
	}

	runCtx, runCancel := context.WithCancel(context.Background())
	if s.sem == nil {
		s.sem = make(chan struct{}, maxConcurrentConns)
	}
	s.state.Store(next)
	s.httpLn = httpLn
	s.httpsLn = httpsLn
	s.runCtx = runCtx
	s.runCancel = runCancel
	s.active = true

	s.wg.Add(2)
	go s.serveListener(runCtx, httpLn, protoHTTP, 80)
	go s.serveListener(runCtx, httpsLn, protoHTTPS, 443)
	return true, nil
}

// Stop shuts down active listeners and waits for active relay goroutines up to ctx.
func (s *Server) Stop(ctx context.Context) error {
	if ctx == nil {
		ctx = context.Background()
	}

	s.mu.Lock()
	if !s.active {
		s.mu.Unlock()
		return nil
	}
	s.stopBeginLocked()
	s.mu.Unlock()

	done := make(chan struct{})
	go func() {
		s.wg.Wait()
		close(done)
	}()

	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

func (s *Server) stopBeginLocked() {
	s.state.Store(nil)
	s.active = false
	if s.runCancel != nil {
		s.runCancel()
		s.runCancel = nil
	}
	if s.httpLn != nil {
		_ = s.httpLn.Close()
		s.httpLn = nil
	}
	if s.httpsLn != nil {
		_ = s.httpsLn.Close()
		s.httpsLn = nil
	}
}

func (s *Server) stopLocked() {
	if !s.active {
		s.state.Store(nil)
		return
	}
	s.stopBeginLocked()
	s.wg.Wait()
}

func (s *Server) serveListener(ctx context.Context, ln net.Listener, mode protoMode, targetPort int) {
	defer s.wg.Done()
	var tempDelay time.Duration
	for {
		conn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
				return
			}
			if tempDelay == 0 {
				tempDelay = 5 * time.Millisecond
			} else {
				tempDelay *= 2
			}
			if tempDelay > time.Second {
				tempDelay = time.Second
			}
			s.opts.Logger.Warn("sniproxy accept error; retrying", "addr", ln.Addr().String(), "backoff", tempDelay, "error", err)
			timer := time.NewTimer(tempDelay)
			select {
			case <-timer.C:
			case <-ctx.Done():
				timer.Stop()
				return
			}
			continue
		}
		tempDelay = 0

		select {
		case s.sem <- struct{}{}:
			s.wg.Add(1)
			go func(c net.Conn) {
				defer s.wg.Done()
				defer func() { <-s.sem }()
				s.handleConn(ctx, c, mode, targetPort)
			}(conn)
		default:
			s.opts.Logger.Warn("sniproxy concurrency limit reached; dropping connection", "port", targetPort, "limit", cap(s.sem))
			_ = conn.Close()
		}
	}
}

func (s *Server) handleConn(ctx context.Context, client net.Conn, mode protoMode, targetPort int) {
	defer client.Close()

	stopClientWatch := context.AfterFunc(ctx, func() {
		_ = client.Close()
	})
	defer stopClientWatch()

	host, peeked, err := readAndExtractHost(client, mode, s.opts.PeekTimeout)
	if err != nil {
		s.opts.Logger.Debug("sniproxy rejected connection during peek", "port", targetPort, "error", err)
		return
	}

	st := s.state.Load()
	if st == nil {
		return
	}
	if st.bypassDomain != "" && host == st.bypassDomain {
		s.opts.Logger.Warn("sniproxy blocked recursive loop to socks5 server domain", "host", host)
		return
	}
	if !st.matcher.MatchDomain(host) {
		s.opts.Logger.Debug("sniproxy rejected unmatched domain", "host", host, "port", targetPort)
		return
	}

	upstream, err := dialSocks5(ctx, st.proxyAddr, st.username, st.password, host, targetPort, s.opts.DialTimeout)
	if err != nil {
		s.opts.Logger.Warn("sniproxy socks5 dial failed", "host", host, "port", targetPort, "error", err)
		return
	}
	defer upstream.Close()

	stopUpstreamWatch := context.AfterFunc(ctx, func() {
		_ = upstream.Close()
	})
	defer stopUpstreamWatch()

	if s.opts.DialTimeout > 0 {
		_ = upstream.SetWriteDeadline(time.Now().Add(s.opts.DialTimeout))
	}
	if err := writeAll(upstream, peeked); err != nil {
		return
	}
	_ = upstream.SetWriteDeadline(time.Time{})

	relayBidirectional(client, upstream)
}

func writeAll(w io.Writer, data []byte) error {
	for len(data) > 0 {
		n, err := w.Write(data)
		data = data[n:]
		if err != nil {
			return err
		}
		if n == 0 {
			return io.ErrShortWrite
		}
	}
	return nil
}

type closeWriter interface {
	CloseWrite() error
}

func relayBidirectional(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	copySide := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(closeWriter); ok {
			_ = cw.CloseWrite()
		}
		_ = dst.SetReadDeadline(time.Now().Add(relayDrainTimeout))
	}

	go copySide(b, a)
	go copySide(a, b)
	wg.Wait()
}

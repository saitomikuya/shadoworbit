package dnsproxy

import (
	"context"
	"net"
	"testing"
	"time"

	"github.com/miekg/dns"
	"snell-panel/internal/protocol"
)

func TestCacheHonorsZeroShortAndNegativeTTL(t *testing.T) {
	c := newDNSCache(10, 0, time.Minute, time.Minute)
	now := time.Unix(1730000000, 0)
	q := dns.Question{Name: "low.example.", Qtype: dns.TypeA, Qclass: dns.ClassINET}
	key := makeCacheKey(q, false)
	a := &dns.A{Hdr: dns.RR_Header{Name: q.Name, Class: q.Qclass, Rrtype: dns.TypeA, Ttl: 0}, A: net.IPv4(192, 0, 2, 8)}
	resp := new(dns.Msg)
	resp.Answer = []dns.RR{a}
	c.Set(key, resp, now)
	if _, hit := c.Get(key, now); hit {
		t.Fatal("zero TTL cached")
	}
	a.Hdr.Ttl = 2
	c.Set(key, resp, now)
	msg, hit := c.Get(key, now.Add(time.Second))
	if !hit || msg.Answer[0].Header().Ttl != 1 {
		t.Fatal("short TTL not decremented")
	}
	if _, hit := c.Get(key, now.Add(2*time.Second)); hit {
		t.Fatal("short TTL extended")
	}
	resp.Answer = nil
	c.Set(key, resp, now)
	if _, hit := c.Get(key, now); hit {
		t.Fatal("empty answer without SOA cached")
	}
	resp.Ns = []dns.RR{&dns.SOA{Hdr: dns.RR_Header{Name: q.Name, Class: q.Qclass, Rrtype: dns.TypeSOA, Ttl: 120}, Minttl: 1}}
	c.Set(key, resp, now)
	if _, hit := c.Get(key, now); !hit {
		t.Fatal("valid SOA missing")
	}
	if _, hit := c.Get(key, now.Add(time.Second)); hit {
		t.Fatal("negative lifetime exceeded SOA minimum")
	}
}

func TestInspectionFencesSlowFillsAndIsolatesRuleChanges(t *testing.T) {
	start := func(ip string) *mockDNSServer {
		return startMockDNSServer(t, func(w dns.ResponseWriter, q *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(q)
			hdr := dns.RR_Header{Name: q.Question[0].Name, Class: dns.ClassINET, Rrtype: q.Question[0].Qtype, Ttl: 90}
			if hdr.Rrtype == dns.TypeAAAA {
				m.Answer = []dns.RR{&dns.AAAA{Hdr: hdr, AAAA: net.ParseIP("2001:db8::1")}}
			} else {
				m.Answer = []dns.RR{&dns.A{Hdr: hdr, A: net.ParseIP(ip)}}
			}
			_ = w.WriteMsg(m)
		})
	}
	a, b := start("192.0.2.1"), start("192.0.2.2")
	c := DefaultConfig()
	c.ListenPort = 0
	c.UpstreamDNS = a.addr
	c.Revision = 1
	s, err := New(c)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Start(context.Background()); err != nil {
		t.Fatal(err)
	}
	defer s.Stop(context.Background())
	req := protocol.DNSInspect{Domain: "Example.ORG", Type: "A"}
	get := func(want string) {
		t.Helper()
		m := exchangeQuery(t, "udp", s.Addr(), req.Domain, dns.TypeA, 0)
		if len(m.Answer) != 1 || m.Answer[0].(*dns.A).A.String() != want {
			t.Fatalf("unexpected answer %+v", m.Answer)
		}
	}
	get("192.0.2.1")
	state := s.snap.Load()
	cache := state.cache
	epoch := cache.version()
	key := makeCacheKey(dns.Question{Name: "example.org.", Qtype: dns.TypeA, Qclass: dns.ClassINET}, false)
	slow, ok := cache.Get(key, time.Now())
	if !ok {
		t.Fatal("missing entry")
	}
	if resp := exchangeQuery(t, "udp", s.Addr(), req.Domain, dns.TypeAAAA, 0); len(resp.Answer) != 1 {
		t.Fatal("missing AAAA")
	}
	req.Evict = true
	if !s.Inspect(req).Evicted {
		t.Fatal("A eviction failed")
	}
	cache.setIfCurrent(key, slow, time.Now(), epoch)
	req.Evict = false
	if s.Inspect(req).Cached || !s.Inspect(protocol.DNSInspect{Domain: req.Domain, Type: "AAAA"}).Cached {
		t.Fatal("slow fill survived or AAAA removed")
	}
	get("192.0.2.1")
	c.Revision++
	if err := s.UpdateConfig(c); err != nil {
		t.Fatal(err)
	}
	get("192.0.2.1")
	if a.Hits() != 3 {
		t.Fatalf("non-DNS revision lost cache: hits %d", a.Hits())
	}
	c.UpstreamDNS = b.addr
	c.Revision++
	if err := s.UpdateConfig(c); err != nil {
		t.Fatal(err)
	}
	get("192.0.2.2")
	c.Revision++
	c.UnlockEnabled = true
	c.UnlockServer = a.addr
	c.Rules = []string{"example.org"}
	if err := s.UpdateConfig(c); err != nil {
		t.Fatal(err)
	}
	get("192.0.2.1")
	if d := s.Inspect(protocol.DNSInspect{Domain: req.Domain, Type: "AAAA"}); d.Route != "empty" || d.Cached {
		t.Fatal("old dual-stack policy visible")
	}
	s.snap.Load().observe(context.DeadlineExceeded, nil)
	if d := s.Inspect(req); d.Revision != 4 || d.Timeouts != 1 || d.Route != "special" || d.Queries != 1 {
		t.Fatalf("wrong aggregate: %+v", d)
	}
}

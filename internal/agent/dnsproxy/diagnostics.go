package dnsproxy

import (
	"context"
	"errors"
	"net"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	"snell-panel/internal/protocol"
)

type dnsCounters struct {
	queries, hits, misses, timeouts, failures atomic.Uint64
}

func (st *runtimeState) route(q dns.Question) (string, bool) {
	if st.bypassDomain != "" {
		if norm, ok := normalizeQueryDomain(q.Name); ok && norm == st.bypassDomain {
			return "normal", false
		}
	}
	matched := st.matcher.MatchDomain(q.Name)
	if matched && st.unlockEnabled {
		if st.unlockMode == protocol.UnlockModeSocks5 {
			if st.syntheticIPv4 != nil {
				if isBlockedUnlockQtype(q.Qtype) {
					return "empty", true
				}
				if q.Qtype == dns.TypeA {
					return "socks5", true
				}
			}
			return "normal", true
		}
		if isBlockedUnlockQtype(q.Qtype) {
			return "empty", true
		}
		if st.unlockServer != "" {
			return "special", true
		}
	}
	return "normal", matched
}

func (st *runtimeState) observe(err error, resp *dns.Msg) {
	if err == nil && resp != nil && !isFailoverRcode(resp.Rcode) {
		return
	}
	var n net.Error
	if errors.Is(err, context.DeadlineExceeded) || (errors.As(err, &n) && n.Timeout()) {
		st.counts.timeouts.Add(1)
	} else if !errors.Is(err, context.Canceled) {
		st.counts.failures.Add(1)
	}
}

// Inspect uses the exact routing decision of the active listener. No request
// is sent upstream. Reading does not increment counters or promote LRU entries.
func (s *Server) Inspect(req protocol.DNSInspect) protocol.DNSInspection {
	st := s.snap.Load()
	d := protocol.DNSInspection{Revision: st.cfg.Revision, Capacity: st.cfg.CacheMaxEntries, Queries: st.counts.queries.Load(),
		Hits: st.counts.hits.Load(), Misses: st.counts.misses.Load(), Timeouts: st.counts.timeouts.Load(), Errors: st.counts.failures.Load()}
	var key dnsCacheKey
	if req.Normalize() && req.Domain != "" {
		q := dns.Question{Name: dns.Fqdn(req.Domain), Qtype: dns.StringToType[req.Type], Qclass: dns.ClassINET}
		d.Route, d.Matched = st.route(q)
		key = makeCacheKey(q, d.Route == "special")
	}
	if c := st.cache; c != nil {
		c.mu.Lock()
		defer c.mu.Unlock()
		if key.name != "" && d.Route != "empty" && d.Route != "socks5" {
			if req.Evict {
				c.generation++
			} // discard late fills already in flight
			if elem := c.items[key]; elem != nil {
				left := time.Until(elem.Value.(*dnsCacheEntry).expiresAt)
				if left > 0 {
					d.Cached = true
					d.ExpiresIn = int64((left + time.Second - 1) / time.Second)
				}
				if req.Evict {
					c.ll.Remove(elem)
					delete(c.items, key)
					d.Evicted = d.Cached
				}
			}
		}
		d.Entries = c.ll.Len()
	}
	return d
}

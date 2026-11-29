package dnsproxy

import (
	"container/list"
	"strings"
	"sync"
	"time"

	"github.com/miekg/dns"
)

const (
	DefaultCacheMaxEntries  = 4096
	DefaultCacheMinTTL      = 10 * time.Second
	DefaultCacheMaxTTL      = 600 * time.Second
	DefaultCacheNegativeTTL = 30 * time.Second
)

type dnsCacheKey struct {
	name        string
	qtype       uint16
	qclass      uint16
	unlockRoute bool
}

type dnsCacheEntry struct {
	key       dnsCacheKey
	msg       *dns.Msg
	storedAt  time.Time
	expiresAt time.Time
}

type dnsCache struct {
	mu         sync.Mutex
	maxEntries int
	minTTL     time.Duration
	maxTTL     time.Duration
	negTTL     time.Duration
	ll         *list.List
	items      map[dnsCacheKey]*list.Element
}

func newDNSCache(maxEntries int, minTTL, maxTTL, negTTL time.Duration) *dnsCache {
	if maxEntries <= 0 {
		return nil
	}
	if minTTL <= 0 {
		minTTL = DefaultCacheMinTTL
	}
	if maxTTL <= 0 {
		maxTTL = DefaultCacheMaxTTL
	}
	if maxTTL < minTTL {
		maxTTL = minTTL
	}
	if negTTL <= 0 {
		negTTL = DefaultCacheNegativeTTL
	}
	return &dnsCache{
		maxEntries: maxEntries,
		minTTL:     minTTL,
		maxTTL:     maxTTL,
		negTTL:     negTTL,
		ll:         list.New(),
		items:      make(map[dnsCacheKey]*list.Element, min(maxEntries, 256)),
	}
}

func makeCacheKey(q dns.Question, unlockRoute bool) dnsCacheKey {
	return dnsCacheKey{
		name:        strings.ToLower(dns.Fqdn(q.Name)),
		qtype:       q.Qtype,
		qclass:      q.Qclass,
		unlockRoute: unlockRoute,
	}
}

func (c *dnsCache) Get(key dnsCacheKey, now time.Time) (*dns.Msg, bool) {
	if c == nil {
		return nil, false
	}

	c.mu.Lock()
	elem, ok := c.items[key]
	if !ok {
		c.mu.Unlock()
		return nil, false
	}
	entry := elem.Value.(*dnsCacheEntry)
	if !now.Before(entry.expiresAt) {
		c.ll.Remove(elem)
		delete(c.items, key)
		c.mu.Unlock()
		return nil, false
	}

	c.ll.MoveToFront(elem)
	cloned := entry.msg.Copy()
	elapsedSec := uint32(0)
	if elapsed := now.Sub(entry.storedAt); elapsed > 0 {
		elapsedSec = uint32(elapsed / time.Second)
	}
	c.mu.Unlock()

	if elapsedSec > 0 {
		decrementSectionTTLs(cloned.Answer, elapsedSec)
		decrementSectionTTLs(cloned.Ns, elapsedSec)
		decrementSectionTTLs(cloned.Extra, elapsedSec)
	}
	return cloned, true
}

func (c *dnsCache) Set(key dnsCacheKey, resp *dns.Msg, now time.Time) {
	if c == nil || resp == nil || resp.Truncated {
		return
	}
	if resp.Rcode != dns.RcodeSuccess && resp.Rcode != dns.RcodeNameError {
		return
	}

	ttl := c.computeTTL(resp)
	if ttl <= 0 {
		return
	}

	sanitized := resp.Copy()
	stripOPTFromExtra(sanitized)

	entry := &dnsCacheEntry{
		key:       key,
		msg:       sanitized,
		storedAt:  now,
		expiresAt: now.Add(ttl),
	}

	c.mu.Lock()
	defer c.mu.Unlock()

	if elem, ok := c.items[key]; ok {
		elem.Value = entry
		c.ll.MoveToFront(elem)
		return
	}

	for c.ll.Len() >= c.maxEntries {
		back := c.ll.Back()
		if back == nil {
			break
		}
		evicted := back.Value.(*dnsCacheEntry)
		c.ll.Remove(back)
		delete(c.items, evicted.key)
	}

	elem := c.ll.PushFront(entry)
	c.items[key] = elem
}

func (c *dnsCache) Clear() {
	if c == nil {
		return
	}
	c.mu.Lock()
	c.ll.Init()
	clear(c.items)
	c.mu.Unlock()
}

func (c *dnsCache) computeTTL(resp *dns.Msg) time.Duration {
	if resp.Rcode == dns.RcodeSuccess && len(resp.Answer) > 0 {
		minRRTTL := uint32(0)
		hasTTL := false
		for _, rr := range resp.Answer {
			if rr == nil || rr.Header().Rrtype == dns.TypeOPT {
				continue
			}
			ttl := rr.Header().Ttl
			if !hasTTL || ttl < minRRTTL {
				minRRTTL = ttl
				hasTTL = true
			}
		}
		if !hasTTL || minRRTTL == 0 {
			return c.minTTL
		}
		d := time.Duration(minRRTTL) * time.Second
		if d < c.minTTL {
			return c.minTTL
		}
		if d > c.maxTTL {
			return c.maxTTL
		}
		return d
	}

	// Negative / empty NODATA response: honor SOA minimum or record TTL bounded to [min(5s, negTTL), negTTL].
	var negCandidate uint32
	hasSOA := false
	for _, rr := range resp.Ns {
		if soa, ok := rr.(*dns.SOA); ok && soa != nil {
			cand := soa.Hdr.Ttl
			if soa.Minttl > 0 && (cand == 0 || soa.Minttl < cand) {
				cand = soa.Minttl
			}
			if !hasSOA || cand < negCandidate {
				negCandidate = cand
				hasSOA = true
			}
		}
	}
	d := c.negTTL
	if hasSOA && negCandidate > 0 {
		d = time.Duration(negCandidate) * time.Second
	}
	minNeg := 5 * time.Second
	if c.negTTL < minNeg {
		minNeg = c.negTTL
	}
	if d < minNeg {
		d = minNeg
	}
	if d > c.negTTL {
		d = c.negTTL
	}
	return d
}

func decrementSectionTTLs(rrs []dns.RR, elapsedSec uint32) {
	for _, rr := range rrs {
		if rr == nil || rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		hdr := rr.Header()
		if hdr.Ttl > elapsedSec {
			hdr.Ttl -= elapsedSec
		} else {
			hdr.Ttl = 1
		}
	}
}

func stripOPTFromExtra(msg *dns.Msg) {
	if msg == nil || len(msg.Extra) == 0 {
		return
	}
	filtered := msg.Extra[:0]
	for _, rr := range msg.Extra {
		if rr != nil && rr.Header().Rrtype == dns.TypeOPT {
			continue
		}
		filtered = append(filtered, rr)
	}
	if len(filtered) == 0 {
		msg.Extra = nil
	} else {
		msg.Extra = filtered
	}
}

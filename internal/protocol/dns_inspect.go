package protocol

import (
	"golang.org/x/net/idna"
	"strings"
)

const (
	MsgTypeServerDNSInspect   = "server.dns_inspect"
	MsgTypeAgentDNSInspection = "agent.dns_inspection"
)

// DNSInspect asks for a local lookup only. No upstream resolution is involved.
type DNSInspect struct {
	Domain string `json:"domain"`
	Type   string `json:"type"`
	Evict  bool   `json:"evict"`
}

func (r *DNSInspect) Normalize() bool {
	r.Type = strings.ToUpper(strings.TrimSpace(r.Type))
	if r.Type == "" {
		r.Type = "A"
	}
	switch r.Type {
	case "A", "AAAA", "HTTPS", "SVCB":
	default:
		return false
	}
	raw := strings.TrimSpace(r.Domain)
	if raw == "" {
		r.Domain = ""
		return !r.Evict
	}
	if len(raw) > 1024 {
		return false
	}
	name, err := idna.Lookup.ToASCII(raw)
	if err != nil {
		return false
	}
	name = strings.TrimSuffix(name, ".")
	if name == "" || len(name) > 253 {
		return false
	}
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return false
		}
	}
	r.Domain = strings.ToLower(name)
	return true
}

// No qnames, record values, rules, client addresses or upstream URLs in replies.
type DNSInspection struct {
	Revision  int64  `json:"revision"`
	Entries   int    `json:"entries"`
	Capacity  int    `json:"capacity"`
	Hits      uint64 `json:"hits"`
	Misses    uint64 `json:"misses"`
	Queries   uint64 `json:"queries"`
	Timeouts  uint64 `json:"timeouts"`
	Errors    uint64 `json:"errors"`
	Matched   bool   `json:"matched"`
	Route     string `json:"route"`
	Cached    bool   `json:"cached"`
	ExpiresIn int64  `json:"expires_in"`
	Evicted   bool   `json:"evicted"`
}

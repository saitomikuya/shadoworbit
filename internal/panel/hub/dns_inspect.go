package hub

import (
	"context"
	"errors"
	"time"

	"snell-panel/internal/protocol"
)

var ErrInspectBusy = errors.New("DNS inspection already in progress")

type inspectWaiter struct {
	id    string
	reply chan protocol.DNSInspection
}

// InspectDNS allows one bounded request per active WS session. Replacements
// cannot satisfy a request sent to another Agent, even for the same node.
func (h *Hub) InspectDNS(ctx context.Context, nodeID int64, req protocol.DNSInspect) (protocol.DNSInspection, error) {
	var empty protocol.DNSInspection
	if !req.Normalize() {
		return empty, ErrInvalidCommand
	}
	s := h.getSession(nodeID)
	if s == nil {
		return empty, ErrNodeOffline
	}
	wait := &inspectWaiter{id: h.nextReqID(), reply: make(chan protocol.DNSInspection, 1)}
	if !s.inspection.CompareAndSwap(nil, wait) {
		return empty, ErrInspectBusy
	}
	defer s.inspection.CompareAndSwap(wait, nil)
	data, err := protocol.MarshalEnvelope(protocol.MsgTypeServerDNSInspect, wait.id, req)
	if err != nil {
		return empty, err
	}
	ctx, cancel := context.WithTimeout(ctx, 4*time.Second)
	defer cancel()
	if ctx.Err() != nil {
		return empty, ctx.Err()
	}
	if err := s.enqueue(data); err != nil {
		return empty, err
	}
	select {
	case <-ctx.Done():
		return empty, ctx.Err()
	case <-s.ctx.Done():
		return empty, ErrNodeOffline
	case reply := <-wait.reply:
		if h.getSession(nodeID) != s {
			return empty, ErrNodeOffline
		}
		return reply, nil
	}
}

func (s *agentSession) inspectReply(env protocol.Envelope) {
	wait := s.inspection.Load()
	if wait == nil || wait.id != env.ReqID {
		return
	}
	var reply protocol.DNSInspection
	if env.DecodePayload(&reply) != nil {
		return
	}
	switch reply.Route {
	case "", "normal", "special", "empty":
	default:
		return
	}
	select {
	case wait.reply <- reply:
	default:
	}
}

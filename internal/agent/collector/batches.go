package collector

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"maps"
	"sort"

	"snell-panel/internal/protocol"
)

// Aggregate counters remain readable by existing operators and diagnostics.
// Frozen windows are immutable, even as the next poll writes the same minute.
type trafficWindow struct {
	At          int64                   `json:"at"`
	Rx          uint64                  `json:"rx,omitempty"`
	Tx          uint64                  `json:"tx,omitempty"`
	Admin       uint64                  `json:"admin,omitempty"`
	Users       map[string]walUserDelta `json:"users,omitempty"`
	Approximate bool                    `json:"approximate,omitempty"`
}

const maxWindows = 7 * 24 * 60

func (w *walState) appendWindow(ts int64, rx, tx, admin uint64, users map[string]walUserDelta, active map[string]int64) {
	n := len(w.Windows)
	separate := n == 0 || (n == 1 && w.InFlight)
	if !separate {
		last := w.Windows[n-1]
		separate = last.At/60 != ts/60
		for name, d := range users {
			if prev, ok := last.Users[name]; ok && prev.UserID != d.UserID {
				separate = true
			}
		}
	}
	// Bound on-disk growth during very long outages. Do not drop bytes,
	// silently infer the missing intervals or modify an outstanding batch.
	if separate && n < maxWindows {
		w.Windows = append(w.Windows, trafficWindow{At: ts})
	} else if separate {
		w.Windows[n-1].Approximate = true
	}
	b := &w.Windows[len(w.Windows)-1]
	b.Rx += rx
	b.Tx += tx
	b.Admin += admin
	if len(users) == 0 {
		return
	}
	b.Users = maps.Clone(b.Users)
	if b.Users == nil {
		b.Users = make(map[string]walUserDelta)
	}
	for name, d := range users {
		if name == "" || (d.UpBytes == 0 && d.DownBytes == 0) {
			continue
		}
		u := b.Users[name]
		u.Username = name
		if u.UserID == 0 {
			u.UserID = d.UserID
			if u.UserID == 0 {
				u.UserID = active[name]
			}
		}
		u.UpBytes += d.UpBytes
		u.DownBytes += d.DownBytes
		b.Users[name] = u
	}
}

// StageBatch freezes exactly one interval before sending it. Both the ID and
// payload survive a disconnect or process restart. The callback only retires
// that interval. A v1 pending commit must never be replayed to a legacy peer.
func (c *Collector) StageBatch(ctx context.Context, health protocol.AgentHealth, reliable bool) (protocol.AgentMetrics, func() error, error) {
	m, err := c.SnapshotAndStageMetrics(ctx, health)
	if err != nil {
		return m, nil, err
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.opts.MinuteBuckets {
		return m, nil, errors.New("interval collection disabled")
	}
	m.NicRxDelta = 0
	m.NicTxDelta = 0
	m.AdminSnellBytes = 0
	m.UserDeltas = []protocol.UserTrafficDelta{}
	if len(c.wal.Windows) == 0 {
		return m, nil, nil
	}
	if c.wal.RequiresAck && !reliable {
		return m, nil, errors.New("unconfirmed traffic requires a compatible Panel")
	}
	if !c.wal.InFlight || (reliable && !c.wal.RequiresAck) {
		next := c.wal.clone()
		if next.Epoch == "" || next.InFlight {
			next.Sequence = 0
			var id [16]byte
			if _, err := rand.Read(id[:]); err != nil {
				return m, nil, err
			}
			next.Epoch = hex.EncodeToString(id[:])
		}
		next.InFlight = true
		next.Sequence++
		next.RequiresAck = reliable
		if err := c.commitWALWriteLocked(next, true); err != nil {
			return m, nil, err
		}
	}
	b := c.wal.Windows[0]
	seq, epoch := c.wal.Sequence, c.wal.Epoch
	if reliable {
		m.BatchEpoch = c.wal.Epoch
		m.BatchSequence = seq
		m.CapturedAt = b.At
		m.ResolutionLost = b.Approximate
	}
	m.PendingBatches = len(c.wal.Windows)
	m.NicRxDelta = b.Rx
	m.NicTxDelta = b.Tx
	m.AdminSnellBytes = b.Admin
	for name, u := range b.Users {
		m.UserDeltas = append(m.UserDeltas, protocol.UserTrafficDelta{UserID: u.UserID, Username: name, UpBytes: u.UpBytes, DownBytes: u.DownBytes})
	}
	sort.Slice(m.UserDeltas, func(i, j int) bool { return m.UserDeltas[i].Username < m.UserDeltas[j].Username })
	return m, func() error {
		c.mu.Lock()
		defer c.mu.Unlock()
		if !c.wal.InFlight || c.wal.Sequence != seq || c.wal.Epoch != epoch {
			return nil
		}
		next := c.wal.clone()
		next.NICRxDelta = subClamped(next.NICRxDelta, b.Rx)
		next.NICTxDelta = subClamped(next.NICTxDelta, b.Tx)
		next.AdminSnellBytes = subClamped(next.AdminSnellBytes, b.Admin)
		for name, u := range b.Users {
			cur := next.UserDeltas[name]
			cur.UpBytes = subClamped(cur.UpBytes, u.UpBytes)
			cur.DownBytes = subClamped(cur.DownBytes, u.DownBytes)
			if cur.UpBytes == 0 && cur.DownBytes == 0 {
				delete(next.UserDeltas, name)
			} else {
				next.UserDeltas[name] = cur
			}
		}
		next.Windows[0] = trafficWindow{}
		next.Windows = next.Windows[1:]
		next.InFlight = false
		next.RequiresAck = false
		if !reliable {
			next.Epoch = ""
			next.Sequence = 0
		}
		return c.commitWALWriteLocked(next, true)
	}, nil
}

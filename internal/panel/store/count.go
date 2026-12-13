package store

import (
	"math"
	"snell-panel/internal/protocol"
)

// CountedTraffic computes a node's counted cycle traffic according to mode,
// clamping negative inputs to 0 and preventing int64 overflow in "both" mode.
func CountedTraffic(rx, tx int64, mode string) int64 {
	if rx < 0 {
		rx = 0
	}
	if tx < 0 {
		tx = 0
	}
	switch mode {
	case protocol.TrafficCountTxOnly:
		return tx
	case protocol.TrafficCountRxOnly:
		return rx
	case protocol.TrafficCountMaxDir:
		if rx > tx {
			return rx
		}
		return tx
	case protocol.TrafficCountBoth:
		fallthrough
	default:
		if rx > math.MaxInt64-tx {
			return math.MaxInt64
		}
		return rx + tx
	}
}

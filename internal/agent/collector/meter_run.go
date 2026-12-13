package collector

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"
)

// MeterRun detects an exit without a final sample. It never estimates or
// credits missing bytes. The time is the detection time, not the crash time.
type MeterRun struct {
	path     string
	Open     bool  `json:"open"`
	Detected int64 `json:"detected,omitempty"`
}

func BeginMeterRun(dir string, now time.Time) (*MeterRun, bool, error) {
	m := &MeterRun{path: filepath.Join(dir, "meter_run.json")}
	data, err := os.ReadFile(m.path)
	if err != nil && !errors.Is(err, os.ErrNotExist) {
		return nil, false, fmt.Errorf("check meter status: %w", err)
	}
	interrupted := err == nil && (json.Unmarshal(data, m) != nil || m.Open)
	if interrupted {
		m.Detected = now.Unix()
	}
	m.Open = true
	if err := m.persist(); err != nil {
		return nil, false, err
	}
	return m, interrupted, nil
}

func (m *MeterRun) persist() error {
	data, err := json.Marshal(m)
	if err != nil {
		return err
	}
	return writeFileAtomic(m.path, data)
}

// Finish is called only after the processes and the collector have stopped
// and all pending samples have been synced to disk.
func (m *MeterRun) Finish() error {
	closed := *m
	closed.Open = false
	return closed.persist()
}

func (m *MeterRun) Warning(now time.Time) int64 {
	if m.Detected <= 0 || now.Unix()-m.Detected >= 86400 {
		return 0
	}
	return m.Detected
}

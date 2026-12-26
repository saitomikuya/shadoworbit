package scheduler

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"slices"
	"strings"
	"sync"
	"time"

	"snell-panel/internal/kernelmeta"
	"snell-panel/internal/panel/store"
	"snell-panel/internal/protocol"
)

// Only the current batch lives in memory. Restarting the Panel cannot
// automatically re-issue a command with an unknown outcome.
type kernelRollout struct {
	mu       sync.Mutex
	closed   bool
	view     KernelUpdateBatchResult
	commands map[int64]protocol.ServerKernelUpdate
	current  int64
	timer    *time.Timer
}

func (r *kernelRollout) snapshot() *KernelUpdateBatchResult {
	v := r.view
	v.Results = slices.Clone(r.view.Results)
	v.Dispatched = slices.Clone(r.view.Dispatched)
	v.Failed = slices.Clone(r.view.Failed)
	return &v
}

func (s *Scheduler) KernelRollout() *KernelUpdateBatchResult {
	r := &s.rollout
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.view.ID == "" {
		return nil
	}
	return r.snapshot()
}

func (s *Scheduler) startRollout(ctx context.Context, ids []int64, catalog *KernelCatalog, kernel, version, explicit, sha, proxy string) (*KernelUpdateBatchResult, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	result := KernelUpdateBatchResult{ID: hex.EncodeToString(nonce[:]), Kernel: kernel, Version: version, Dispatched: []int64{}, Failed: []KernelUpdateNodeResult{}}
	commands := make(map[int64]protocol.ServerKernelUpdate)
	reject := func(id int64, status, msg string) {
		item := KernelUpdateNodeResult{NodeID: id, Status: status, Error: msg}
		result.Failed = append(result.Failed, item)
		result.Results = append(result.Results, item)
	}
	for _, id := range ids {
		node, err := s.store.GetNodeByID(ctx, id)
		if errors.Is(err, store.ErrNotFound) {
			reject(id, "failed", "节点不存在")
			continue
		}
		if err != nil {
			return nil, err
		}
		if s.hub == nil || !s.hub.IsOnline(id) {
			reject(id, "offline", "节点离线")
			continue
		}
		if tel, ok := s.hub.GetTelemetry(id); !ok || !tel.VerifiedUpdates {
			reject(id, "failed", "请先更新 Agent 容器并等待首次上报")
			continue
		}
		arch := s.resolveNodeArch(node)
		if arch == "" {
			reject(id, "failed", "未识别节点架构")
			continue
		}
		raw, digest := explicit, sha
		if raw == "" {
			url, pin, ok := resolveCatalogDownload(catalog, kernel, version, arch)
			if !ok {
				reject(id, "failed", "版本目录缺少 "+arch+" 文件")
				continue
			}
			if digest != "" && pin != "" && !strings.EqualFold(pin, digest) {
				reject(id, "failed", "输入的 SHA-256 与目录不一致")
				continue
			}
			if digest == "" {
				digest = pin
			}
			raw = url
		}
		if digest == "" {
			digest = kernelmeta.Pin(raw)
		}
		if err := kernelmeta.VerifySource(raw, digest); err != nil {
			reject(id, "failed", err.Error())
			continue
		}
		commands[id] = protocol.ServerKernelUpdate{Kernel: kernel, Version: version, DownloadURL: raw, SHA256: digest, GitHubProxy: proxy, Arch: arch, UpdateID: result.ID}
		result.Results = append(result.Results, KernelUpdateNodeResult{NodeID: id, Status: "waiting"})
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if len(commands) == 0 {
		return &result, nil
	}
	r := &s.rollout
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed {
		return nil, context.Canceled
	}
	if r.view.Active {
		return nil, fmt.Errorf("%w: 上一批内核更新尚未完成", ErrInvalidArgument)
	}
	r.view = result
	r.commands = commands
	s.sendNextLocked()
	return r.snapshot(), nil
}

func (r *kernelRollout) halt(reason string) {
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	for i := range r.view.Results {
		n := &r.view.Results[i]
		if n.Status == "waiting" || n.Status == "dispatched" {
			n.Status = "halted"
			n.Error = reason
			r.view.Failed = append(r.view.Failed, *n)
		}
	}
	r.view.Active = false
	r.current = 0
	r.commands = nil
}

func (s *Scheduler) sendNextLocked() {
	r := &s.rollout
	if r.timer != nil {
		r.timer.Stop()
		r.timer = nil
	}
	for i := range r.view.Results {
		n := &r.view.Results[i]
		if n.Status != "waiting" {
			continue
		}
		id := n.NodeID
		cmd := r.commands[id]
		tel, ok := s.hub.GetTelemetry(id)
		if !ok || !tel.VerifiedUpdates || normalizeTelemetryArch(tel.Arch) != cmd.Arch || s.hub.SendKernelUpdate(context.Background(), id, cmd) != nil {
			r.halt("节点离线、架构或校验能力已变化，后续下发已停止")
			return
		}
		n.Status = "dispatched"
		r.view.Dispatched = append(r.view.Dispatched, id)
		r.current = id
		r.view.Active = true
		batchID := r.view.ID
		r.timer = time.AfterFunc(7*time.Minute, func() {
			r.mu.Lock()
			defer r.mu.Unlock()
			if r.view.ID == batchID && r.current == id {
				r.halt("等待结果超时，请核实节点后重试")
			}
		})
		return
	}
	r.halt("")
}

func (s *Scheduler) stopRolloutIfOffline(nodeID int64) {
	r := &s.rollout
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.view.Active && r.current == nodeID {
		r.halt("节点断开，更新结果待核实")
	}
}

func (s *Scheduler) kernelResult(id int64, ev protocol.AgentEvent) {
	r := &s.rollout
	r.mu.Lock()
	defer r.mu.Unlock()
	normStatus := strings.ToLower(strings.TrimSpace(ev.Status))
	if !r.view.Active || id != r.current || ev.UpdateID != r.view.ID || ev.Kernel != r.view.Kernel || !versionMatches(ev.Version, ev.Version, normalizeVersionKey(r.view.Version)) {
		return
	}
	for i := range r.view.Results {
		n := &r.view.Results[i]
		if n.NodeID != id {
			continue
		}
		switch normStatus {
		case "update_success":
			n.Status = "verified"
			s.sendNextLocked()
		case protocol.EventStatusSuccess:
			n.Status = "inactive"
			r.halt("上台服务未运行，无法核验运行状态，后续下发已停止")
		default:
			n.Status = "failed"
			n.Error = "校验或重启失败，请检查 Agent 日志和回滚结果"
			r.view.Failed = append(r.view.Failed, *n)
			r.halt("前序节点更新失败")
		}
		return
	}
}

package api

import (
	"errors"
	"net/http"

	"snell-panel/internal/panel/auth"
	"snell-panel/internal/panel/hub"
	"snell-panel/internal/protocol"
)

// The submitted domain is only in the request body; it is never part of
// the URL, echoed into the result, cached by the Panel, or saved in SQLite.
func (s *server) handleInspectDNS(w http.ResponseWriter, r *http.Request, _ *auth.AdminClaims) {
	w.Header().Set("Cache-Control", "private, no-store")
	id, err := parseID(r.PathValue("id"))
	var req protocol.DNSInspect
	if err != nil || decodeJSON(r, &req) != nil || !req.Normalize() {
		writeError(w, 400, "请填写有效域名和记录类型")
		return
	}
	result, err := s.hub.InspectDNS(r.Context(), id, req)
	switch {
	case err == nil:
		writeJSON(w, 200, result)
	case errors.Is(err, hub.ErrNodeOffline):
		writeError(w, 409, "节点未连接，请稍后重试")
	case errors.Is(err, hub.ErrInspectBusy):
		writeError(w, 409, "该节点正在诊断，请稍后重试")
	default:
		writeError(w, 504, "节点未返回诊断结果，请检查连接和 Agent 版本")
	}
}

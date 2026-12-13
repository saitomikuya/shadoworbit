// Package kernelmeta is shared by the Panel, Agent and image build.
// SHA256SUMS is a project pin, not a signature by the publisher.
package kernelmeta

import (
	_ "embed"
	"encoding/hex"
	"errors"
	"net/netip"
	"net/url"
	"strings"
)

//go:embed SHA256SUMS
var sums string

var pins = func() map[string]string {
	m := make(map[string]string)
	for _, line := range strings.Split(strings.TrimSpace(sums), "\n") {
		digest, raw, ok := strings.Cut(line, "  ")
		if !ok || !ValidDigest(digest) || !ValidURL(raw) || m[raw] != "" {
			panic("invalid kernel pin")
		}
		m[raw] = digest
	}
	return m
}()

func Pin(raw string) string { return pins[strings.TrimSpace(raw)] }

func ValidDigest(digest string) bool {
	if len(digest) != 64 {
		return false
	}
	_, err := hex.DecodeString(digest)
	return err == nil
}

// Local HTTP is supported only for a loopback fixture or local mirror.
func ValidURL(raw string) bool {
	u, err := url.Parse(raw)
	if err != nil || u.Hostname() == "" || u.User != nil || u.Fragment != "" {
		return false
	}
	host := strings.ToLower(u.Hostname())
	ip, err := netip.ParseAddr(host)
	return u.Scheme == "https" || (u.Scheme == "http" && (host == "localhost" || (err == nil && ip.IsLoopback())))
}

func VerifySource(raw, digest string) error {
	if !ValidURL(raw) {
		return errors.New("请使用不含登录信息的 HTTPS 内核下载地址")
	}
	if !ValidDigest(digest) {
		return errors.New("需要填写该架构文件的 SHA-256 摘要")
	}
	if known := Pin(raw); known != "" && !strings.EqualFold(digest, known) {
		return errors.New("SHA-256 与项目固定摘要不一致")
	}
	return nil
}

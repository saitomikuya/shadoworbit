package protocol

import (
	"encoding/base64"
	"errors"
	"fmt"
	"net"
	"strconv"
	"strings"
	"unicode"
)

func hasForbiddenControlChars(s string) bool {
	for _, r := range s {
		if unicode.IsControl(r) {
			return true
		}
	}
	return false
}

func isValidSnellPSK(psk string) bool {
	if psk == "" || hasForbiddenControlChars(psk) {
		return false
	}
	for _, r := range psk {
		if unicode.IsSpace(r) || r == ';' || r == '#' {
			return false
		}
	}
	return true
}

func NormalizeSTLSSNI(raw string) (host string, port int, joined string, err error) {
	if strings.IndexFunc(raw, unicode.IsSpace) != -1 || strings.ContainsAny(raw, ",=#;/?@\\") {
		return "", 0, "", errors.New("stls_sni contains invalid characters")
	}
	trimmed := raw
	if trimmed == "" {
		return "", 0, "", errors.New("stls_sni cannot be empty")
	}
	if hasForbiddenControlChars(trimmed) || strings.ContainsAny(trimmed, " \t") {
		return "", 0, "", fmt.Errorf("stls_sni %q contains invalid characters", raw)
	}

	if h, pStr, splitErr := net.SplitHostPort(trimmed); splitErr == nil {
		h = strings.TrimSpace(h)
		if h == "" || hasForbiddenControlChars(h) || strings.ContainsAny(h, " \t[]") {
			return "", 0, "", fmt.Errorf("invalid stls_sni host in %q", raw)
		}
		if (strings.HasPrefix(trimmed, "[") || strings.Contains(h, ":")) && net.ParseIP(h) == nil {
			return "", 0, "", fmt.Errorf("invalid bracketed stls_sni %q: interior must be an IP address", raw)
		}
		p, err := strconv.Atoi(pStr)
		if err != nil || p < 1 || p > 65535 {
			return "", 0, "", fmt.Errorf("invalid stls_sni port in %q: must be 1..65535", raw)
		}
		return h, p, net.JoinHostPort(h, strconv.Itoa(p)), nil
	} else if !strings.Contains(splitErr.Error(), "missing port in address") {
		return "", 0, "", fmt.Errorf("invalid stls_sni %q: %w", raw, splitErr)
	}

	// No port present; strip surrounding brackets ONLY if interior parses as a valid IP literal (e.g., "[::1]").
	h := trimmed
	if strings.HasPrefix(h, "[") && strings.HasSuffix(h, "]") {
		inner := h[1 : len(h)-1]
		if net.ParseIP(inner) == nil {
			return "", 0, "", fmt.Errorf("invalid bracketed stls_sni %q: interior must be an IP address", raw)
		}
		h = inner
	}
	if h == "" || strings.ContainsAny(h, "[]") || (strings.Contains(h, ":") && net.ParseIP(h) == nil) {
		return "", 0, "", fmt.Errorf("invalid stls_sni %q", raw)
	}
	return h, 443, net.JoinHostPort(h, "443"), nil
}

func isValidDNSIPPref(pref string) bool {
	switch pref {
	case "",
		DNSIPPrefPreferIPv4,
		DNSIPPrefPreferIPv6,
		DNSIPPrefIPv4Only,
		DNSIPPrefAuto:
		return true
	default:
		return false
	}
}

func validatePort(port int, name, kernel string) error {
	if port < 1 || port > 65535 {
		return newValidationError(kernel, "invalid %s %d: must be 1..65535", name, port)
	}
	return nil
}

func validateSS2022Key(cipher, key, label string) error {
	if strings.TrimSpace(key) == "" {
		return newValidationError(KernelSingBox, "%s cannot be empty", label)
	}
	if hasForbiddenControlChars(key) {
		return newValidationError(KernelSingBox, "%s contains forbidden control characters", label)
	}
	raw, err := base64.StdEncoding.DecodeString(key)
	if err != nil {
		return newValidationError(KernelSingBox, "%s must be valid base64: %v", label, err)
	}
	expectedLen := 16
	if cipher == CipherAES256GCM {
		expectedLen = 32
	}
	if len(raw) != expectedLen {
		return newValidationError(KernelSingBox, "%s must decode to %d bytes for cipher %s, got %d", label, expectedLen, cipher, len(raw))
	}
	return nil
}

// ConfigError identifies the component whose settings should be corrected.
type ConfigError struct {
	Kernel string
	Err    error
}

func (e *ConfigError) Error() string { return e.Err.Error() }
func (e *ConfigError) Unwrap() error { return e.Err }
func newValidationError(kernel, format string, args ...any) error {
	return &ConfigError{Kernel: kernel, Err: fmt.Errorf(format, args...)}
}

// ValidateServices applies the same field and listener rules at both ends
// of config sync. Local DNS/stats bindings and binary checks require an agent.
func ValidateServices(snell SnellConfig, ss SSConfig) error {
	// Validate Snell fields first if enabled.
	if snell.Enabled {
		if !IsValidSnellVersion(snell.Version) {
			return newValidationError(KernelSnellServer, "invalid snell version %q", snell.Version)
		}
		if snell.Obfs != "" && !IsValidSnellObfs(snell.Obfs) {
			return newValidationError(KernelSnellServer, "invalid snell obfs %q", snell.Obfs)
		}
		if !isValidDNSIPPref(snell.DNSIPPreference) {
			return newValidationError(KernelSnellServer, "invalid snell dns_ip_preference %q", snell.DNSIPPreference)
		}
		if err := validatePort(snell.PublicPort, "snell.public_port", KernelShadowTLS); err != nil {
			return err
		}
		if snell.InnerPort != 0 {
			if err := validatePort(snell.InnerPort, "snell.inner_port", KernelSnellServer); err != nil {
				return err
			}
		}
		if !isValidSnellPSK(snell.PSK) {
			return newValidationError(KernelSnellServer, "snell.psk must be non-empty without whitespace, control characters, or INI comment chars")
		}
		if strings.TrimSpace(snell.STLSPassword) == "" || hasForbiddenControlChars(snell.STLSPassword) {
			return newValidationError(KernelShadowTLS, "snell.stls_password must be non-empty without control characters")
		}
		if _, _, _, err := NormalizeSTLSSNI(snell.STLSSNI); err != nil {
			return newValidationError(KernelShadowTLS, "snell.stls_sni invalid: %v", err)
		}
	}

	// Validate SS fields if enabled.
	if ss.Enabled {
		if err := validatePort(ss.TCPPort, "ss.tcp_port", KernelSingBox); err != nil {
			return err
		}
		if err := validatePort(ss.UDPPort, "ss.udp_port", KernelSingBox); err != nil {
			return err
		}
		if !IsValidCipher(ss.Cipher) {
			return newValidationError(KernelSingBox, "invalid ss.cipher %q", ss.Cipher)
		}
		if _, _, _, err := NormalizeSTLSSNI(ss.STLSSNI); err != nil {
			return newValidationError(KernelSingBox, "ss.stls_sni invalid: %v", err)
		}
		if err := validateSS2022Key(ss.Cipher, ss.IPSK, "ss.ipsk"); err != nil {
			return err
		}
		seenUsers := make(map[string]struct{}, len(ss.Users))
		for i, u := range ss.Users {
			if strings.TrimSpace(u.Username) == "" || hasForbiddenControlChars(u.Username) {
				return newValidationError(KernelSingBox, "ss.users[%d].username must be non-empty without control characters", i)
			}
			if _, dup := seenUsers[u.Username]; dup {
				return newValidationError(KernelSingBox, "duplicate ss.users username %q", u.Username)
			}
			seenUsers[u.Username] = struct{}{}
			if strings.TrimSpace(u.STLSPassword) == "" || hasForbiddenControlChars(u.STLSPassword) {
				return newValidationError(KernelSingBox, "ss.users[%d].stls_password must be non-empty without control characters", i)
			}
			if err := validateSS2022Key(ss.Cipher, u.UPSK, fmt.Sprintf("ss.users[%d].upsk", i)); err != nil {
				return err
			}
		}
	}

	if snell.Enabled {
		if snell.PublicPort == snell.InnerPort {
			return newValidationError(KernelSnellServer, "snell.inner_port conflicts with snell.public_port")
		}
		if ss.Enabled && (ss.TCPPort == snell.PublicPort || ss.TCPPort == snell.InnerPort || (snell.InnerPort > 0 && ss.UDPPort == snell.InnerPort)) {
			return newValidationError(KernelSingBox, "ss port conflicts with snell port")
		}
	}
	return nil
}

// NormalizeAndValidateSocks5Unlock normalizes and validates a SOCKS5 unlock proxy configuration.
func NormalizeAndValidateSocks5Unlock(cfg *Socks5UnlockConfig, required bool) error {
	if cfg == nil {
		if required {
			return errors.New("socks5_unlock_config is required")
		}
		return nil
	}
	cfg.Server = strings.TrimSpace(cfg.Server)
	if !required && cfg.Server == "" && cfg.Port == 0 && cfg.Username == "" && cfg.Password == "" {
		return nil
	}
	if required {
		if cfg.Server == "" {
			return errors.New("socks5_unlock_config.server is required")
		}
		if cfg.Port < 1 || cfg.Port > 65535 {
			return errors.New("socks5_unlock_config.port must be between 1 and 65535")
		}
	}
	if cfg.Server != "" {
		if strings.IndexFunc(cfg.Server, unicode.IsSpace) != -1 || hasForbiddenControlChars(cfg.Server) || strings.ContainsAny(cfg.Server, ",=#;/?@\\") {
			return fmt.Errorf("invalid socks5_unlock_config.server %q", cfg.Server)
		}
		if strings.HasPrefix(cfg.Server, "[") && strings.HasSuffix(cfg.Server, "]") {
			inner := cfg.Server[1 : len(cfg.Server)-1]
			if net.ParseIP(inner) == nil {
				return fmt.Errorf("invalid bracketed socks5_unlock_config.server %q: interior must be an IP address", cfg.Server)
			}
			cfg.Server = inner
		} else if strings.ContainsAny(cfg.Server, "[]") || (strings.Contains(cfg.Server, ":") && net.ParseIP(cfg.Server) == nil) {
			return fmt.Errorf("invalid socks5_unlock_config.server %q", cfg.Server)
		}
	}
	if cfg.Port != 0 && (cfg.Port < 1 || cfg.Port > 65535) {
		return errors.New("socks5_unlock_config.port must be between 1 and 65535")
	}
	if hasForbiddenControlChars(cfg.Username) {
		return errors.New("socks5_unlock_config.username contains forbidden control characters")
	}
	if hasForbiddenControlChars(cfg.Password) {
		return errors.New("socks5_unlock_config.password contains forbidden control characters")
	}
	if len(cfg.Username) > 255 {
		return errors.New("socks5_unlock_config.username must be at most 255 bytes")
	}
	if len(cfg.Password) > 255 {
		return errors.New("socks5_unlock_config.password must be at most 255 bytes")
	}
	if cfg.Password != "" && cfg.Username == "" {
		return errors.New("socks5_unlock_config.username is required when password is set")
	}
	return nil
}

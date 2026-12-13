package api

import "snell-panel/internal/protocol"

// List-specific allowlists keep the wire format used to configure agents
// intact. No protocol credential or embedded user is copied to a preview.
type snellPreview struct {
	Enabled         bool   `json:"enabled"`
	Version         string `json:"version"`
	PublicPort      int    `json:"public_port"`
	InnerPort       int    `json:"inner_port"`
	Obfs            string `json:"obfs"`
	TFO             bool   `json:"tfo"`
	DNSIPPreference string `json:"dns_ip_preference"`
	STLSSNI         string `json:"stls_sni"`
}

func previewSnellConfig(v protocol.SnellConfig) snellPreview {
	return snellPreview{Enabled: v.Enabled, Version: v.Version, PublicPort: v.PublicPort, InnerPort: v.InnerPort, Obfs: v.Obfs, TFO: v.TFO, DNSIPPreference: v.DNSIPPreference, STLSSNI: v.STLSSNI}
}

type ssPreview struct {
	Enabled bool   `json:"enabled"`
	TCPPort int    `json:"tcp_port"`
	UDPPort int    `json:"udp_port"`
	Cipher  string `json:"cipher"`
	STLSSNI string `json:"stls_sni"`
	TFO     bool   `json:"tfo"`
}

func previewSSConfig(v protocol.SSConfig) ssPreview {
	return ssPreview{Enabled: v.Enabled, TCPPort: v.TCPPort, UDPPort: v.UDPPort, Cipher: v.Cipher, STLSSNI: v.STLSSNI, TFO: v.TFO}
}

type nodeSummary struct {
	nodeDTO
	SnellConfig snellPreview `json:"snell_config"`
	SSConfig    ssPreview    `json:"ss_config"`
}

func summarizeNode(v nodeDTO) nodeSummary {
	return nodeSummary{nodeDTO: v, SnellConfig: previewSnellConfig(v.SnellConfig), SSConfig: previewSSConfig(v.SSConfig)}
}

type groupSummary struct {
	lbGroupDTO
	SnellConfig snellPreview `json:"snell_config"`
	SSConfig    ssPreview    `json:"ss_config"`
}

func summarizeGroup(v lbGroupDTO) groupSummary {
	return groupSummary{lbGroupDTO: v, SnellConfig: previewSnellConfig(v.SnellConfig), SSConfig: previewSSConfig(v.SSConfig)}
}

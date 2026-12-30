package proxy

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
)

// vmessMeta holds the VMess share-link parameters. The root package of
// sing-vmess implements the wire protocol (VMess AEAD header + stream).
type vmessMeta struct {
	UUID, Security, SNI, FP string
	Transport, Path, Host   string
	AlterID                 int
	NoTLS                   bool
}

func (p *ProxyMeta) vmessValue() vmessMeta {
	if m := p.vmess.Load(); m != nil {
		return *m
	}
	return vmessMeta{}
}

func (p *ProxyMeta) VMessUUID() string     { return p.vmessValue().UUID }
func (p *ProxyMeta) VMessSecurity() string { return p.vmessValue().Security }
func (p *ProxyMeta) VMessAlterID() int     { return p.vmessValue().AlterID }
func (p *ProxyMeta) VMessSNI() string      { return p.vmessValue().SNI }
func (p *ProxyMeta) VMessFP() string       { return p.vmessValue().FP }
func (p *ProxyMeta) VMessNoTLS() bool      { return p.vmessValue().NoTLS }

// SetVMess stores VMess-specific fields (copy-on-write on the atomic pointer).
func (p *Proxy) SetVMess(uuid, security string, alterID int, sni, fp string, noTLS bool) {
	p.ensureMeta()
	security = strings.ToLower(strings.TrimSpace(security))
	if security == "" {
		security = "auto"
	}
	p.meta.vmess.Store(&vmessMeta{
		UUID: uuid, Security: security, AlterID: alterID, SNI: sni, FP: fp, NoTLS: noTLS,
	})
}

func (p *Proxy) GetVMessUUID() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VMessUUID()
}

func (p *Proxy) GetVMessSecurity() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VMessSecurity()
}

func (p *Proxy) GetVMessAlterID() int {
	if p.meta == nil {
		return 0
	}
	return p.meta.VMessAlterID()
}

func (p *Proxy) GetVMessSNI() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VMessSNI()
}

func (p *Proxy) GetVMessFP() string {
	if p.meta == nil {
		return ""
	}
	return p.meta.VMessFP()
}

func (p *Proxy) GetVMessNoTLS() bool {
	if p.meta == nil {
		return false
	}
	return p.meta.VMessNoTLS()
}
func (p *Proxy) IsVMess() bool { return p.Schema == "vmess" }

// vmessJSON is the standard v2rayN share-link JSON payload.
type vmessJSON struct {
	V    string `json:"v"`
	PS   string `json:"ps,omitempty"`
	Add  string `json:"add"`
	Port string `json:"port"`
	ID   string `json:"id"`
	Aid  string `json:"aid"`
	Scy  string `json:"scy"`
	Net  string `json:"net"`
	Type string `json:"type,omitempty"`
	Host string `json:"host,omitempty"`
	Path string `json:"path,omitempty"`
	TLS  string `json:"tls,omitempty"`
	SNI  string `json:"sni,omitempty"`
	FP   string `json:"fp,omitempty"`
}

func parseVMessURL(token string) (Candidate, bool) {
	rest := token
	if !hasPrefixFoldASCII(rest, "vmess://") {
		return Candidate{}, false
	}
	rest = rest[8:]
	if i := strings.IndexAny(rest, "#? \t\r\n"); i >= 0 {
		rest = rest[:i]
	}
	raw, ok := decodeVMessBase64(rest)
	if !ok {
		return Candidate{}, false
	}
	var m vmessJSON
	if err := json.Unmarshal(raw, &m); err != nil {
		return Candidate{}, false
	}
	if m.V != "" && m.V != "2" {
		return Candidate{}, false
	}
	host := strings.TrimSpace(m.Add)
	port, ok := parsePort(strings.TrimSpace(m.Port))
	if !ok || !validShareHost(host) {
		return Candidate{}, false
	}
	if m.ID == "" || len(m.ID) > 128 {
		return Candidate{}, false
	}
	if strings.ContainsAny(m.ID, " \t\r\n\"'<>@") {
		return Candidate{}, false
	}
	aid := 0
	if m.Aid != "" {
		n, err := strconv.Atoi(m.Aid)
		if err != nil || n < 0 || n > 65535 {
			return Candidate{}, false
		}
		aid = n
	}
	security := strings.ToLower(strings.TrimSpace(m.Scy))
	if security == "" {
		security = "auto"
	}
	switch security {
	case "auto", "none", "zero", "aes-128-gcm", "chacha20-poly1305", "aes-128-cfb":
	default:
		return Candidate{}, false
	}
	network := strings.ToLower(strings.TrimSpace(m.Net))
	wsPath, wsHost := "", ""
	switch network {
	case "", "tcp", "raw":
		network = ""
		if typ := strings.ToLower(strings.TrimSpace(m.Type)); typ != "" && typ != "none" && typ != "http" {
			return Candidate{}, false
		}
	case "ws":
		wsPath = m.Path
		wsHost = m.Host
	default:
		return Candidate{}, false
	}
	securityTLS := strings.ToLower(strings.TrimSpace(m.TLS))
	noTLS := securityTLS == "" || securityTLS == "none"
	if !noTLS && securityTLS != "tls" {
		return Candidate{}, false
	}
	sni := strings.TrimSpace(m.SNI)
	fp := strings.ToLower(strings.TrimSpace(m.FP))
	return Candidate{
		Schema: "vmess", Host: host, Port: port,
		VMessUUID: m.ID, VMessSecurity: security, VMessAlterID: aid,
		VMessSNI: sni, VMessFP: fp, VMessNoTLS: noTLS,
		Transport: network, TransportPath: wsPath, TransportHost: wsHost,
	}, true
}

func decodeVMessBase64(s string) ([]byte, bool) {
	s = strings.TrimSpace(s)
	if s == "" || len(s) > 4096 {
		return nil, false
	}
	for _, enc := range []*base64.Encoding{
		base64.StdEncoding, base64.RawStdEncoding, base64.URLEncoding, base64.RawURLEncoding,
	} {
		if b, err := enc.DecodeString(s); err == nil && len(b) > 0 {
			return b, true
		}
	}
	return nil, false
}

func vmessJSONOf(p *Proxy) vmessJSON {
	security := p.GetVMessSecurity()
	if security == "" {
		security = "auto"
	}
	transport, path, host := p.GetTransport()
	netName := "tcp"
	if transport == "ws" {
		netName = "ws"
	}
	tlsName := "tls"
	if p.GetVMessNoTLS() {
		tlsName = ""
	}
	return vmessJSON{
		V: "2", Add: p.Host, Port: fmt.Sprintf("%d", p.Port), ID: p.GetVMessUUID(),
		Aid: fmt.Sprintf("%d", p.GetVMessAlterID()), Scy: security,
		Net: netName, Type: "none", Host: host, Path: path, TLS: tlsName,
		SNI: p.GetVMessSNI(), FP: p.GetVMessFP(),
	}
}

func appendVMessURL(buf []byte, p *Proxy) []byte {
	raw, err := json.Marshal(vmessJSONOf(p))
	if err != nil {
		return buf
	}
	buf = append(buf, "vmess://"...)
	return append(buf, base64.StdEncoding.EncodeToString(raw)...)
}

func vmessShareLink(uuid, host string, port int, aid int, security, network, path, hostHeader, sni, fp string, noTLS bool) string {
	p := &Proxy{Schema: "vmess", Host: host, Port: port}
	p.ensureMeta()
	p.SetVMess(uuid, security, aid, sni, fp, noTLS)
	p.SetTransport(network, path, hostHeader)
	return string(appendVMessURL(nil, p))
}

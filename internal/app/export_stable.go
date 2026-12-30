package app

import (
	"crypto/sha256"
	"encoding/hex"
	"net/url"
	"sort"
	"strings"
	"time"

	"github.com/hzcht/protator/proxy"
)

// stableWindow is wider than the default storage.revalidate_interval (15m):
// a stable entry must not fall out of the list in the gap between two
// revalidation passes. It still bounds stale proof to half an hour.
const stableWindow = 30 * time.Minute

// stableMinProofs is the minimum successful-validation count for a tunnel
// worth handing to a household. A single pass only proves the node answered
// once; two passes (normally one fresh check plus a later revalidation or a
// real serving success) are the minimum evidence of stability.
const stableMinProofs = 2

// stableSchemas are the encrypted tunnel protocols the home gate can consume.
// Plain HTTP/SOCKS entries are deliberately absent: they are fine for the
// rotating front but not for handing a household's traffic to an open exit.
var stableSchemas = map[string]bool{
	"vless": true, "trojan": true, "ss": true, "vmess": true, "hy2": true, "tuic": true,
}

// stableEligible filters a proven entry down to a tunnel worth exporting to
// an isolated home-gate subscription. CheckFails is the revalidation strike
// streak, ConsecFails the serving-path failure streak; either non-zero means
// the entry is currently flaky even if its last proof is still inside the
// fresh window. Forged TLS exits and slow checks are excluded for the same
// "stable" reason.
func stableEligible(p *proxy.Proxy) bool {
	if p == nil || !stableSchemas[p.Schema] {
		return false
	}
	if p.OKTotal() < stableMinProofs {
		return false
	}
	if p.CheckFails() != 0 || p.ConsecFails() != 0 || p.CheckIsSlow() || p.TLSHonestyRank() < 0 {
		return false
	}
	switch p.Schema {
	case "vless":
		return !p.GetVLESSNoTLS() && p.GetVLESSUUID() != ""
	case "trojan":
		return !p.GetTrojanNoTLS() && p.GetTrojanPassword() != ""
	case "vmess":
		sec := p.GetVMessSecurity()
		return !p.GetVMessNoTLS() && p.GetVMessUUID() != "" &&
			sec != "none" && sec != "zero"
	case "ss":
		return p.GetSSMethod() != "" && p.GetSSPassword() != ""
	case "hy2":
		return !p.GetHy2Insecure()
	case "tuic":
		m := p.GetTUIC()
		return !m.Insecure && m.UUID != "" && m.Password != ""
	}
	return false
}

// latestProof is the newest validation or serving stamp; the tie-break uses
// it so equally fast entries prefer fresher evidence.
func latestProof(p *proxy.Proxy) time.Time {
	check, served := p.LastCheck(), p.LastServed()
	if served.After(check) {
		return served
	}
	return check
}

// stableRank orders two eligible entries: more successful validations first
// (survival matters more than a lucky fast pass), then lower measured latency
// (unmeasured last), then fresher proof, then stronger TLS-honesty evidence.
// The final Key tie-break keeps the snapshot deterministic across rebuilds.
func stableRank(a, b *proxy.Proxy) bool {
	if pa, pb := a.OKTotal(), b.OKTotal(); pa != pb {
		return pa > pb
	}
	la, lb := a.Latency(), b.Latency()
	switch {
	case la == 0 && lb != 0:
		return false
	case la != 0 && lb == 0:
		return true
	case la != lb:
		return la < lb
	}
	ta, tb := latestProof(a), latestProof(b)
	if !ta.Equal(tb) {
		return ta.After(tb)
	}
	if ha, hb := a.TLSHonestyRank(), b.TLSHonestyRank(); ha != hb {
		return ha > hb
	}
	return a.Key() < b.Key()
}

// stableSample rebuilds the curated stable slice. The unranked scan is the
// same cheap copy the random sample uses; filtering happens outside the lock,
// and only the small eligible subset is sorted.
func (s *exportService) stableSample() []*proxy.Proxy {
	if s.stableSize <= 0 {
		return nil
	}
	cands := s.bucket.LiveListUnranked(proxy.AliveChecked, stableWindow)
	eligible := cands[:0]
	for _, p := range cands {
		if p.IsPrivate() || !stableEligible(p) {
			continue
		}
		if _, ok := singBoxOutbound(p); !ok {
			continue
		}
		eligible = append(eligible, p)
	}
	sort.Slice(eligible, func(i, j int) bool { return stableRank(eligible[i], eligible[j]) })
	if len(eligible) > s.stableSize {
		eligible = eligible[:s.stableSize]
	}
	return eligible
}

// outboundTag is a stable, credential-free identity for a gate outbound.
// The hash is over the full proxy key (credentials included), so two entries
// on the same host:port with different creds never share a tag, while the
// tag itself reveals nothing.
func outboundTag(p *proxy.Proxy) string {
	sum := sha256.Sum256([]byte(p.Key()))
	return "pt-" + hex.EncodeToString(sum[:5])
}

// singBoxOutbound renders an eligible proxy as a sing-box 1.12+ outbound
// object (the home gate's native dialect). It duplicates no protocol logic:
// fields come from the already-validated metadata on Proxy. VLESS/Trojan TLS
// entries carry insecure=true because protator's own dialer validates those
// nodes without certificate verification; REALITY still authenticates through
// its public key, and Hysteria2/TUIC/TLS-honesty criteria stay strict elsewhere.
func singBoxOutbound(p *proxy.Proxy) (map[string]any, bool) {
	if !stableEligible(p) {
		return nil, false
	}
	ob := map[string]any{
		"tag":         outboundTag(p),
		"server":      p.Host,
		"server_port": p.Port,
	}
	switch p.Schema {
	case "vless":
		ob["type"] = "vless"
		ob["uuid"] = p.GetVLESSUUID()
		if flow := p.GetVLESSFlow(); flow != "" {
			ob["flow"] = flow
		}
		if !p.GetVLESSNoTLS() {
			tls := map[string]any{"enabled": true}
			if sni := p.GetVLESSSNI(); sni != "" {
				tls["server_name"] = sni
			}
			if pbk := p.GetVLESSPbk(); pbk != "" {
				fp := p.GetVLESSFP()
				if fp == "" {
					fp = "chrome"
				}
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
				reality := map[string]any{"enabled": true, "public_key": pbk}
				if sid := p.GetVLESSSid(); sid != "" {
					reality["short_id"] = sid
				}
				tls["reality"] = reality
			} else {
				tls["insecure"] = true
				if fp := p.GetVLESSFP(); fp != "" {
					tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
				}
			}
			ob["tls"] = tls
		}
	case "trojan":
		ob["type"] = "trojan"
		// GetTrojanPassword keeps the share-link spelling (percent-encoded);
		// sing-box wants the decoded bytes, matching dialTrojan's unescape.
		pw := p.GetTrojanPassword()
		if decoded, err := url.QueryUnescape(pw); err == nil {
			pw = decoded
		}
		ob["password"] = pw
		if !p.GetTrojanNoTLS() {
			tls := map[string]any{"enabled": true, "insecure": true}
			if sni := p.GetTrojanSNI(); sni != "" {
				tls["server_name"] = sni
			}
			ob["tls"] = tls
		}
	case "vmess":
		ob["type"] = "vmess"
		ob["uuid"] = p.GetVMessUUID()
		if sec := p.GetVMessSecurity(); sec != "" {
			ob["security"] = sec
		}
		if aid := p.GetVMessAlterID(); aid > 0 {
			ob["alter_id"] = aid
		}
		if !p.GetVMessNoTLS() {
			tls := map[string]any{"enabled": true, "insecure": true}
			if sni := p.GetVMessSNI(); sni != "" {
				tls["server_name"] = sni
			}
			if fp := p.GetVMessFP(); fp != "" {
				tls["utls"] = map[string]any{"enabled": true, "fingerprint": fp}
			}
			ob["tls"] = tls
		}
	case "ss":
		ob["type"] = "shadowsocks"
		ob["method"] = p.GetSSMethod()
		ob["password"] = p.GetSSPassword()
	case "hy2":
		ob["type"] = "hysteria2"
		if auth := p.GetHy2Auth(); auth != "" {
			ob["password"] = auth
		}
		tls := map[string]any{"enabled": true}
		if sni := p.GetHy2SNI(); sni != "" {
			tls["server_name"] = sni
		}
		ob["tls"] = tls
	case "tuic":
		m := p.GetTUIC()
		ob["type"] = "tuic"
		ob["uuid"] = m.UUID
		ob["password"] = m.Password
		ob["congestion_control"] = m.Congestion
		ob["udp_relay_mode"] = m.UDPRelay
		if m.ZeroRTT {
			ob["zero_rtt_handshake"] = true
		}
		if m.Heartbeat > 0 {
			ob["heartbeat"] = m.Heartbeat.String()
		}
		tls := map[string]any{"enabled": true}
		if m.SNI != "" {
			tls["server_name"] = m.SNI
		}
		if alpn := strings.Split(m.ALPN, ","); len(alpn) > 0 && alpn[0] != "" {
			tls["alpn"] = alpn
		}
		ob["tls"] = tls
	default:
		return nil, false
	}
	if tr, path, host := p.GetTransport(); tr == "ws" {
		ws := map[string]any{"type": "ws"}
		if path != "" {
			ws["path"] = path
		}
		if host != "" {
			ws["headers"] = map[string]any{"Host": host}
		}
		ob["transport"] = ws
	}
	return ob, true
}

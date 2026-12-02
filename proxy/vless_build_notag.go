//go:build !with_utls

package proxy

// vlessVisionSupported is false when sing-vmess was built without with_utls.
// The dialer refuses flow=xtls-rprx-vision with an explicit error instead of
// failing later with a misleading TLS error.
const vlessVisionSupported = false

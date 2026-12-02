//go:build with_utls

package proxy

// vlessVisionSupported reports whether the build can run xtls-rprx-vision.
// sing-vmess enables its uTLS Vision adapter only under the with_utls tag.
const vlessVisionSupported = true

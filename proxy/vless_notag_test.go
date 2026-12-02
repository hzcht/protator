//go:build !with_utls

package proxy

import (
	"context"
	"strings"
	"testing"
	"time"
)

func TestVLESSVisionRequiresBuildTag(t *testing.T) {
	p := &Proxy{Schema: "vless", Host: "127.0.0.1", Port: 443, meta: &ProxyMeta{}}
	p.SetVLESS(testVLESSUUID, vlessFlowVision, "localhost", "", "", "", false)
	_, err := dialVLESS(p, time.Second, context.Background(), "tcp", "example.com:80")
	if err == nil || !strings.Contains(err.Error(), "with_utls") {
		t.Fatalf("Vision without the tag = %v, want a with_utls error", err)
	}
}

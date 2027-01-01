package proxy

import (
	"os"
	"strings"
	"testing"
)

// The shadow scorer is measurement-only by contract: it may live in shadow.go
// and be called from Checker.Check/NewChecker, but never from the picker,
// bucket, dial/serve path, transport or collector. This guard fails if a future
// edit wires shadow state into a selection decision.
func TestShadowNeverEntersSelectionOrDialPath(t *testing.T) {
	files := []string{
		"bucket.go", "pick.go", "upstream.go", "upstream_serve.go", "upstream_conn.go",
		"dial.go", "transport.go", "collector.go", "pipeline.go", "revalidate.go",
		"socks5_server.go", "socks5_udp.go", "poolloop.go",
	}
	forbidden := []string{"shadowScorer", "shadowTokens", "shadowBrierMilli", "ShadowPredictions", "ShadowBrierMilli", "c.shadow"}
	for _, name := range files {
		data, err := os.ReadFile(name)
		if err != nil {
			t.Fatalf("read %s: %v", name, err)
		}
		text := string(data)
		for _, token := range forbidden {
			if strings.Contains(text, token) {
				t.Errorf("%s references %q; shadow scoring must stay out of selection/dial path", name, token)
			}
		}
	}
}

package proxy

import (
	"os"
	"runtime"
	"testing"
)

// Some WSL kernels advertise ECN but return a malformed IP_TOS control
// message; apernet/quic-go then closes the transport with "invalid IPTOS
// size" before the Hysteria2 handshake. Production Linux kernels are fine;
// disable ECN for the test process only, where ECN behaviour is not under
// test anyway.
func TestMain(m *testing.M) {
	if runtime.GOOS == "linux" {
		_ = os.Setenv("QUIC_GO_DISABLE_ECN", "1")
	}
	os.Exit(m.Run())
}

package logx

import (
	"bytes"
	"log"
	"strings"
	"testing"
)

func TestDebugfIsGated(t *testing.T) {
	var buf bytes.Buffer
	previous := log.Writer()
	log.SetOutput(&buf)
	t.Cleanup(func() {
		log.SetOutput(previous)
		SetDebug(false)
	})

	SetDebug(false)
	Debugf("hidden %d", 1)
	if buf.Len() != 0 {
		t.Fatalf("disabled debug wrote %q", buf.String())
	}

	SetDebug(true)
	Debugf("shown %d", 2)
	if got := buf.String(); !strings.Contains(got, "debug: shown 2") {
		t.Fatalf("enabled debug wrote %q", got)
	}
}

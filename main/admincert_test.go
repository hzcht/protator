package main

import (
	"testing"
	"time"
)

func TestCertView(t *testing.T) {
	unknown := (&admin{tlsConfigured: true}).certView()
	if unknown["known"] != false || unknown["configured"] != true {
		t.Fatalf("unknown cert view = %+v", unknown)
	}
	if _, ok := unknown["days_left"]; ok {
		t.Fatal("unknown cert must not report a fabricated expiry")
	}

	soon := (&admin{
		tlsConfigured: true,
		certKnown:     true,
		certNotAfter:  time.Now().Add(10*24*time.Hour + time.Hour),
	}).certView()
	if soon["expiring_soon"] != true || soon["expired"] != false {
		t.Fatalf("10-day cert view = %+v", soon)
	}
	if days, ok := soon["days_left"].(int64); !ok || days < 10 {
		t.Fatalf("days_left = %v, want at least 10", soon["days_left"])
	}
	if _, err := time.Parse(time.RFC3339, soon["not_after"].(string)); err != nil {
		t.Fatalf("not_after is not RFC3339: %v", err)
	}

	expired := (&admin{
		tlsConfigured: true,
		certKnown:     true,
		certNotAfter:  time.Now().Add(-time.Hour),
	}).certView()
	if expired["expired"] != true || expired["expiring_soon"] != false {
		t.Fatalf("expired cert view = %+v", expired)
	}
}

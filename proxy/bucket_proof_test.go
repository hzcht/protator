package proxy

import (
	"testing"
	"time"
)

func TestBucketDedupFoldsValidationProof(t *testing.T) {
	b := NewBucket(10)
	resident := mustProxy(t, "http://10.5.0.1:8080")
	resident.RestoreProof(time.Now().UnixNano(), 0, int64(100*time.Millisecond))
	if !b.Add(resident) {
		t.Fatal("resident add failed")
	}
	if resident.OKTotal() != 1 {
		t.Fatalf("restored OKTotal = %d, want 1", resident.OKTotal())
	}

	fresh := mustProxy(t, "http://10.5.0.1:8080")
	fresh.MarkAlive(20 * time.Millisecond)
	fresh.MarkTLSHonesty(true)
	fresh.MarkCheckSlow(true)
	if b.Add(fresh) {
		t.Fatal("duplicate validation inserted a second entry")
	}
	if got := resident.OKTotal(); got != 2 {
		t.Fatalf("OKTotal after fresh validation = %d, want 2", got)
	}
	if !resident.CheckIsSlow() {
		t.Fatal("slow-check evidence not folded onto resident")
	}
	if got := resident.TLSHonestyRank(); got != 1 {
		t.Fatalf("TLS honesty rank = %d, want 1", got)
	}

	fresh2 := mustProxy(t, "http://10.5.0.1:8080")
	fresh2.MarkAlive(10 * time.Millisecond)
	fresh2.MarkTLSHonesty(false)
	b.Add(fresh2)
	if got := resident.OKTotal(); got != 3 {
		t.Fatalf("OKTotal after second validation = %d, want 3", got)
	}
	if resident.CheckIsSlow() {
		t.Fatal("fast validation did not clear slow-check flag")
	}
	if got := resident.TLSHonestyRank(); got != -1 {
		t.Fatalf("TLS honesty rank = %d, want -1", got)
	}
}

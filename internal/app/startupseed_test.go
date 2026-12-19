package app

import (
	"context"
	"testing"
	"time"
)

func TestWaitStartupSeeds(t *testing.T) {
	ctx := context.Background()
	closed := make(chan struct{})
	close(closed)
	if !waitStartupSeeds(ctx, closed, time.Second) {
		t.Fatal("closed seed barrier must allow the collector to start")
	}
	if !waitStartupSeeds(ctx, nil, time.Second) {
		t.Fatal("nil seed barrier must not delay the collector")
	}

	open := make(chan struct{})
	if waitStartupSeeds(ctx, open, 10*time.Millisecond) {
		t.Fatal("open seed barrier must time out")
	}
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	if waitStartupSeeds(canceled, open, time.Second) {
		t.Fatal("canceled context must release the barrier wait")
	}
}

package app

import "testing"

// probeStep is one minute of counter deltas fed to a probeGuard.
type probeStep struct {
	checks, passed int64
	want           probeVerdict
}

// silent feeds n minutes of `checks` started and nothing passed.
func silent(n int, checks int64) []probeStep {
	out := make([]probeStep, n)
	for i := range out {
		out[i] = probeStep{checks: checks, want: probeQuiet}
	}
	return out
}

// TestProbeGuard pins the states the probe-outage watchdog must tell apart:
// passes are simply rare (quiet), checks keep running and nothing passes
// (one outage, no repeats), the checker is idle (not evidence), and a pass
// after an announced outage produces exactly one recovery.
func TestProbeGuard(t *testing.T) {
	steps := func(parts ...[]probeStep) []probeStep {
		var out []probeStep
		for _, p := range parts {
			out = append(out, p...)
		}
		return out
	}
	cases := []struct {
		name string
		run  []probeStep
	}{
		{
			name: "rare passes are not an outage",
			run: func() []probeStep {
				out := make([]probeStep, 30)
				for i := range out {
					out[i] = probeStep{checks: 1680, passed: 1, want: probeQuiet}
				}
				return out
			}(),
		},
		{
			name: "outage after the window, announced once, then recovered",
			run: steps(
				silent(probeOutageMinutes-1, 1680),
				[]probeStep{{checks: 1680, want: probeOutage}},
				silent(5, 1680), // still down: no second announcement
				[]probeStep{{checks: 1680, passed: 1, want: probeRecovered}},
				[]probeStep{{checks: 1680, passed: 1, want: probeQuiet}},
			),
		},
		{
			// 20 silent minutes, but only 2000 checks: too little evidence for
			// "nothing could have passed", so the guard stays quiet.
			name: "below the check floor",
			run:  silent(20, 100),
		},
		{
			name: "idle minutes are not silence",
			run: steps(
				silent(30, 0),
				silent(probeOutageMinutes-1, 1680),
				[]probeStep{{checks: 1680, want: probeOutage}},
			),
		},
		{
			name: "a pass resets the window",
			run: steps(
				silent(probeOutageMinutes-1, 1680),
				[]probeStep{{checks: 1680, passed: 1, want: probeQuiet}},
				silent(probeOutageMinutes-1, 1680),
				[]probeStep{{checks: 1680, want: probeOutage}},
			),
		},
		{
			name: "a second outage after recovery fires again",
			run: steps(
				silent(probeOutageMinutes-1, 1680),
				[]probeStep{{checks: 1680, want: probeOutage}},
				[]probeStep{{checks: 1680, passed: 1, want: probeRecovered}},
				silent(probeOutageMinutes-1, 1680),
				[]probeStep{{checks: 1680, want: probeOutage}},
			),
		},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			var g probeGuard
			for i, s := range c.run {
				got, _, _ := g.observe(s.checks, s.passed)
				if got != s.want {
					t.Fatalf("minute %d (checks=%d passed=%d): verdict %v, want %v", i+1, s.checks, s.passed, got, s.want)
				}
			}
		})
	}
}

// TestProbeGuardWindow checks the numbers the alert text is built from: the
// silent run the outage verdict reports, and the one the recovery closes.
func TestProbeGuardWindow(t *testing.T) {
	var g probeGuard
	for i := 0; i < probeOutageMinutes-1; i++ {
		if v, _, _ := g.observe(1000, 0); v != probeQuiet {
			t.Fatalf("minute %d: verdict %v before the window", i+1, v)
		}
	}
	v, minutes, checks := g.observe(1000, 0)
	if v != probeOutage || minutes != probeOutageMinutes || checks != probeOutageMinutes*1000 {
		t.Fatalf("verdict %v window %dm/%d checks; want outage %dm/%d", v, minutes, checks, probeOutageMinutes, probeOutageMinutes*1000)
	}
	v, minutes, checks = g.observe(1000, 1)
	if v != probeRecovered || minutes != probeOutageMinutes || checks != probeOutageMinutes*1000 {
		t.Fatalf("recovery verdict %v window %dm/%d checks; want recovered %dm/%d", v, minutes, checks, probeOutageMinutes, probeOutageMinutes*1000)
	}
}

func TestQueueShrinking(t *testing.T) {
	cases := []struct {
		name string
		prev queueSample
		now  queueSample
		want bool
	}{
		{"a quarter gone", queueSample{live: 400}, queueSample{live: 300}, true},
		{"a third gone", queueSample{live: 4000}, queueSample{live: 2650}, true},
		{"a fifth gone", queueSample{live: 400}, queueSample{live: 320}, false},
		{"growth is not shrinkage", queueSample{live: 400}, queueSample{live: 500}, false},
		{"flat is not shrinkage", queueSample{live: 400}, queueSample{live: 400}, false},
		// Below the base the percentage is noise: losing half of a 150-entry
		// queue is a quiet minute, not a collapse.
		{"small base", queueSample{live: 150}, queueSample{live: 50}, false},
		// Exactly at the threshold the watchdog fires: the boundary belongs to
		// the alarm, not to silence.
		{"exactly a quarter", queueSample{live: 200}, queueSample{live: 150}, true},
	}
	for _, c := range cases {
		if got := queueShrinking(c.prev, c.now); got != c.want {
			t.Errorf("%s: queueShrinking(%d -> %d) = %v, want %v", c.name, c.prev.live, c.now.live, got, c.want)
		}
	}
}

func TestQueueTrendHourAgo(t *testing.T) {
	tr := newQueueTrend(3)
	tr.add(queueSample{live: 10, checksPassed: 100, revalDropped: 5})
	if _, ok := tr.hourAgo(); ok {
		t.Fatal("hourAgo reported a sample before the ring was full")
	}
	tr.add(queueSample{live: 20, checksPassed: 200, revalDropped: 10})
	tr.add(queueSample{live: 30, checksPassed: 300, revalDropped: 15})

	old, ok := tr.hourAgo()
	if !ok || old.live != 10 || old.checksPassed != 100 || old.revalDropped != 5 {
		t.Fatalf("hourAgo after fill = %+v, %v; want the oldest sample", old, ok)
	}

	tr.add(queueSample{live: 40, checksPassed: 400, revalDropped: 20})
	old, ok = tr.hourAgo()
	if !ok || old.live != 20 {
		t.Fatalf("hourAgo after eviction = %+v, %v; want the second sample", old, ok)
	}

	// The ring must never grow: a watchdog that allocates a minute of history
	// per minute of uptime is a leak with a nice name.
	if len(tr.samples) != 3 || tr.n != 3 {
		t.Fatalf("ring = len %d, n %d; want a fixed 3-sample window", len(tr.samples), tr.n)
	}
}

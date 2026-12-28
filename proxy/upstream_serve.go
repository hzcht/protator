package proxy

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net"
	"sync/atomic"
	"time"

	"protator/internal/logx"
)

// ServeConnect establishes a CONNECT tunnel with request-level failover on top
// of the dialing path. Unlike the plain pass-through (gop.ConnectDial), the
// tunnel is supervised after the upstream answers "200": while the client is
// sending bytes (ClientHello and friends) the far target must produce the
// first byte within the probe window. A proxy that dials fine but then
// blackholes the tunnel — a failure class invisible to dial-level accounting —
// is charged as a serving failure, evicted after serve_max_fails, and the
// client's early bytes are transparently replayed through a fresh tunnel.
//
// The 200 is written exactly once, before any tunnel attempt, matching what
// the browser's TLS handshake expects. client is always closed on return;
// host may omit the port, in which case 443 is assumed.
func (d *ForwardDialer) ServeConnect(ctx context.Context, client net.Conn, network, addr string) error {
	defer func() { _ = client.Close() }()
	_ = client.SetDeadline(time.Time{}) // shed any http.Server read/write deadlines

	if _, _, err := net.SplitHostPort(addr); err != nil {
		addr = net.JoinHostPort(addr, "443")
	}
	if d.destinationDenied(addr) {
		Stats.DestinationDenied.Add(1)
		_, _ = client.Write([]byte("HTTP/1.1 403 Forbidden\r\nContent-Length: 0\r\n\r\n"))
		return ErrDestinationDenied
	}
	total := ctx
	if d.serveTotal > 0 {
		var cancel context.CancelFunc
		total, cancel = context.WithTimeout(ctx, d.serveTotal)
		defer cancel()
	}
	total = withChain(total, d.chain)

	// One counter per client CONNECT (P47). This path does not go through
	// DialContext (it dials the target itself so it can supervise the
	// tunnel), so without this the majority of real traffic - every HTTPS
	// request a browser makes - is invisible to the metrics.
	Stats.ConnectRequests.Add(1)
	// The client's own clock for this tunnel: from the moment the request
	// arrived to the moment it is told the tunnel is up. On this front that is
	// the whole time-to-first-byte — the far side has not been asked anything
	// yet.
	funnelStart := time.Now()

	// Session stickiness for tunnels: the non-CONNECT front pins via
	// WithConnKey on the request context, and the config promises the same
	// ("the ConnKey pin then holds a single upstream for the whole page").
	// Without this every CONNECT host on one client connection got a
	// different exit IP and PinPool stayed empty for the majority traffic.
	pinKey := pinKeyFrom(ctx)

	skip := make(map[string]struct{}, d.serveRetries)
	replay := bytes.NewBuffer(nil)
	sent200 := false

	// markFailed charges a tunnel attempt to the proxy. dialFailed says the
	// upstream never accepted the tunnel (the dial itself failed, so the
	// eviction reason is "unreachable"); otherwise the upstream answered and
	// then blackholed the stream ("lies"), which is a different repair.
	markFailed := func(p *Proxy, dialFailed bool) {
		Stats.ServeFailures.Add(1) // blackhole/dial-dead tunnels are the class
		// this counter documents; without it the probe supervision fired with
		// evictions but no failures in the metrics.
		if fails := p.MarkServeFail(); fails >= int64(d.serveMaxFails) {
			d.bucket.Remove(p)
			Stats.Evictions.Add(1)
			if dialFailed {
				Stats.EvictDial.Add(1)
			} else {
				Stats.EvictServe.Add(1)
			}
		}
		if pinKey != "" {
			d.pins.Del(pinKey) // remap the rest of the session to a fresh pick
		}
	}

	for attempt := 0; attempt < d.serveRetries; attempt++ {
		if err := total.Err(); err != nil {
			return err
		}
		p, err := d.pickProxy(total, skip, pinKey)
		if err != nil {
			return err
		}
		skip[p.Key()] = struct{}{}
		start := time.Now()
		Stats.DialAttempts.Add(1)
		conn, err := dialProxy(p, d.dialTimeout, total, network, addr)
		if err != nil {
			countDialFailure(err)
			logx.Debugf("serve: CONNECT %s via %s dial failed: %v", addr, p.LogURL(), err)
			markFailed(p, true)
			continue
		}
		Stats.DialOK.Add(1)
		_ = conn.SetDeadline(time.Time{})
		if !sent200 {
			if _, werr := client.Write([]byte(connectOKLine)); werr != nil {
				_ = conn.Close()
				return werr
			}
			sent200 = true
			Stats.TunnelsEstablished.Add(1)
			Stats.ServeDial.Observe(time.Since(funnelStart))
			Stats.observeServeAttempts(attempt + 1)
		}

		if d.connectProbe > 0 {
			if d.serveConnectStream(client, conn, p, start, replay) {
				markFailed(p, false) // blackholed / died early: charge and evict
				continue
			}
			if pinKey != "" {
				d.pins.Set(pinKey, p)
			}
			return nil
		}
		// Supervision disabled: plain pass-through relay, the old behavior.
		p.MarkServeOK(time.Since(start))
		d.bucket.Promote(p)
		if pinKey != "" {
			d.pins.Set(pinKey, p)
		}
		p.MarkInFlight()
		pc := &proxyConn{Conn: conn, p: p}
		// Count the bytes here too: relay() discarded them, so a probe-off
		// deployment read bytes_in/out = 0 while serving flat out.
		toUp, toDown := relayCount(client, pc, d.idleTimeout)
		Stats.BytesOut.Add(toUp)
		Stats.BytesIn.Add(toDown)
		Stats.ServedOK.Add(1)
		_ = pc.Close()
		return nil
	}

	if !sent200 {
		_, _ = client.Write([]byte(connectFailureLine))
	}
	return errors.New("connect: all upstream tunnels failed")
}

// serveConnectStream supervises a single CONNECT tunnel until it proves healthy
// (first byte from the far target) or fails, then streams in both directions.
// It returns true when the tunnel must be re-established through a different
// proxy (early death while the client was sending and the replay buffer is
// intact), false when the tunnel ran its natural course or cannot be repaired.
func (d *ForwardDialer) serveConnectStream(client, conn net.Conn, p *Proxy, start time.Time, replay *bytes.Buffer) (retryable bool) {
	probeTO := d.connectProbe
	stop := make(chan struct{})
	overflowed := make(chan struct{}, 1)
	fwdDone := make(chan struct{})

	// volume = bytes relayed both ways; upstreamEnded = the far side (through
	// the proxy) closed the tunnel first. Together they drive the post-relay
	// verdict: "the exit delivered content" vs "a device answered and hung up".
	// lastAct is the most recent byte moved by *either* direction: a read
	// timeout is only an end-of-session when both halves have been silent,
	// or a large upload (client→target, far side quiet for the whole
	// idle window) would be torn down mid-transfer.
	volume := new(int64)
	lastAct := new(int64)
	atomic.StoreInt64(lastAct, time.Now().UnixNano())
	// early = client bytes the forwarder has taken (read from the client,
	// whether or not they reached the tunnel yet). The forwarder owns the
	// replay buffer — bytes.Buffer is not synchronized, so the main body must
	// consult this counter instead of reading replay.Len() while the
	// forwarder is appending (that was a data race under big CONNECT volume).
	early := new(int64)
	var upstreamEnded bool

	// client -> tunnel. Early client bytes are buffered up to the replay cap,
	// so a proven-dead tunnel can be retried — but only while the whole hand
	// shape still fits in the buffer; an overflowing client is never replayed
	// (TLS would be silently corrupted).
	// Main-body snapshot of the replay length, taken before the forwarder
	// goroutine starts: from spawn on, only the forwarder touches replay.
	preLen := replay.Len()

	var clientEOF atomic.Bool
	// revClosed is set when the tunnel->client leg ends; the forwarder stops
	// polling the client on its next probe timeout instead of looping forever
	// while main waits on fwdDone.
	var revClosed atomic.Bool
	go func() {
		defer close(fwdDone)
		defer RecoverPanic("connect: client->tunnel")
		if replay.Len() > 0 {
			// A retry: replay the early client bytes into the fresh tunnel
			// before anything new (the previous tunnel ate them).
			_ = conn.SetWriteDeadline(time.Now().Add(d.idleTimeout))
			if _, werr := conn.Write(replay.Bytes()); werr != nil {
				return
			}
		}
		buf := make([]byte, connectForwardBuf)
		for {
			select {
			case <-stop:
				return
			default:
			}
			_ = client.SetReadDeadline(time.Now().Add(probeTO))
			n, rerr := client.Read(buf)
			if n > 0 {
				atomic.StoreInt64(lastAct, time.Now().UnixNano())
				atomic.AddInt64(early, int64(n))
				if replay.Len()+n > connectReplayMax {
					select {
					case overflowed <- struct{}{}:
					default:
					}
				} else {
					_, _ = replay.Write(buf[:n])
				}
				// Write deadline, same rationale as pipe(): a far side that
				// stops reading pins this leg (and the whole session) forever.
				_ = conn.SetWriteDeadline(time.Now().Add(d.idleTimeout))
				if _, werr := conn.Write(buf[:n]); werr != nil {
					return
				}
				atomic.AddInt64(volume, int64(n))
				Stats.BytesOut.Add(int64(n))
			}
			if rerr != nil {
				if isTimeoutErr(rerr) {
					if revClosed.Load() {
						return
					}
					continue
				}
				if errors.Is(rerr, io.EOF) {
					// Clean half-close: the client is done sending but still
					// reading. Propagate the FIN so the far side can finish
					// its response; the tail below then waits for the reverse
					// leg instead of killing the tunnel with the response
					// still in flight.
					clientEOF.Store(true)
					if cw, ok := conn.(interface{ CloseWrite() error }); ok {
						_ = cw.CloseWrite()
					}
				}
				return // client closed or errored
			}
		}
	}()

	// Wait for the far target's first byte (or silence up to the probe window).
	_ = conn.SetReadDeadline(time.Now().Add(probeTO))
	first := make([]byte, connectFirstBuf)
	n, rerr := conn.Read(first)
	_ = conn.SetReadDeadline(time.Time{})

	// abort tears the tunnel down and stops the forwarder. The client read
	// deadline is pushed to "now" so a forwarder blocked in client.Read wakes
	// immediately instead of at its next probe deadline.
	abort := func() {
		_ = client.SetReadDeadline(time.Now())
		close(stop)
		_ = conn.Close()
		<-fwdDone
	}

	overflow := false
	select {
	case <-overflowed:
		overflow = true
	default:
	}
	// The replay buffer carries every previous attempt's bytes, and that is
	// exactly right: they are written into THIS tunnel before the forwarder
	// starts, so a silent tunnel that received them is a genuine blackhole —
	// not an ambiguous quiet client. Only a tunnel that got nothing at all
	// streams on best-effort.
	forwarded := preLen > 0 || atomic.LoadInt64(early) > 0

	switch {
	case n > 0:
		// Far target answered: the tunnel is alive. Write the first bytes
		// through and keep the forwarder as the permanent client->tunnel leg.
		Stats.FirstByteOK.Add(1)
		_ = client.SetWriteDeadline(time.Now().Add(d.idleTimeout))
		if _, werr := client.Write(first[:n]); werr != nil {
			abort()
			return false // client gone; nothing left to repair
		}
	case !isTimeoutErr(rerr):
		// Tunnel died before speaking. If the client's early bytes are fully
		// buffered this is a clean, safe retry — otherwise abandon the stream.
		abort()
		return !overflow
	case overflow:
		// Client flooded past the replay cap; a retry cannot repair a partial
		// TLS handshake, so treat the tunnel as undetermined and stream on.
	case forwarded:
		// Client sent bytes, far target stayed silent for probeTO: blackhole.
		abort()
		return true
	default:
		// Client silent too: nothing to conclude, stream on (best effort).
	}

	// Tunnel proven alive (or undetermined): relay, and only after it ends
	// decide the proxy's verdict. An immediate MarkServeOK on the first byte
	// made misrouted/device "proxies" (a Plex box answering 501 over TLS, a
	// wrong-SNI endpoint) look perfectly healthy forever. Now the far side
	// completing the tunnel with almost no data is charged as a failure.
	p.MarkInFlight()
	pc := &proxyConn{Conn: conn, p: p}
	revDone := make(chan struct{})
	go func() {
		defer close(revDone)
		defer RecoverPanic("connect: tunnel->client")
		buf := make([]byte, connectBufSize)
		for {
			_ = conn.SetReadDeadline(time.Now().Add(d.idleTimeout))
			m, rerr := conn.Read(buf)
			if m > 0 {
				atomic.StoreInt64(lastAct, time.Now().UnixNano())
				atomic.AddInt64(volume, int64(m))
				Stats.BytesIn.Add(int64(m))
				_ = client.SetWriteDeadline(time.Now().Add(d.idleTimeout))
				if _, werr := client.Write(buf[:m]); werr != nil {
					revClosed.Store(true)
					_ = pc.Close()
					return
				}
			}
			if rerr != nil {
				if isTimeoutErr(rerr) {
					// This direction was silent, but the other one may still
					// be mid-transfer (a large upload keeps the client→target
					// leg busy while the far side says nothing). Only treat
					// silence as end-of-session when *both* halves have been
					// quiet for the window; otherwise a git push dies at 90s.
					if time.Since(time.Unix(0, atomic.LoadInt64(lastAct))) < d.idleTimeout {
						continue
					}
					revClosed.Store(true)
					_ = pc.Close()
					return
				}
				revClosed.Store(true)
				if !isSelfClosedErr(rerr) {
					// The far side ended the tunnel (EOF / reset): relay that
					// to the client instead of leaving it hanging — clients
					// delimit `Connection: close` responses by the EOF. This
					// is also the trigger for the low-volume verdict below.
					upstreamEnded = true
					_ = client.SetReadDeadline(time.Now())
					_ = client.Close()
				}
				_ = pc.Close()
				return
			}
		}
	}()
	<-fwdDone // forwarder exits when the client closes or the tunnel dies
	if clientEOF.Load() {
		// Clean client half-close: the FIN is already propagated, and the
		// far side may still be sending the response. Wait for the reverse
		// leg to finish (far-side EOF, write error, or the idle window all
		// end it) before tearing the tunnel down — closing here truncated
		// every request/half-close/read protocol (git-over-TLS, SMTP-style
		// exchanges, HTTP/1.0 request-then-shutdown clients).
		<-revDone
	} else {
		_ = pc.Close() // hard client death: kill the tunnel now
		<-revDone
	}
	vol := atomic.LoadInt64(volume)
	switch {
	case upstreamEnded && !clientEOF.Load() && vol < connectMinOKBytes && time.Since(start) < connectMinOKTime:
		// The far side completed the tunnel with almost nothing: a device
		// answering and hanging up, not a working exit. A far-side EOF that
		// merely answers our own propagated FIN (clientEOF) is the normal
		// end of a completed exchange — e.g. an echo target closing after a
		// small request — and must not be mistaken for a device hang-up.
		Stats.ServeFailures.Add(1)
		if fails := p.MarkServeFail(); fails >= int64(d.serveMaxFails) {
			d.bucket.Remove(p)
			Stats.Evictions.Add(1)
			Stats.EvictServe.Add(1)
		}
	case vol > 0:
		Stats.ServedOK.Add(1)
		p.MarkServeOK(time.Since(start))
		d.bucket.Promote(p)
	default:
		// Nothing moved either way (port probe, instant client close): no
		// proof either way. The old else-arm counted these as ServedOK and
		// promoted them into the curated tail — port scans earned hot slots.
	}
	return false
}

// isSelfClosedErr reports whether err came from our own conn.Close(), i.e. the
// tunnel ended because we tore it down — not because the far side gave up.

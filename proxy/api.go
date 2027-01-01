package proxy

import (
	"context"
	"fmt"
	"net"
	"time"
)

// DefaultDialTimeout is the per-dial timeout used by DialThrough.
const DefaultDialTimeout = 15 * time.Second

// CheckResult is the outcome of validating one proxy line with Validate.
type CheckResult struct {
	Line  string
	Proxy *Proxy
	Err   error
}

// Validate parses each line (http/https/socks URL, host:port or supported
// share link) and runs the full Checker validation on it sequentially,
// preserving input order. cfg == nil uses DefaultConfig(). ctx cancels between
// entries, clips each check's budget to its deadline, and stops between
// protocol attempts; an in-flight network stage is bounded by its own timeout
// clipped to that deadline, not interrupted immediately. It is the small
// ergonomic facade over ParseProxyLine and NewChecker for callers that do not
// run the daemon; it closes the checker on return and never writes the
// daemon's queue/audit files.
func Validate(ctx context.Context, cfg *Config, lines []string) []CheckResult {
	out := make([]CheckResult, len(lines))
	failAll := func(err error) []CheckResult {
		for i, line := range lines {
			out[i] = CheckResult{Line: line, Err: err}
		}
		return out
	}
	if cfg == nil {
		var err error
		cfg, err = DefaultConfig()
		if err != nil {
			return failAll(fmt.Errorf("default config: %w", err))
		}
	}
	checker, err := NewChecker(cfg)
	if err != nil {
		return failAll(fmt.Errorf("checker: %w", err))
	}
	defer checker.Close()
	for i, line := range lines {
		res := CheckResult{Line: line}
		if err := ctx.Err(); err != nil {
			res.Err = err
			out[i] = res
			continue
		}
		p, err := ParseProxyLine(line)
		if err != nil {
			res.Err = err
			out[i] = res
			continue
		}
		found, err := checker.check(ctx, candidateFromProxy(p, ""))
		res.Proxy, res.Err = found, err
		out[i] = res
	}
	return out
}

// DialThrough opens a TCP connection to addr through the single proxy
// described by proxyURL (any scheme ParseProxyLine accepts). It does not
// start a pool or daemon; ctx bounds the operation and DefaultDialTimeout
// bounds each dial.
func DialThrough(ctx context.Context, proxyURL, network, addr string) (net.Conn, error) {
	if network == "" {
		network = "tcp"
	}
	p, err := ParseProxyLine(proxyURL)
	if err != nil {
		return nil, fmt.Errorf("parse proxy: %w", err)
	}
	return dialProxy(p, DefaultDialTimeout, ctx, network, addr)
}

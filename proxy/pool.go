package proxy

import (
	"bufio"
	"fmt"
	"log"
	"net"
	"os"
	"strconv"
	"strings"
	"sync"
)

// CandidatePool persists discovered-but-not-yet-validated candidates on disk
// so a transient probe failure never loses an address forever. Lines are
// host:port or scheme://host:port (parseable by ParseProxyLine), optionally
// followed by a tab and the sites.txt URL the candidate came from
// ("addr\t source"). The source suffix is metadata only: it restores the
// candidate's attribution on re-probe so a late validation still credits the
// real source instead of a fake "pool" entry. Lines without the suffix (every
// pool file written before sources were persisted) load with an empty source
// and stay unattributed — honest, unlike inventing one.
type CandidatePool struct {
	path     string
	maxBytes int64
	maxCount int

	mu     sync.Mutex
	keys   map[string]string // proxy key -> line
	lines  []string          // insertion order
	good   map[string]struct{}
	bytes  int64
	cursor int

	// evictions since the file was last rewritten. The file only ever grows
	// (append-only), while memory stays at the cap, so the two drift apart by
	// one line per rotation; compaction realigns them.
	evicted int

	// drift says the file holds lines memory has dropped (evicted) or is
	// missing lines memory holds (parked during a compaction). Close uses it
	// for the final rewrite: the eviction counter alone cannot answer "is the
	// file behind?", because the last compaction may have reset it a moment
	// ago while appends continued.
	drift bool

	// compacting means a rewrite owns the file right now. Appends cannot go to
	// disk (the rewrite replaces it), so they are parked in pending and flushed
	// into the new file once it is in place. This is what lets compaction drop
	// the pool mutex for the fsync: without it, the rewrite would have to hold
	// mu across a multi-megabyte write and stall every checker worker.
	compacting bool
	pending    []string

	// Buffered writer for appending lines to disk.
	// Avoids open/write/close syscall per Add.
	file   *os.File
	writer *bufio.Writer

	// compactReq asks the compaction goroutine to rewrite the file. cap 1: the
	// rewrite is idempotent, so a request while one is pending is redundant.
	compactReq chan struct{}
	stopComp   chan struct{}
	stopOnce   sync.Once
	// compactWg tracks an in-flight async rewrite so Close can wait for it
	// before doing its own final pass. Add(1) happens under mu, before the
	// lock is released for I/O; Done is last, after the pending flush.
	compactWg sync.WaitGroup
	// closed is set by Close under mu. compactAsync checks it under the same
	// lock, so no rewrite can start after Close began waiting.
	closed bool
}

// compactEvictThreshold bounds how far the file may drift ahead of memory
// before it is rewritten: compaction is a full rewrite of the pool (up to
// maxCount lines), so it must not run per Add, but leaving it forever would
// let the file grow without bound under rotation.
const compactEvictThreshold = 8192

// NewCandidatePool loads an existing pool file (invalid/duplicate lines are
// dropped) and returns a pool that appends to it. A file that grew past the
// cap (written by an older build that could not trim) keeps only its tail —
// the freshest candidates — and is rewritten to match, instead of permanently
// rejecting every future Add.
func NewCandidatePool(path string, maxBytes int64, maxCount int) *CandidatePool {
	if maxBytes <= 0 {
		maxBytes = 256 << 20
	}
	if maxCount <= 0 {
		maxCount = 2000000
	}
	cp := &CandidatePool{
		path:       path,
		maxBytes:   maxBytes,
		maxCount:   maxCount,
		keys:       make(map[string]string),
		good:       make(map[string]struct{}),
		compactReq: make(chan struct{}, 1),
		stopComp:   make(chan struct{}),
	}
	loaded := readPoolLines(path)
	if trimmed := len(loaded) - maxCount; trimmed > 0 {
		loaded = loaded[trimmed:]
		cp.evicted = compactEvictThreshold // rewrite on first use
	}
	for _, l := range loaded {
		cp.keys[l.key] = l.line
		cp.lines = append(cp.lines, l.line)
		cp.bytes += int64(len(l.line) + 1)
	}
	// Open file for buffered appends. The error is logged rather than
	// swallowed: without a handle Add falls back to appendPoolLine, and a
	// silent failure there means the pool stops growing on disk with no clue
	// anywhere in the output.
	if path != "" {
		f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) // #nosec G304,G302 -- path comes from trusted config/data roots; queue/log files need owner read-write; Windows ACLs apply
		if err != nil {
			Stats.PoolWriteFailures.Add(1)
			log.Printf("pool: open %s for append: %v (falling back to per-line appends)", path, err)
		} else {
			cp.file = f
			cp.writer = bufio.NewWriter(f)
		}
	}
	// A file trimmed on load has to be rewritten now, before returning: the
	// trim only happened in memory, so leaving the oversized file in place
	// means the next append is written after all the entries that were just
	// dropped from tracking.
	if cp.evicted >= compactEvictThreshold && len(cp.lines) > 0 {
		// A file trimmed on load has to be rewritten before returning: the
		// trim only happened in memory, so appending now would write after
		// every entry that was just dropped from tracking.
		cp.compactLocked()
	}
	// Unconditional, and after the load-time rewrite: compactLocked resets
	// evicted to 0, so putting this in an else-branch left the goroutine
	// unstarted exactly in production (the pool file is over its cap there),
	// which left requestCompact with no consumer and the file growing again.
	go cp.compactLoop(cp.stopComp)
	return cp
}

// Close stops the compaction goroutine, waits for an in-flight rewrite, then
// flushes and closes the pool file. A final compaction runs only if the file
// actually diverged (evicted lines still on disk, or a failed rewrite/append):
// an Add-only run leaves nothing to realign, and the buffered appends reach
// disk through the flush below — rewriting 200k lines on every clean shutdown
// for that would be pure fsync cost.
//
// Safe to call more than once (sync.Once on the stop).
func (cp *CandidatePool) Close() {
	cp.stopOnce.Do(func() { close(cp.stopComp) })
	cp.mu.Lock()
	cp.closed = true
	cp.mu.Unlock()
	// No lock held here: the in-flight rewrite needs mu briefly to finish, and
	// holding it would deadlock the wait.
	cp.compactWg.Wait()
	cp.mu.Lock()
	defer cp.mu.Unlock()
	// Realign the file with memory when it diverged. cp.evicted counts
	// evictions since the last rewrite (only a rewrite resets it), so it is
	// exactly "dropped lines still on disk"; drift covers failed
	// rewrites/appends. Add-only divergence needs no rewrite — the flush below
	// persists the buffered appends.
	if (cp.evicted > 0 || cp.drift) && len(cp.lines) > 0 {
		cp.compactLocked()
	}
	if cp.writer != nil {
		if err := cp.writer.Flush(); err != nil {
			Stats.PoolWriteFailures.Add(1)
			log.Printf("pool: final flush %s: %v", cp.path, err)
		}
	}
	if cp.file != nil {
		if err := cp.file.Close(); err != nil {
			Stats.PoolWriteFailures.Add(1)
			log.Printf("pool: close %s: %v", cp.path, err)
		}
		cp.file = nil
		cp.writer = nil
	}
}

// flush writes buffered data to disk.
func (cp *CandidatePool) flush() {
	if cp.writer != nil {
		if err := cp.writer.Flush(); err != nil {
			Stats.PoolWriteFailures.Add(1)
			log.Printf("pool: flush %s: %v", cp.path, err)
		}
	}
}

// Add persists a new candidate unless it is already known or already good.
// Returns true if the line was appended.
//
// The pool rotates instead of refusing work once full: it exists so "a
// transient probe failure never loses an address forever", so dropping the
// newest failures (what the old cap did) throws away exactly the entries the
// pool is for, while the oldest — already re-probed many times over — squat
// on the capacity forever. When full, the oldest line is evicted to make room;
// the file is rewritten periodically so it does not outgrow the cap.
func (cp *CandidatePool) Add(c Candidate) bool {
	line := poolPersistLine(c)
	pl, ok := parsePoolLine(line)
	if !ok {
		return false
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if _, has := cp.keys[pl.key]; has {
		return false
	}
	if _, good := cp.good[pl.key]; good {
		return false
	}
	for len(cp.lines) >= cp.maxCount || cp.bytes+int64(len(line)+1) > cp.maxBytes {
		if !cp.evictOldestLocked() {
			return false // empty pool and the line alone exceeds maxBytes
		}
		cp.evicted++
	}
	cp.keys[pl.key] = line
	cp.lines = append(cp.lines, line)
	cp.bytes += int64(len(line) + 1)
	// drift is set only on failure below, not unconditionally: buffered and
	// fallback appends reach disk through the normal flush, so "an Add
	// happened" is not divergence. Setting it on every Add forced Close into
	// a full multi-megabyte rewrite+fsync on every clean shutdown.
	// Divergence the file cannot heal itself is exactly two things: evicted
	// lines still on disk (tracked by cp.evicted, reset only by a rewrite)
	// and lines memory holds that never reached disk (this flag, set on a
	// failed write or rewrite).
	// Buffered write: append to buffer, flush once it holds enough to be
	// worth the syscall. (A line-count check would misfire under rotation:
	// len(lines) sits at the cap, so the modulo never advances.)
	if cp.compacting {
		// A compaction owns the file; park the line and flush it after the
		// rewrite. It is already tracked in memory, so nothing is lost even if
		// the rewrite fails.
		cp.pending = append(cp.pending, line)
	} else if cp.writer != nil {
		if _, err := cp.writer.WriteString(line + "\n"); err != nil {
			// The line is in memory but not on disk, and no rewrite is
			// scheduled for it: mark the divergence so Close realigns.
			cp.drift = true
			Stats.PoolWriteFailures.Add(1)
			log.Printf("pool: write %s: %v", cp.path, err)
		} else if cp.writer.Buffered() > 4096 {
			if err := cp.writer.Flush(); err != nil {
				cp.drift = true
				Stats.PoolWriteFailures.Add(1)
				log.Printf("pool: flush %s: %v", cp.path, err)
			}
		}
	} else {
		appendPoolLine(cp.path, line)
	}
	if cp.evicted >= compactEvictThreshold {
		// Compaction rewrites and fsyncs the whole file, so it must not run
		// while Add holds the pool mutex: every other checker worker blocks
		// for the length of an 8-12 MB fsync, and the pool is already at its
		// cap in production, so this fires every minute or two.
		cp.requestCompact()
	}
	return true
}

// requestCompact asks a background goroutine to compact. If one is already
// running the request is dropped: compaction is idempotent and rewrites from
// current memory, so a later pass picks up anything this one missed.
func (cp *CandidatePool) requestCompact() {
	if cp.path == "" {
		return
	}
	select {
	case cp.compactReq <- struct{}{}:
	default:
	}
}

// compactLoop owns every disk rewrite. A single dedicated goroutine keeps the
// multi-megabyte write and its fsync out of the Add path that hundreds of
// checker workers share.
func (cp *CandidatePool) compactLoop(stop <-chan struct{}) {
	// Bare goroutine: a panic here (rendering, disk I/O, log paths) would
	// otherwise kill the whole process through the runtime, skipping main's
	// defers — queue save, pool flush. Recover inside the loop and keep
	// iterating: a single bad rewrite must not disable compaction for the
	// life of the process.
	for {
		select {
		case <-stop:
			return
		case <-cp.compactReq:
			func() {
				defer RecoverPanic("pool: compact loop")
				cp.compactAsync()
			}()
		}
	}
}

// compactAsync rewrites the pool file without holding the pool mutex across
// the I/O.
//
// Holding mu for the whole rewrite — which is what compactLocked does, and
// what this used to do — blocks every Add for the duration of a multi-megabyte
// write plus its fsync, and the pool sits at its cap in production, so that
// fired every minute or two. The rewrite is now: snapshot the line set under
// the lock (a slice copy, milliseconds), drop the lock, write temp + fsync +
// rename, then flush the lines that were appended while it ran.
func (cp *CandidatePool) compactAsync() {
	cp.mu.Lock()
	// No new rewrites after Close: it waits for the in-flight one, then does
	// its own final pass under the same lock. Checking here (under mu, where
	// Close sets the flag) closes the race where the loop picks up a stale
	// request after Close started waiting.
	if cp.closed || cp.evicted < compactEvictThreshold || len(cp.lines) == 0 {
		cp.mu.Unlock()
		return
	}
	// Reset now, not on success: while this rewrite runs, Adds keep appending
	// (and may evict again, requesting the next compaction). Deferring the
	// reset would make every Add during the rewrite request another one.
	cp.evicted = 0
	lines := make([]string, len(cp.lines))
	copy(lines, cp.lines)
	path := cp.path
	if path == "" {
		cp.mu.Unlock()
		return
	}
	cp.compacting = true
	// Detach the append handle: on Windows the rename below fails while any
	// handle to the destination is open, including our own. Lines that arrive
	// while the handle is gone are parked in pending.
	cp.detachFileLocked()
	// Counted before the lock is released so Close can wait for exactly the
	// rewrites that started. Done is deferred in the loop wrapper, after the
	// pending flush, so Close never proceeds while this still touches the file
	// and a recovered panic cannot strand compacting=true or the WaitGroup.
	cp.compactWg.Add(1)
	cp.mu.Unlock()
	// Deferred so a recovered panic cannot strand compacting=true or the
	// WaitGroup entry Close waits on. LIFO: release runs first, then Done.
	defer cp.compactWg.Done()
	defer cp.releaseCompaction()

	// The outcome is merged back under the lock below. Writing drift here —
	// with the lock released — raced every concurrent Add: an eviction that
	// landed mid-rewrite set drift, and the unconditional store below wiped
	// it, so Close skipped the final realign and the file kept evicted lines.
	var compactErr error
	if err := writeFileAtomic(path, renderPoolLines(lines)); err != nil {
		compactErr = err
		Stats.PoolWriteFailures.Add(1)
		log.Printf("pool: compact %s: %v", path, err)
	}

	cp.mu.Lock()
	if compactErr != nil {
		cp.drift = true // the rewrite failed: the file is still behind
	}
	// On success drift is left alone. Evictions that landed mid-rewrite are
	// still tracked by cp.evicted (only a rewrite resets it), and parked
	// appends are flushed below, which sets drift itself on failure — so a
	// blind store of false here would lie either way.
	cp.attachFileLocked()
	pending := cp.pending
	cp.pending = nil
	cp.compacting = false
	cp.mu.Unlock()
	// The parked lines are already in cp.lines (memory), so this only brings
	// the file up to date; a failure here costs the next compaction, which
	// rewrites from memory anyway.
	if len(pending) > 0 {
		if err := appendPoolLines(cp.path, pending); err != nil {
			Stats.PoolWriteFailures.Add(1)
			log.Printf("pool: %v", err)
			cp.mu.Lock()
			cp.drift = true // the file is missing lines memory holds
			cp.mu.Unlock()
		}
	}
	log.Printf("pool: compacted %s (%d lines, %d appended meanwhile)", path, len(lines), len(pending))
}

// releaseCompaction repairs the state a recovered panic would otherwise leave
// behind: compacting=true parks every Add in pending forever, and the detached
// append handle has to be reattached before normal writes resume.
func (cp *CandidatePool) releaseCompaction() {
	cp.mu.Lock()
	if cp.compacting {
		cp.compacting = false
		cp.attachFileLocked()
	}
	cp.mu.Unlock()
}

// renderPoolLines joins the pool file body: one line per entry, LF-terminated.
func renderPoolLines(lines []string) []byte {
	n := 0
	for _, l := range lines {
		n += len(l) + 1
	}
	buf := make([]byte, 0, n)
	for _, l := range lines {
		buf = append(buf, l...)
		buf = append(buf, '\n')
	}
	return buf
}

// detachFileLocked closes and forgets the buffered append handle so the file
// can be renamed. Callers hold mu.
func (cp *CandidatePool) detachFileLocked() {
	if cp.writer != nil {
		_ = cp.writer.Flush()
	}
	if cp.file != nil {
		_ = cp.file.Close()
		cp.file, cp.writer = nil, nil
	}
}

// attachFileLocked reopens the append handle after a rewrite. Callers hold mu.
// A failure is logged, not fatal: Adds fall back to per-line appends, which
// open the file themselves.
func (cp *CandidatePool) attachFileLocked() {
	if cp.path == "" {
		return
	}
	f, err := os.OpenFile(cp.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) // #nosec G302 -- queue/log files need owner read-write; Windows ACLs apply
	if err != nil {
		Stats.PoolWriteFailures.Add(1)
		log.Printf("pool: reopen %s for append: %v (falling back to per-line appends)", cp.path, err)
		return
	}
	cp.file = f
	cp.writer = bufio.NewWriter(f)
}

// evictOldestLocked drops the front entry (insertion order) and returns false
// when the pool is already empty. Callers hold mu.
func (cp *CandidatePool) evictOldestLocked() bool {
	if len(cp.lines) == 0 {
		return false
	}
	line := cp.lines[0]
	if pl, ok := parsePoolLine(line); ok {
		delete(cp.keys, pl.key)
		// The address leaves the pool, so its "already validated" marker has
		// nothing left to suppress. Leaving it behind is what made an address
		// that validated once and later died permanently un-retryable.
		delete(cp.good, pl.key)
	}
	cp.lines = cp.lines[1:]
	cp.bytes -= int64(len(line) + 1)
	if cp.bytes < 0 {
		cp.bytes = 0
	}
	if cp.cursor > 0 {
		cp.cursor--
	}
	return true
}

// compactLocked rewrites the pool file from memory (temp + fsync + rename) so
// the file holds exactly the lines still tracked in RAM. It blocks every Add
// for the duration, so it is only for paths where that is acceptable: the
// load-time trim and Close, the process's last act. Steady state uses
// compactAsync.
//
// The append handle is closed first: on Windows a rename fails while any handle
// to the destination is open — including our own. Callers hold mu.
func (cp *CandidatePool) compactLocked() {
	evicted := cp.evicted
	cp.evicted = 0
	cp.drift = false
	if cp.path == "" || len(cp.lines) == 0 {
		return
	}
	cp.detachFileLocked()
	if err := writeFileAtomic(cp.path, renderPoolLines(cp.lines)); err != nil {
		Stats.PoolWriteFailures.Add(1)
		log.Printf("pool: compact %s: %v", cp.path, err)
	} else {
		log.Printf("pool: compacted %s (%d lines, %d evicted)", cp.path, len(cp.lines), evicted)
	}
	cp.attachFileLocked()
}

// Good remembers that a candidate validated successfully so Batch stops
// re-probing it. The line stays on disk for the history; it is only skipped.
//
// The marker is deliberately reversible, and is dropped again in two cases:
// when the address is evicted from the pool (evictOldestLocked), and when Good
// is called for an address the pool no longer tracks at all. Keeping it
// forever meant a proxy that validated once and later died could never be
// persisted again — the exact loss the pool exists to prevent — and grew the
// map without bound.
func (cp *CandidatePool) Good(c Candidate) {
	if pl, ok := parsePoolLine(candidateLine(c)); ok {
		cp.mu.Lock()
		if _, tracked := cp.keys[pl.key]; !tracked {
			// No line in the pool any more, so there is nothing for the marker
			// to suppress.
			delete(cp.good, pl.key)
			cp.mu.Unlock()
			return
		}
		cp.good[pl.key] = struct{}{}
		cp.mu.Unlock()
	}
}

// Batch returns up to n not-yet-validated candidates, rotating through the
// pool so the least-recently-probed entries surface first.
func (cp *CandidatePool) Batch(n int) []Candidate {
	if n <= 0 {
		return nil
	}
	cp.mu.Lock()
	defer cp.mu.Unlock()
	if len(cp.lines) == 0 {
		return nil
	}
	var out []Candidate
	examined := 0
	for examined < len(cp.lines) && len(out) < n {
		idx := (cp.cursor + examined) % len(cp.lines)
		examined++
		line := cp.lines[idx]
		if pl, ok := parsePoolLine(line); ok {
			if _, isGood := cp.good[pl.key]; isGood {
				continue
			}
			out = append(out, pl.cand)
		}
	}
	cp.cursor = (cp.cursor + examined) % len(cp.lines)
	return out
}

// Len returns the number of persisted candidates.
func (cp *CandidatePool) Len() int {
	cp.mu.Lock()
	defer cp.mu.Unlock()
	return len(cp.lines)
}

// candidateLine normalizes a candidate to its persistent form: bare host:port
// for http/unknown (probe_order will re-discover the protocol), scheme-prefixed
// otherwise. Credentialed protocols (vless, trojan) persist through a Proxy
// with meta attached: without it the UUID/password is dropped here and the
// re-probed candidate can never validate — the exact hole the credentialed
// extractor note warns about.
func candidateLine(c Candidate) string {
	schema := c.Schema
	if schema == "" {
		schema = "http"
	}
	if schema == "http" && c.ProxyAuth == "" {
		return net.JoinHostPort(c.Host, strconv.Itoa(c.Port))
	}
	return proxyForCandidate(c, schema).URL()
}

// poolPersistLine is candidateLine plus the source attribution, separated by
// a tab. A tab can never appear inside a proxy address or a sites.txt URL, so
// the suffix splits unambiguously and legacy lines (no tab) keep parsing.
func poolPersistLine(c Candidate) string {
	base := candidateLine(c)
	if src := cleanPoolSource(c.Source); src != "" {
		return base + "\t" + src
	}
	return base
}

// cleanPoolSource keeps the attribution to a single metadata field: anything
// from the first tab/CR/LF on is cut, so a hostile or malformed source can
// neither smuggle a second line into the pool file nor break the split.
func cleanPoolSource(s string) string {
	if i := strings.IndexAny(s, "\t\r\n"); i >= 0 {
		s = s[:i]
	}
	return s
}

type poolLine struct {
	key    string
	host   string
	port   int
	schema string
	source string
	line   string
	// cand carries the FULL parsed candidate — credentials included. Batch
	// used to re-emit only host/port/schema/source, which silently stripped
	// the password from every credentialed line (trojan/vless uuid/password,
	// http/socks user:pass): the re-probed candidate could never validate and
	// was dropped as dead.
	cand Candidate
}

func parsePoolLine(line string) (poolLine, bool) {
	addr, source := line, ""
	if i := strings.Index(line, "\t"); i >= 0 {
		addr, source = line[:i], cleanPoolSource(line[i+1:])
	}
	p, err := ParseProxyLine(addr)
	if err != nil {
		return poolLine{}, false
	}
	return poolLine{
		key:    p.Key(),
		host:   p.Host,
		port:   p.Port,
		schema: p.Schema,
		source: source,
		line:   line,
		cand:   candidateFromProxy(p, source),
	}, true
}

// readPoolLines loads the persisted pool. A read failure is logged and treated
// as an empty pool, which is the safe direction: the file is never rewritten
// from a partial read, and every address is rediscovered by the collector.
//
// The one failure that must not be silent here is a truncated read: it used to
// come back as "empty", after which fresh Adds duplicated lines still on disk
// and the first compaction rewrote the file down to the new entries only,
// erasing the whole history with nothing but a "compacted" line to show for it.
func readPoolLines(path string) []poolLine {
	if !fileExists(path) {
		return nil
	}
	lines, err := readLines(path)
	if err != nil {
		log.Printf("pool: read %s: %v — treating the pool as empty; the file is left untouched", path, err)
		return nil
	}
	seen := make(map[string]struct{}, len(lines))
	var out []poolLine
	for _, l := range lines {
		pl, ok := parsePoolLine(l)
		if !ok {
			continue
		}
		if _, has := seen[pl.key]; has {
			continue
		}
		seen[pl.key] = struct{}{}
		out = append(out, pl)
	}
	return out
}

// appendPoolLine is the fallback path used when the pool has no buffered
// append handle (no file open, or a compaction owns it). Both failures are
// logged: this runs for every rejected candidate, so a silent no-op here means
// candidates stop being persisted with nothing in the log to show for it.
func appendPoolLine(path, line string) {
	if path == "" {
		return
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) // #nosec G304,G302 -- path comes from trusted config/data roots; queue/log files need owner read-write; Windows ACLs apply
	if err != nil {
		Stats.PoolWriteFailures.Add(1)
		log.Printf("pool: open %s for append: %v (candidates are not being persisted)", path, err)
		return
	}
	defer func() { _ = f.Close() }()
	if _, err := f.WriteString(line + "\n"); err != nil {
		Stats.PoolWriteFailures.Add(1)
		log.Printf("pool: write %s: %v", path, err)
	}
}

// appendPoolLines appends several lines in one open/close. Used to flush the
// lines parked while a compaction owned the file. It reports whether every
// line reached disk: the caller marks the pool drifted on failure, so the next
// rewrite (or Close) realigns the file instead of assuming it is current.
func appendPoolLines(path string, lines []string) error {
	if path == "" || len(lines) == 0 {
		return nil
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) // #nosec G304,G302 -- path comes from trusted config/data roots; queue/log files need owner read-write; Windows ACLs apply
	if err != nil {
		return fmt.Errorf("open %s for append: %w (%d candidates are not being persisted)", path, err, len(lines))
	}
	defer func() { _ = f.Close() }()
	for _, l := range lines {
		if _, err := f.WriteString(l + "\n"); err != nil {
			return fmt.Errorf("write %s: %w", path, err)
		}
	}
	return nil
}

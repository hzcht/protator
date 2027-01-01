package proxy

import (
	"bufio"
	"fmt"
	"io"
	"log"
	"os"
	"path/filepath"
	"sync"
)

// SaveSiteList writes a sites file atomically (temp file in the same dir,
// fsync, rename) so a half-written list is never picked up by the collector's
// next cycle. The previous contents are kept alongside as <path>.bak.
func SaveSiteList(l *SiteList) error {
	if l.Path == "" {
		return fmt.Errorf("no sites file path")
	}
	dir := filepath.Dir(l.Path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- data directory needs owner traversal; Windows ACLs apply
			return err
		}
	}
	if old, err := os.ReadFile(l.Path); err == nil {
		if err := writeFileAtomic(l.Path+".bak", old); err != nil {
			log.Printf("store: write backup %s.bak: %v", l.Path, err)
		}
	}
	return writeFileAtomic(l.Path, l.Render())
}

// The os.CreateTemp patterns used by the writers in this package. They are
// also the globs SweepOrphanTMP sweeps, so any writer that needs a new pattern
// has to add it there too.
const (
	tmpPatternSites = ".sites-*.tmp"
	tmpPatternQueue = ".queue-*.tmp"
	// Proven index (provenidx.go): the warm-tier sidecar next to the queue.
	tmpPatternProven = ".proven-*.tmp"
	// Good-file rotation (goodWriter.rotateLocked): same atomic-replace rules
	// as every other writer.
	tmpPatternGood = ".good-*.tmp"
	// Source registry state (sitestats.go Save): validators, fingerprints and
	// poll due times across restarts.
	tmpPatternSiteStats = ".site-stats-*.tmp"
	// Private/paid proxy URL list (SavePrivateListAtomic).
	tmpPatternPrivate = ".private-*.tmp"
	// Private monthly quota state (PrivateQuota.Save).
	tmpPatternPrivateQuota = ".private-quota-*.tmp"
	// Debug proxy list (debugproxies.go writeLocked). Fixed prefix so the
	// sweep finds it whatever filename the operator configured.
	tmpPatternDebug = ".debug-*.tmp"
)

func writeFileAtomic(path string, data []byte) error {
	return writeFileAtomicTo(path, tmpPatternSites, func(w io.Writer) error {
		_, err := w.Write(data)
		return err
	})
}

// writeFileAtomicTo is the one way this codebase replaces a file: render runs
// against a temp file created in path's directory, the result is flushed,
// fsynced and renamed over path. A reader therefore sees either the old file
// or the complete new one, never a truncated one, and a crash before the
// rename leaves only the temp file — which SweepOrphanTMP sweeps at the next
// start (the reason every writer must pass one of the known patterns).
// On any error the temp is removed and path keeps its previous contents.
func writeFileAtomicTo(path, pattern string, render func(w io.Writer) error) error {
	dir := filepath.Dir(path)
	if err := os.MkdirAll(dir, 0o750); err != nil {
		return err
	}
	tmp, err := os.CreateTemp(dir, pattern)
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() {
		if tmpName != "" {
			_ = tmp.Close()
			_ = os.Remove(tmpName)
		}
	}()
	if err := render(tmp); err != nil {
		return err
	}
	if err := tmp.Sync(); err != nil {
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Rename(tmpName, path); err != nil {
		return err
	}
	tmpName = ""
	return nil
}

// SweepOrphanTMP removes atomic-write temp files left behind by a crash
// between CreateTemp and rename. The swept globs are the writer patterns:
// `.sites-*.tmp` (writeFileAtomic — sites.txt and candidates.lst),
// `.queue-*.tmp` (SaveBucketAtomic — proxy.lst), `.proven-*.tmp`,
// `.good-*.tmp` (good-file rotation), `.site-stats-*.tmp` (source registry),
// `.debug-*.tmp` (debug proxy list) and the legacy fixed debug-proxies temp
// `debug_proxies.txt.tmp*` from older installs. The defer os.Remove in each
// writer never ran, so the files linger forever, eating disk and confusing
// operators ("is this my queue?"). Only the patterns our own writers create
// are swept — a generic *.tmp glob would eat unrelated user files. Safe at
// startup: no writer has run yet, so every matching file is an orphan by
// definition.
func SweepOrphanTMP(dirs ...string) {
	patterns := []string{
		tmpPatternSites, tmpPatternQueue, tmpPatternProven, tmpPatternGood,
		tmpPatternSiteStats, tmpPatternDebug, tmpPatternPrivate, tmpPatternPrivateQuota, "debug_proxies.txt.tmp*",
	}
	seen := make(map[string]struct{}, len(dirs))
	for _, dir := range dirs {
		if dir == "" || dir == "." {
			dir = "."
		}
		if _, dup := seen[dir]; dup {
			continue
		}
		seen[dir] = struct{}{}
		for _, pat := range patterns {
			matches, err := filepath.Glob(filepath.Join(dir, pat))
			if err != nil {
				continue
			}
			for _, m := range matches {
				if err := os.Remove(m); err == nil {
					log.Printf("store: swept orphaned temp file %s", m)
				}
			}
		}
	}
}

// SavePrivateListAtomic persists the URLs of private/paid proxies so their
// class survives a restart even though the list itself is URL-only.
func SavePrivateListAtomic(path string, proxies []*Proxy) error {
	if path == "" {
		return nil
	}
	return writeFileAtomicTo(path, tmpPatternPrivate, func(w io.Writer) error {
		bw := bufio.NewWriterSize(w, 64<<10)
		for _, p := range proxies {
			if p == nil || !p.IsPrivate() {
				continue
			}
			if _, err := bw.WriteString(p.URL() + "\n"); err != nil {
				return err
			}
		}
		return bw.Flush()
	})
}

// SaveBucketAtomic writes the queue atomically: temp file in the same dir,
// fsync, rename. An oversized queue is trimmed to the budget, keeping its
// newest entries.
func SaveBucketAtomic(path string, proxies []*Proxy, maxBytes int64) error {
	// P67 latch: refuse to overwrite a queue file that failed to load this
	// session. Losing the in-memory state is recoverable; clobbering the on-
	// disk queue with an empty one is not. Keyed by path — see queueLoadFailed.
	if queueLoadIsFailed(path) {
		return fmt.Errorf("queue file %s failed to load this session; refusing to overwrite it", path)
	}
	dir := filepath.Dir(path)
	if dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o755); err != nil { // #nosec G301 -- data directory needs owner traversal; Windows ACLs apply
			return err
		}
	}

	// Over budget, keep the tail. The slice is in insertion order, so the head
	// is the oldest entries and the tail the most recently validated ones — and
	// on a restart only the tail is worth anything. Keeping the head instead
	// re-seeds every restart with the stalest proxies in the queue and silently
	// drops the freshest, which is the opposite of what the file is for. The
	// candidate pool already rotates at its cap and keeps its newest, and the
	// two halves of the system must agree on which end survives.
	//
	// Measure first, render second. URLLen is the same number as URL() without
	// building the string, so the size pass over a multi-million-entry queue
	// costs no allocation at all; only the surviving tail is ever rendered.
	// (Rendering every entry up front allocated the whole queue — tens of
	// megabytes of short-lived strings on every save.)
	// Optional "\t<source>" attribution suffix (same idea as the candidate
	// pool): without it a restart drops the sites.txt origin of every seeded
	// proxy and the publication feed can no longer tell public from local.
	srcLen := func(p *Proxy) int64 {
		if s := p.Source(); s != "" {
			return int64(len(s)) + 1
		}
		return 0
	}
	var total int64
	for _, p := range proxies {
		total += int64(p.URLLen()) + 1 + srcLen(p)
	}
	if total > maxBytes {
		// Walk backwards until the suffix stops fitting; O(n), and it stops at
		// the budget instead of measuring the whole queue.
		lo, kept := len(proxies), int64(0)
		for i := len(proxies) - 1; i >= 0; i-- {
			kept += int64(proxies[i].URLLen()) + 1 + srcLen(proxies[i])
			if kept > maxBytes {
				break
			}
			lo = i
		}
		// A budget smaller than a single entry leaves nothing worth keeping;
		// writing the newest one beats writing an empty file, which would seed
		// an empty queue on the next start.
		if lo == len(proxies) && len(proxies) > 0 {
			lo = len(proxies) - 1
		}
		log.Printf("save: queue is %d bytes over the %d limit; keeping the newest %d of %d entries",
			total-maxBytes, maxBytes, len(proxies)-lo, len(proxies))
		proxies = proxies[lo:]
	}

	return writeFileAtomicTo(path, tmpPatternQueue, func(w io.Writer) error {
		bw := bufio.NewWriterSize(w, 1<<20)
		var size int64
		// One reusable buffer for the whole save: the URL is built straight
		// into the writer, so a multi-million-entry save allocates nothing
		// per entry.
		line := make([]byte, 0, 128)
		for i, p := range proxies {
			line = p.AppendURL(line[:0])
			src := p.Source()
			suffix := int64(0)
			if src != "" {
				suffix = int64(len(src)) + 1
			}
			// The measurement pass above selected exactly this suffix to fit
			// the budget, so the per-line check never fires in normal saves
			// (URLLen + suffix == written bytes). The guard stays as a damage
			// cap — but it must exempt the first line, or it undoes the
			// forced-keep decision above and writes the empty file that
			// decision exists to prevent.
			if i > 0 && size+int64(len(line))+1+suffix > maxBytes {
				break
			}
			if _, err := bw.Write(line); err != nil {
				return err
			}
			if src != "" {
				if err := bw.WriteByte('\t'); err != nil {
					return err
				}
				if _, err := bw.WriteString(src); err != nil {
					return err
				}
			}
			if err := bw.WriteByte('\n'); err != nil {
				return err
			}
			size += int64(len(line)) + 1 + suffix
		}
		return bw.Flush()
	})
}

// AppendGood appends a line to the "good proxies" audit file.
//
// One cached buffered writer per path, guarded by its own mutex: the writer is
// shared by every checker worker (hundreds of goroutines), and bufio.Writer is
// not concurrency-safe — unsynchronized WriteString/Flush calls interleave at
// the buffer level and garble lines. The mutex is per path, not global, so two
// audit files never contend with each other.
//
// Write and flush errors are logged. This is the only record of what validated,
// so a full disk that silently drops it leaves no trace — the queue save is a
// reconstruction, not a substitute.
var goodWriters sync.Map // path -> *goodWriter

type goodWriter struct {
	path string
	mu   sync.Mutex
	w    *bufio.Writer
	f    *os.File
	// lines is the current line count, used to trigger rotation at maxLines,
	// and counted once when the file is first opened. counted distinguishes
	// "not counted yet" from a genuinely empty file.
	lines    int64
	maxLines int
	counted  bool
}

// AppendGood appends one validated proxy URL to the audit file, flushing past
// 4 KB so memory and crash loss stay bounded. Safe for concurrent use: the
// per-path writer is cached and locked. A write or flush failure is logged and
// counted, never returned — the audit file is a record, not a control path.
//
// maxLines caps the file (<= 0 disables rotation). At the cap the file is
// rewritten atomically to its newest half, so an append-only audit cannot
// become an unbounded disk and startup-memory leak. Rotation happens under the
// same per-path lock as the append: no reader ever sees a truncated file, and
// the writer is never swapped while a buffer is dirty.
func AppendGood(path, line string, maxLines int) {
	if path == "" {
		return
	}
	gw := openGoodWriter(path)
	if gw == nil {
		return
	}
	gw.mu.Lock()
	defer gw.mu.Unlock()
	if maxLines > 0 {
		gw.maxLines = maxLines
	}
	if gw.maxLines > 0 && !gw.counted {
		gw.lines = countLines(gw.path)
		gw.counted = true
	}
	if gw.w == nil || gw.f == nil {
		return // a failed rotation left the writer unusable until restart
	}
	if _, err := gw.w.WriteString(line + "\n"); err != nil {
		Stats.GoodWriteFailures.Add(1)
		log.Printf("good: write %s: %v", path, err)
		return
	}
	gw.lines++
	// Flush past 4 KB to bound memory (and bound loss on a crash).
	if gw.w.Buffered() > 4096 {
		if err := gw.w.Flush(); err != nil {
			Stats.GoodWriteFailures.Add(1)
			log.Printf("good: flush %s: %v", path, err)
		}
	}
	if gw.maxLines > 0 && gw.lines >= int64(gw.maxLines) {
		gw.rotateLocked()
	}
}

// rotateLocked rewrites the audit file down to its newest half. The half-full
// hysteresis keeps rotation amortized O(1) per appended line instead of
// rewriting the file on every write at the cap.
func (gw *goodWriter) rotateLocked() {
	keep := gw.maxLines / 2
	if keep < 1 {
		keep = 1
	}
	if err := gw.w.Flush(); err != nil {
		Stats.GoodWriteFailures.Add(1)
		log.Printf("good: flush before rotation %s: %v", gw.path, err)
	}
	if err := gw.f.Close(); err != nil {
		Stats.GoodWriteFailures.Add(1)
		log.Printf("good: close before rotation %s: %v", gw.path, err)
	}
	gw.f, gw.w = nil, nil
	tail, err := readLinesTail(gw.path, keep)
	if err != nil {
		Stats.GoodWriteFailures.Add(1)
		log.Printf("good: read tail for rotation %s: %v", gw.path, err)
		gw.reopenLocked()
		return
	}
	err = writeFileAtomicTo(gw.path, tmpPatternGood, func(w io.Writer) error {
		bw := bufio.NewWriterSize(w, 64<<10)
		for _, l := range tail {
			if _, err := bw.WriteString(l + "\n"); err != nil {
				return err
			}
		}
		return bw.Flush()
	})
	if err != nil {
		Stats.GoodWriteFailures.Add(1)
		log.Printf("good: rotate %s: %v", gw.path, err)
		gw.reopenLocked()
		return
	}
	gw.lines = int64(len(tail))
	gw.counted = true
	Stats.GoodRotations.Add(1)
	log.Printf("good: rotated %s to %d lines (cap %d)", gw.path, len(tail), gw.maxLines)
	gw.reopenLocked()
}

// reopenLocked re-opens the append handle after rotation. A failure leaves the
// writer disabled rather than panicking on a nil file handle; the audit trail
// is already counted as failed and the process keeps serving.
func (gw *goodWriter) reopenLocked() {
	f, err := os.OpenFile(gw.path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) // #nosec G302 -- queue/log files need owner read-write; Windows ACLs apply
	if err != nil {
		Stats.GoodWriteFailures.Add(1)
		log.Printf("good: reopen %s after rotation: %v (audit trail disabled until restart)", gw.path, err)
		return
	}
	gw.f = f
	gw.w = bufio.NewWriter(f)
}

// CloseGoodWriters flushes and closes every cached audit file, then forgets
// them. Called on shutdown: the buffer only reaches disk past 4 KB, so the tail
// — exactly the newly-found set — would otherwise be lost on every exit.
func CloseGoodWriters() {
	goodWriters.Range(func(k, v interface{}) bool {
		gw := v.(*goodWriter)
		gw.mu.Lock()
		if gw.w != nil {
			if err := gw.w.Flush(); err != nil {
				Stats.GoodWriteFailures.Add(1)
				log.Printf("good: final flush %s: %v", gw.path, err)
			}
		}
		if gw.f != nil {
			if err := gw.f.Close(); err != nil {
				Stats.GoodWriteFailures.Add(1)
				log.Printf("good: close %s: %v", gw.path, err)
			}
		}
		gw.mu.Unlock()
		goodWriters.Delete(k)
		return true
	})
}

func openGoodWriter(path string) *goodWriter {
	if v, ok := goodWriters.Load(path); ok {
		return v.(*goodWriter)
	}
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644) // #nosec G304,G302 -- path comes from trusted config/data roots; queue/log files need owner read-write; Windows ACLs apply
	if err != nil {
		Stats.GoodWriteFailures.Add(1)
		log.Printf("good: open %s for append: %v (the audit trail is disabled)", path, err)
		return nil
	}
	gw := &goodWriter{path: path, w: bufio.NewWriter(f), f: f}
	if actual, loaded := goodWriters.LoadOrStore(path, gw); loaded {
		// Another worker won the race: close our file handle instead of
		// leaking it (the loser used to keep an orphaned *os.File forever).
		_ = f.Close()
		return actual.(*goodWriter)
	}
	return gw
}

// readLines reads a file into non-empty lines.
//
// A UTF-8 BOM is dropped from the start of every line. The one on the first
// line is what every Windows editor offers to write, and without stripping it
// the first entry of sites.txt comes out as "\ufeff# comment" — no longer a
// comment, so the collector would try to fetch the BOM as part of a URL. The
// rest are cheap insurance against a BOM that arrived by copy-paste.
// cleanLine trims a CR and a leading UTF-8 BOM, and maps a blank line to "".
// Every reader of sites/queue/audit files goes through it so the BOM handling
// cannot drift between them.

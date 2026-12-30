package proxy

import (
	"encoding/json"
	"errors"
	"io"
	"log"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

// ErrPrivateQuotaExhausted is returned by Checker.Check/Revalidate when the
// operator-owned proxy monthly quota (checks + serving dials) is used up.
// Callers must not pool the candidate or count a check failure: private
// entries stay in the bucket and simply stop being used until the next UTC
// month.
var ErrPrivateQuotaExhausted = errors.New("private proxy monthly quota exhausted")

type privateQuotaState struct {
	Month  string `json:"month"`
	Checks int64  `json:"checks"`
	Served int64  `json:"served"`
}

// PrivateQuota tracks the monthly budget of operator-owned/paid proxies. One
// unit is consumed by every validation check and every serving dial attempt
// through a private proxy; when checks+served reaches the limit (limit > 0)
// the picker excludes private entries and falls back to the public pool until
// the next UTC calendar month. The usage survives restarts through path.
type PrivateQuota struct {
	mu      sync.Mutex
	path    string
	limit   int64
	month   string
	checks  int64
	served  int64
	now     func() time.Time
	exhaust atomic.Bool
}

// NewPrivateQuota loads persisted usage for path (missing or malformed starts
// at zero) and applies limit (<=0 means unlimited; usage is still counted).
func NewPrivateQuota(path string, limit int64) *PrivateQuota {
	if limit < 0 {
		limit = 0
	}
	q := &PrivateQuota{
		path:  path,
		limit: limit,
		now:   time.Now,
		month: time.Now().UTC().Format("2006-01"),
	}
	if path != "" {
		raw, err := os.ReadFile(path) // #nosec G304 -- path comes from trusted operator config (private.quota_file)
		if err == nil {
			var st privateQuotaState
			if err := json.Unmarshal(raw, &st); err == nil && st.Month == q.month {
				q.checks, q.served = st.Checks, st.Served
			}
		} else if !os.IsNotExist(err) {
			log.Printf("private: quota %s: %v", path, err)
		}
	}
	q.refreshLocked()
	return q
}

func (q *PrivateQuota) refreshLocked() {
	month := q.now().UTC().Format("2006-01")
	if month != q.month {
		q.month = month
		q.checks = 0
		q.served = 0
	}
	q.exhaust.Store(q.limit > 0 && q.checks+q.served >= q.limit)
}

// Limit returns the configured monthly budget (0 = unlimited).
func (q *PrivateQuota) Limit() int64 { return q.limit }

// Exhausted reports whether the current month's budget is used up. It also
// rolls the month over at the UTC boundary.
func (q *PrivateQuota) Exhausted() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	q.refreshLocked()
	ex := q.exhaust.Load()
	q.mu.Unlock()
	return ex
}

// ChargeCheck consumes one unit for a validation check. It returns false when
// the quota is exhausted (no unit is consumed then).
func (q *PrivateQuota) ChargeCheck() bool { return q.charge(true) }

// ChargeServe consumes one unit for a serving dial attempt. It returns false
// when the quota is exhausted (no unit is consumed then).
func (q *PrivateQuota) ChargeServe() bool { return q.charge(false) }

func (q *PrivateQuota) charge(check bool) bool {
	if q == nil {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.refreshLocked()
	if q.exhaust.Load() {
		return false
	}
	if check {
		q.checks++
	} else {
		q.served++
	}
	if q.limit > 0 && q.checks+q.served >= q.limit {
		q.exhaust.Store(true)
	}
	return true
}

// Usage returns the current month, check count, served count and limit.
func (q *PrivateQuota) Usage() (month string, checks, served, limit int64) {
	if q == nil {
		return "", 0, 0, 0
	}
	q.mu.Lock()
	q.refreshLocked()
	month, checks, served, limit = q.month, q.checks, q.served, q.limit
	q.mu.Unlock()
	return
}

// Save persists the current usage atomically (no-op when path is empty).
func (q *PrivateQuota) Save() error {
	if q == nil || q.path == "" {
		return nil
	}
	q.mu.Lock()
	q.refreshLocked()
	st := privateQuotaState{Month: q.month, Checks: q.checks, Served: q.served}
	path := q.path
	q.mu.Unlock()
	return writeFileAtomicTo(path, tmpPatternPrivateQuota, func(w io.Writer) error {
		enc := json.NewEncoder(w)
		return enc.Encode(st)
	})
}

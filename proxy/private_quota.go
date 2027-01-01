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
// operator-owned proxy monthly check/serving quota is used up. Callers must
// not pool the candidate or count a check failure: private entries stay in
// the bucket and simply stop being used until the next UTC month.
var ErrPrivateQuotaExhausted = errors.New("private proxy monthly quota exhausted")

type privateQuotaState struct {
	Month  string `json:"month"`
	Checks int64  `json:"checks"`
	Served int64  `json:"served"`
}

// PrivateQuota tracks the monthly budgets of operator-owned/paid proxies.
// Checks and serving dials have independent limits: health checks cannot eat
// the serving budget (and vice versa). When the serving limit is reached the
// picker excludes private entries and falls back to the public pool; when the
// check limit is reached checks/revalidation pause without dropping entries.
// Both reset at the next UTC calendar month and survive restarts through path.
type PrivateQuota struct {
	mu           sync.Mutex
	path         string
	limitServe   int64
	limitCheck   int64
	month        string
	checks       int64
	served       int64
	now          func() time.Time
	exhaustServe atomic.Bool
	exhaustCheck atomic.Bool
}

// NewPrivateQuota loads persisted usage for path (missing or malformed starts
// at zero) and applies the monthly limits (<=0 means unlimited; usage is still
// counted for visibility).
func NewPrivateQuota(path string, limitServe, limitCheck int64) *PrivateQuota {
	if limitServe < 0 {
		limitServe = 0
	}
	if limitCheck < 0 {
		limitCheck = 0
	}
	q := &PrivateQuota{
		path:       path,
		limitServe: limitServe,
		limitCheck: limitCheck,
		now:        time.Now,
		month:      time.Now().UTC().Format("2006-01"),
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
	q.exhaustServe.Store(q.limitServe > 0 && q.served >= q.limitServe)
	q.exhaustCheck.Store(q.limitCheck > 0 && q.checks >= q.limitCheck)
}

// Limit returns the configured monthly serving budget (0 = unlimited).
func (q *PrivateQuota) Limit() int64 { return q.limitServe }

// LimitServe returns the configured monthly serving budget (0 = unlimited).
func (q *PrivateQuota) LimitServe() int64 { return q.limitServe }

// LimitCheck returns the configured monthly check budget (0 = unlimited).
func (q *PrivateQuota) LimitCheck() int64 { return q.limitCheck }

// Exhausted reports whether the current month's serving budget is used up.
// It also rolls the month over at the UTC boundary.
func (q *PrivateQuota) Exhausted() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	q.refreshLocked()
	ex := q.exhaustServe.Load()
	q.mu.Unlock()
	return ex
}

// ChecksExhausted reports whether the current month's check budget is used up.
func (q *PrivateQuota) ChecksExhausted() bool {
	if q == nil {
		return false
	}
	q.mu.Lock()
	q.refreshLocked()
	ex := q.exhaustCheck.Load()
	q.mu.Unlock()
	return ex
}

// ChargeCheck consumes one unit from the check budget. It returns false when
// that budget is exhausted (no unit is consumed then).
func (q *PrivateQuota) ChargeCheck() bool { return q.charge(true) }

// ChargeServe consumes one unit from the serving budget. It returns false when
// that budget is exhausted (no unit is consumed then).
func (q *PrivateQuota) ChargeServe() bool { return q.charge(false) }

func (q *PrivateQuota) charge(check bool) bool {
	if q == nil {
		return true
	}
	q.mu.Lock()
	defer q.mu.Unlock()
	q.refreshLocked()
	if check {
		if q.exhaustCheck.Load() {
			return false
		}
		q.checks++
		if q.limitCheck > 0 && q.checks >= q.limitCheck {
			q.exhaustCheck.Store(true)
		}
		return true
	}
	if q.exhaustServe.Load() {
		return false
	}
	q.served++
	if q.limitServe > 0 && q.served >= q.limitServe {
		q.exhaustServe.Store(true)
	}
	return true
}

// Usage returns the current month, check count, served count and both limits.
func (q *PrivateQuota) Usage() (month string, checks, served, limitServe, limitCheck int64) {
	if q == nil {
		return "", 0, 0, 0, 0
	}
	q.mu.Lock()
	q.refreshLocked()
	month, checks, served = q.month, q.checks, q.served
	limitServe, limitCheck = q.limitServe, q.limitCheck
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

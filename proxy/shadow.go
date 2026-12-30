package proxy

import (
	"math"
	"strconv"
	"strings"
	"sync"
)

// ShadowScorer is the opt-in online Bayesian predictor for candidate check
// success (checker.shadow_scoring). It is a shadow plugin by design: it never
// ranks candidates, never influences retries or the serving path, and its only
// outputs are dataset rows (shadow_p) and calibration counters
// (shadow_predictions_total, shadow_brier_milli_total). Promotion criterion is
// documented in docs/ARCHITECTURE.md: evaluate on an unseen dataset slice; a
// promotion needs a clear Brier improvement over the 0.5 baseline (250 milli)
// and the exploration quota must stay in place.
//
// Features are cheap, pre-check-observable buckets: source hash, /24 or /48
// host prefix, port and schema. Each is a Beta(1,1) posterior (Laplace
// smoothed), combined with fixed weights so a missing feature stays at 0.5.
type shadowScorer struct {
	mu      sync.Mutex
	maxKeys int
	sources map[string]*shadowBucket
	prefix  map[string]*shadowBucket
	ports   map[string]*shadowBucket
	schemas map[string]*shadowBucket
}

type shadowBucket struct {
	ok, total int64
}

const shadowMaxKeys = 20000

func newShadowScorer() *shadowScorer {
	return &shadowScorer{
		maxKeys: shadowMaxKeys,
		sources: make(map[string]*shadowBucket),
		prefix:  make(map[string]*shadowBucket),
		ports:   make(map[string]*shadowBucket),
		schemas: make(map[string]*shadowBucket),
	}
}

func shadowMean(b *shadowBucket) float64 {
	if b == nil {
		return 0.5
	}
	return float64(b.ok+1) / float64(b.total+2)
}

func (s *shadowScorer) sourceKey(cand Candidate) string {
	if cand.Source == "" {
		return ""
	}
	return sourceHash(cand.Source)
}

func (s *shadowScorer) portKey(cand Candidate) string {
	return strconv.Itoa(cand.Port)
}

// Predict returns the predicted probability that cand validates, in [0,1].
func (s *shadowScorer) Predict(cand Candidate) float64 {
	if s == nil {
		return 0.5
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	src := shadowMean(s.sources[s.sourceKey(cand)])
	pre := 0.5
	if p := hostPrefix(cand.Host); p != "" {
		pre = shadowMean(s.prefix[p])
	}
	port := shadowMean(s.ports[s.portKey(cand)])
	schema := shadowMean(s.schemas[strings.ToLower(cand.Schema)])
	p := 0.40*src + 0.30*pre + 0.20*port + 0.10*schema
	if p < 0 { // #nosec G602 -- weights sum to 1, clamp stays defensive
		return 0
	}
	if p > 1 {
		return 1
	}
	return math.Round(p*10000) / 10000
}

// Observe folds one real check outcome into the feature posteriors.
func (s *shadowScorer) Observe(cand Candidate, ok bool) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	update := func(m map[string]*shadowBucket, key string) {
		if key == "" {
			return
		}
		b := m[key]
		if b == nil {
			if len(m) >= s.maxKeys {
				return // bounded memory: untracked tails stay at the prior
			}
			b = &shadowBucket{}
			m[key] = b
		}
		b.total++
		if ok {
			b.ok++
		}
	}
	update(s.sources, s.sourceKey(cand))
	update(s.prefix, hostPrefix(cand.Host))
	update(s.ports, s.portKey(cand))
	update(s.schemas, strings.ToLower(cand.Schema))
}

// shadowBrierMilli returns the Brier score contribution of one prediction in
// thousandths (0 best, 1000 worst) for the outcome y.
func shadowBrierMilli(p float64, ok bool) int64 {
	y := 0.0
	if ok {
		y = 1.0
	}
	d := p - y
	return int64(math.Round(d * d * 1000))
}

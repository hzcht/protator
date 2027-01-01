package proxy

import (
	"math"
	"strconv"
	"strings"
	"sync"
)

// ShadowScorer is the opt-in online logistic-regression predictor for
// candidate check success (checker.shadow_scoring). It is a shadow plugin by
// design: it never ranks candidates, never influences retries or the serving
// path, and its only outputs are dataset rows (shadow_p) and calibration
// counters (shadow_predictions_total, shadow_brier_milli_total).
//
// Features are pre-check-observable and hashed into a fixed table with FNV-1a:
// schema, port, reprobe flag, source hash, /24 or /48 host prefix and host
// name. Weights start at zero (p=0.5) and are updated with online SGD after
// every check outcome, so the model adapts to the live pool without a training
// step. Promotion criterion is documented in docs/ARCHITECTURE.md: Brier must
// clearly beat the online prevalence baseline on an unseen dataset slice, with
// exploration retained.
type shadowScorer struct {
	mu   sync.Mutex
	w    []float64
	bias float64
}

const (
	shadowBuckets = 1 << 16
	// Tuned offline on an early checker dataset with a chronological split:
	// lr 0.3 with light L2 reached Brier ~8.5 milli vs ~23.4 prevalence. That
	// slice was dominated by re-checks of hosts already seen in training, so
	// the gain mostly reflects host-token memorization, not generalization to
	// new hosts. Promotion must be evaluated separately on first-seen
	// candidates and on reprobes. Weights are in-memory only and reset to zero
	// at every restart (no persistence).
	shadowLR = 0.3
	shadowL2 = 1e-6
)

func newShadowScorer() *shadowScorer {
	return &shadowScorer{w: make([]float64, shadowBuckets)}
}

// shadowTokens builds the hashed feature tokens for one candidate.
func shadowTokens(cand Candidate) []string {
	schema := strings.ToLower(cand.Schema)
	rep := "0"
	if cand.reprobe {
		rep = "1"
	}
	src := "none"
	if cand.Source != "" {
		src = sourceHash(cand.Source)
	}
	pref := hostPrefix(cand.Host)
	if pref == "" {
		pref = "none"
	}
	tokens := []string{
		"s:" + schema,
		"port:" + strconv.Itoa(cand.Port),
		"rep:" + rep,
		"src:" + src,
		"pref:" + pref,
	}
	if host := strings.ToLower(strings.TrimSpace(cand.Host)); host != "" {
		tokens = append(tokens, "host:"+host)
	}
	return tokens
}

func shadowHash(token string) uint64 {
	const (
		offset = uint64(1469598103934665603)
		prime  = uint64(1099511628211)
	)
	h := offset
	for i := 0; i < len(token); i++ {
		h ^= uint64(token[i])
		h *= prime
	}
	return h
}

func shadowSigmoid(z float64) float64 {
	if z > 30 {
		z = 30
	}
	if z < -30 {
		z = -30
	}
	return 1 / (1 + math.Exp(-z))
}

// Predict returns the predicted probability that cand validates, in (0,1).
func (s *shadowScorer) Predict(cand Candidate) float64 {
	if s == nil {
		return 0.5
	}
	idxs := make([]int, 0, 6)
	for _, tok := range shadowTokens(cand) {
		idxs = append(idxs, int(shadowHash(tok)%shadowBuckets))
	}
	s.mu.Lock()
	z := s.bias
	for _, i := range idxs {
		z += s.w[i]
	}
	s.mu.Unlock()
	p := shadowSigmoid(z)
	return math.Round(p*1e6) / 1e6
}

// Observe folds one real check outcome into the online model. p is the
// prediction returned by Predict for this same check before the outcome.
func (s *shadowScorer) Observe(cand Candidate, ok bool, p float64) {
	if s == nil {
		return
	}
	y := 0.0
	if ok {
		y = 1.0
	}
	g := (y - p) * shadowLR
	s.mu.Lock()
	defer s.mu.Unlock()
	s.bias += g
	for _, tok := range shadowTokens(cand) {
		i := int(shadowHash(tok) % shadowBuckets)
		s.w[i] += g - shadowL2*s.w[i]
	}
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

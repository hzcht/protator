package proxy

import (
	"crypto/sha256"
	"encoding/hex"
)

// bodyHashFromSum is the content fingerprint stored on SiteStat. ETag and
// Last-Modified cover servers that support conditional GET; the hash catches
// the rest (and tells us when a 200 body actually changed despite validators).
func bodyHashFromSum(sum [sha256.Size]byte) string {
	return hex.EncodeToString(sum[:])
}

// bodyHashBytes fingerprints a fetched body before extraction so an unchanged
// page can be skipped without paying for a parse of the same bytes.
func bodyHashBytes(body []byte) string {
	return bodyHashFromSum(sha256.Sum256(body))
}

// candidateSetHash fingerprints the extracted socket set order-independently.
// A page that only changes timestamps, ads or ordering produces the same hash,
// so the collector can skip re-emitting the same proxies to the checker. The
// identity hash includes credentials and per-protocol options (Candidate.key),
// because a rotation of a UUID/password on the same host:port is a different
// candidate the checker must see.
func candidateSetHash(cands []Candidate) uint64 {
	var sum uint64
	for i := range cands {
		sum += candidateKeyHash(cands[i])
	}
	return sum ^ (uint64(len(cands)) * 0x9e3779b97f4a7c15)
}

func candidateKeyHash(c Candidate) uint64 {
	return hashStr(c.Schema + "\x00" + c.Prefer + "\x00" + c.key())
}

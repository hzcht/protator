package app

import (
	"net/http/httptest"
	"testing"
)

func TestTokenFromRequest(t *testing.T) {
	cases := []struct {
		name, header, query, want string
	}{
		{"bearer", "Bearer tok", "", "tok"},
		{"query token", "", "tok", "tok"},
		{"bearer wins over query", "Bearer a", "b", "a"},
		{"empty bearer falls back to query", "Bearer ", "b", "b"},
		{"other scheme ignored", "Basic x", "", ""},
		{"nothing", "", "", ""},
	}
	for _, tc := range cases {
		req := httptest.NewRequest("GET", "/api/metrics", nil)
		if tc.header != "" {
			req.Header.Set("Authorization", tc.header)
		}
		if tc.query != "" {
			req.URL.RawQuery = "token=" + tc.query
		}
		if got := tokenFromRequest(req); got != tc.want {
			t.Errorf("%s: tokenFromRequest = %q, want %q", tc.name, got, tc.want)
		}
	}
}

func TestTokenMatches(t *testing.T) {
	if !tokenMatches("s3cret", "s3cret") {
		t.Error("equal tokens did not match")
	}
	for _, bad := range []string{"", "s3cre", "s3cret ", "S3cret", "x3cret"} {
		if tokenMatches(bad, "s3cret") {
			t.Errorf("tokenMatches(%q, %q) = true", bad, "s3cret")
		}
	}
}

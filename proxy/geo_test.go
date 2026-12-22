package proxy

import (
	"context"
	"errors"
	"testing"
	"time"
)

// The serve_countries allowlist filters serving picks to matching GeoIP exit
// countries; entries without a country are skipped while the list is active,
// and an empty policy leaves picks unrestricted.
func TestBucketServeCountriesFilter(t *testing.T) {
	b := NewBucket(100)
	mk := func(host string, port int, country string) *Proxy {
		p := &Proxy{Schema: "http", Host: host, Port: port, meta: &ProxyMeta{}}
		p.keyCache = p.URL()
		if country != "" {
			p.SetGeoIP(country, "")
		}
		p.MarkAlive(time.Millisecond)
		return p
	}
	de := mk("10.0.0.1", 8080, "DE")
	nl := mk("10.0.0.2", 8080, "NL")
	none := mk("10.0.0.4", 8080, "") // no country: skipped while the allowlist is set
	for _, p := range []*Proxy{de, nl, none} {
		if !b.Add(p) {
			t.Fatal("add failed")
		}
	}

	b.SetAllowedCountries([]string{" nl "})
	ctx := context.Background()
	for i := 0; i < 20; i++ {
		p, err := b.PickHealthy(ctx, 64, nil)
		if err != nil {
			t.Fatalf("pick %d: %v", i, err)
		}
		if p != nl {
			t.Fatalf("picked %q (%s), want NL", p.GetCountry(), p.Host)
		}
	}

	b.SetAllowedCountries([]string{"ZZ"})
	if _, err := b.PickHealthy(ctx, 16, nil); !errors.Is(err, ErrNoAllowedProxy) {
		t.Fatalf("PickHealthy err = %v, want ErrNoAllowedProxy", err)
	}

	b.SetAllowedCountries(nil)
	if _, err := b.PickHealthy(ctx, 16, nil); err != nil {
		t.Fatalf("cleared allowlist: %v", err)
	}
}

func TestConfigServeCountriesNormalized(t *testing.T) {
	c := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	c.Server.ServeCountries = []string{" nl ", "", "De"}
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if len(c.Server.ServeCountries) != 2 || c.Server.ServeCountries[0] != "NL" || c.Server.ServeCountries[1] != "DE" {
		t.Fatalf("ServeCountries = %v, want [NL DE]", c.Server.ServeCountries)
	}
}

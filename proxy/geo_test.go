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

func TestBucketServeASNsFilter(t *testing.T) {
	b := NewBucket(100)
	mk := func(host string, port int, country, asn string) *Proxy {
		p := &Proxy{Schema: "http", Host: host, Port: port, meta: &ProxyMeta{}}
		p.keyCache = p.URL()
		if country != "" || asn != "" {
			p.SetGeoIP(country, asn)
		}
		p.MarkAlive(time.Millisecond)
		return p
	}
	hetzner := mk("10.0.0.1", 8080, "DE", "AS24940 Hetzner Online GmbH")
	digital := mk("10.0.0.2", 8080, "NL", "AS14061 DigitalOcean, LLC")
	noASN := mk("10.0.0.3", 8080, "DE", "")
	for _, p := range []*Proxy{hetzner, digital, noASN} {
		if !b.Add(p) {
			t.Fatal("add failed")
		}
	}
	ctx := context.Background()
	b.SetAllowedASNs([]string{" 24940 "})
	for i := 0; i < 20; i++ {
		p, err := b.PickHealthy(ctx, 64, nil)
		if err != nil || p != hetzner {
			t.Fatalf("pick %d = %v, %v; want hetzner", i, p, err)
		}
	}
	// Combined with a country filter: both must match.
	b.SetAllowedCountries([]string{"NL"})
	if _, err := b.PickHealthy(ctx, 16, nil); !errors.Is(err, ErrNoAllowedProxy) {
		t.Fatalf("country+ASN mismatch err = %v, want ErrNoAllowedProxy", err)
	}
	b.SetAllowedCountries(nil)
	b.SetAllowedASNs([]string{"AS99999"})
	if _, err := b.PickHealthy(ctx, 16, nil); !errors.Is(err, ErrNoAllowedProxy) {
		t.Fatalf("unknown ASN err = %v, want ErrNoAllowedProxy", err)
	}
	b.SetAllowedASNs(nil)
	if _, err := b.PickHealthy(ctx, 16, nil); err != nil {
		t.Fatalf("clear ASN allowlist: %v", err)
	}
}

func TestConfigServeASNsNormalized(t *testing.T) {
	c := Config{Checker: CheckerConfig{SelfIPURLs: []string{"http://self.ip"}}}
	c.Server.ServeASNs = []string{" as24940 ", "14061", "bogus", ""}
	if err := c.fillDefaults(); err != nil {
		t.Fatalf("fillDefaults: %v", err)
	}
	if len(c.Server.ServeASNs) != 2 || c.Server.ServeASNs[0] != "AS24940" || c.Server.ServeASNs[1] != "AS14061" {
		t.Fatalf("ServeASNs = %v, want [AS24940 AS14061]", c.Server.ServeASNs)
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

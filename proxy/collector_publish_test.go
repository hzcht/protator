package proxy

import "testing"

func TestPublishIntakeAdmits(t *testing.T) {
	cfg := &Config{}
	cfg.Collector.PublishIntakePercent = 10
	c := &Collector{cfg: cfg}
	anon := Candidate{Host: "1.2.3.4", Port: 8080, Schema: "http"}
	admits := 0
	for i := 0; i < 100; i++ {
		if c.publishIntakeAdmits("https://public.example/list.txt", anon) {
			admits++
		}
	}
	if admits != 10 {
		t.Fatalf("admits = %d, want 10 of 100", admits)
	}
	for _, site := range []string{"private://paid.txt", "static://local.txt", ""} {
		if c.publishIntakeAdmits(site, anon) {
			t.Fatalf("site %q must not enter the publication feed", site)
		}
	}
	cred := Candidate{Host: "1.2.3.4", Port: 8080, Schema: "http", ProxyAuth: "u:p"}
	if c.publishIntakeAdmits("https://public.example/list.txt", cred) {
		t.Fatal("credentialed candidate must not bypass the SLO latch")
	}
	enc := Candidate{Host: "1.2.3.4", Port: 443, Schema: "vless", VLESSUUID: "x"}
	if c.publishIntakeAdmits("https://public.example/list.txt", enc) {
		t.Fatal("encrypted candidate is not part of the publication feed check")
	}
}

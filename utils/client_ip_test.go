package utils

import (
	"net/http"
	"testing"
)

func TestClientIPResolve(t *testing.T) {
	const proxy, visitor, edge = "192.168.69.101", "203.0.113.7", "104.16.0.1"
	both := http.Header{}
	both.Set("X-Forwarded-For", visitor+", "+edge)
	both.Set("CF-Connecting-IP", visitor)
	spoofed := http.Header{}
	spoofed.Set("X-Forwarded-For", "10.9.9.9, "+visitor)

	cases := []struct {
		name, trust, header, peer string
		h                         http.Header
		want                      string
	}{
		{"nothing trusted ignores headers", "", "", proxy, both, proxy},
		{"untrusted peer cannot spoof", proxy, "CF-Connecting-IP", "198.51.100.4", both, "198.51.100.4"},
		{"forwarded-for stops at the edge", proxy, "", proxy, both, edge},
		{"cloudflare header gives the visitor", proxy, "CF-Connecting-IP", proxy, both, visitor},
		{"leftmost entry is not believed", proxy, "", proxy, spoofed, visitor},
		{"no headers falls back to the proxy", proxy, "", proxy, http.Header{}, proxy},
		{"cidr", "192.168.69.0/24", "", proxy, spoofed, visitor},
	}
	for _, c := range cases {
		r := &ClientIPResolver{}
		if err := r.Configure(c.trust, c.header); err != nil {
			t.Fatalf("%s: %v", c.name, err)
		}
		if got := r.Resolve(c.peer, c.h); got != c.want {
			t.Errorf("%s: got %s, want %s", c.name, got, c.want)
		}
	}
}

func TestClientIPConfigureRejects(t *testing.T) {
	for _, c := range [][2]string{{"nonsense", ""}, {"0.0.0.0/0", ""}, {"::/0", ""}, {"10.0.0.1", "X-Evil"}} {
		if err := (&ClientIPResolver{}).Configure(c[0], c[1]); err == nil {
			t.Errorf("Configure(%q, %q) should fail", c[0], c[1])
		}
	}
}

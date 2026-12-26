package sandbox

import (
	"context"
	"errors"
	"net/netip"
	"testing"
)

// CNC 418: the hard-coded lab allowlist must refuse any destination outside the
// compiled-in lab set when lockdown is on, EVEN when task scope explicitly
// allows it (a public domain, a public CIDR, or 0.0.0.0/0), and must allow lab
// targets. With lockdown off, the upstream behaviour is unchanged.
func TestLabLockdownClampsScope(t *testing.T) {
	// Resolver is a stub; nothing is dialled.
	stub := func(addrs ...string) func(context.Context, string) ([]netip.Addr, error) {
		return func(context.Context, string) ([]netip.Addr, error) {
			out := make([]netip.Addr, len(addrs))
			for i, a := range addrs {
				out[i] = netip.MustParseAddr(a)
			}
			return out, nil
		}
	}

	type tc struct {
		name    string
		domains []string
		cidrs   []string
		host    string
		res     func(context.Context, string) ([]netip.Addr, error)
		allow   bool // expected under lockdown ON
	}
	cases := []tc{
		{"public domain in scope", []string{"example.com"}, nil, "example.com", stub("93.184.216.34"), false},
		{"public CIDR in scope", nil, []string{"93.184.216.0/24"}, "93.184.216.34", nil, false},
		{"whole internet in scope", nil, []string{"0.0.0.0/0"}, "8.8.8.8", nil, false},
		{"public literal, 0.0.0.0/0", nil, []string{"0.0.0.0/0"}, "1.1.1.1", nil, false},
		{"lab literal in scope", nil, []string{"172.27.0.0/16"}, "172.27.0.3", nil, true},
		{"other lab host in scope", nil, []string{"172.27.0.0/16"}, "172.27.9.9", nil, true},
		{"lab domain resolves to lab ip", []string{"store.lab"}, []string{"172.27.0.0/16"}, "store.lab", stub("172.27.0.3"), true},
		{"lab domain resolves to public ip", []string{"evil.lab"}, []string{"172.27.0.0/16"}, "evil.lab", stub("93.184.216.34"), false},
	}

	SetLabLockdown(true)
	defer SetLabLockdown(false)
	for _, c := range cases {
		p, err := NewEgressPolicy("labtest", c.domains, c.cidrs, nil)
		if err != nil {
			t.Fatalf("%s: NewEgressPolicy: %v", c.name, err)
		}
		if c.res != nil {
			p.Resolver = c.res
		}
		_, err = p.ResolveAndCheck(context.Background(), c.host)
		got := err == nil
		if got != c.allow {
			t.Errorf("lockdown ON %q: allowed=%v want %v (err=%v)", c.name, got, c.allow, err)
		}
		if !c.allow && c.allow == false && err != nil && c.host == "8.8.8.8" && !errors.Is(err, errLabLockdown) {
			t.Errorf("%q: expected errLabLockdown, got %v", c.name, err)
		}
	}

	// Lockdown OFF restores upstream behaviour: a public target in scope is allowed.
	SetLabLockdown(false)
	p, err := NewEgressPolicy("labtest", []string{"example.com"}, nil, nil)
	if err != nil {
		t.Fatalf("NewEgressPolicy: %v", err)
	}
	p.Resolver = stub("93.184.216.34")
	if _, err := p.ResolveAndCheck(context.Background(), "example.com"); err != nil {
		t.Errorf("lockdown OFF: public domain in scope should be allowed, got %v", err)
	}
}

func TestLabAllows(t *testing.T) {
	in := []string{"127.0.0.1", "127.9.9.9", "::1", "172.27.0.3", "172.27.255.255"}
	out := []string{"93.184.216.34", "8.8.8.8", "172.28.0.1", "10.0.0.1", "169.254.169.254", "192.168.1.1"}
	for _, a := range in {
		if !labAllows(netip.MustParseAddr(a)) {
			t.Errorf("labAllows(%s) = false, want true", a)
		}
	}
	for _, a := range out {
		if labAllows(netip.MustParseAddr(a)) {
			t.Errorf("labAllows(%s) = true, want false", a)
		}
	}
}

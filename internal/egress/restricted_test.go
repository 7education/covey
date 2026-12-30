package egress

import (
	"covey/internal/netguard"
	"errors"
	"testing"
)

func TestRestrictedDestinations(t *testing.T) {
	for _, bad := range []string{"", "10.96.0.1", "127.0.0.1", "::ffff:10.0.0.1", "fc00::1", "not-an-ip", "169.254.169.254",
		"100.64.0.0", "100.127.255.255", "::ffff:100.64.0.1", "64:ff9b::1", "64:ff9b::a00:1"} {
		if _, err := NewRestricted(nil, nil, bad); err == nil {
			t.Errorf("accepted %q", bad)
		}
	}
	p, err := NewRestricted(nil, nil, "192.0.2.1,2001:db8::1")
	if err != nil {
		t.Fatal(err)
	}
	if p.transport == upstreamTransport || p.dialer == upstreamDialer {
		t.Fatal("shared transport")
	}
	for _, addr := range []string{"192.0.2.1:443", "[2001:db8::1]:80"} {
		if err := p.dialer.Control("tcp", addr, nil); err != nil {
			t.Fatal(err)
		}
	}
	for _, addr := range []string{"192.0.2.1:6443", "192.0.2.2:443", "10.96.0.1:443", "[::1]:80"} {
		if !errors.Is(p.dialer.Control("tcp", addr, nil), netguard.ErrRefused) {
			t.Fatalf("allowed %s", addr)
		}
	}
}

func TestGatewayOnly(t *testing.T) {
	for _, bad := range []string{"", "127.0.0.1", "*.example.org", "example.org:443", "localhost", "control..org", "a/b.org"} {
		if _, err := NewGatewayRestricted(nil, nil, "", bad); err == nil {
			t.Fatalf("accepted %q", bad)
		}
	}
	if _, err := NewGatewayRestricted(nil, nil, "10.96.0.1", "control.example.org"); err == nil {
		t.Fatal("accepted private pin")
	}
	p, err := NewGatewayRestricted(nil, nil, "", "control.example.org")
	if err != nil {
		t.Fatal(err)
	}
	allow := NewAllowlist([]string{MatchAll})
	for _, addr := range []string{"control.example.org:6443", "control.example.org:80", "control.example.org:8443", "other.example.org:443", "127.0.0.1:8443", "control.example.org.evil:443"} {
		d, dst := p.connectTarget(allow, addr)
		if d != p.dialer || dst != addr {
			t.Errorf("unexpected forwarding %q", addr)
		}
	}
	d, dst := p.connectTarget(allow, "CONTROL.example.org:443")
	if d == p.dialer || dst != "127.0.0.1:8443" {
		t.Fatal("wrong gateway")
	}
	for _, addr := range []string{"192.0.2.10:443", "127.0.0.1:8443", "10.96.0.1:443"} {
		if !errors.Is(p.dialer.Control("tcp", addr, nil), netguard.ErrRefused) {
			t.Fatalf("unrestricted public transport %s", addr)
		}
	}
}

func TestConnectTargetPublicOnly(t *testing.T) {
	const host = "control.example.org:443"
	public := NewAllowlist([]string{MatchAll, PublicOnly})
	if d, target := New(nil, nil).connectTarget(public, host); d != publicDialer || target != host {
		t.Fatal("ordinary public-only CONNECT must use the public dialer")
	}
	p, err := NewGatewayRestricted(nil, nil, "", "control.example.org")
	if err != nil {
		t.Fatal(err)
	}
	if d, target := p.connectTarget(public, host); d != p.dialer || target != host {
		t.Fatal("public-only CONNECT without an operator default must stay restricted")
	}
	public.base = NewAllowlist([]string{"control.example.org"})
	if d, target := p.connectTarget(public, host); d == p.dialer || target != "127.0.0.1:8443" {
		t.Fatal("operator-approved control host must use the gateway")
	}
	if d, target := p.connectTarget(public, "other.example.org:443"); d != p.dialer || target != "other.example.org:443" {
		t.Fatal("other CONNECT destinations must still use the pinned dialer")
	}
}

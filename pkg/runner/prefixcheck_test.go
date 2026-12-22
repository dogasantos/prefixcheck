package prefixcheck

import (
	"net/netip"
	"reflect"
	"sort"
	"testing"
)

func TestClassify(t *testing.T) {
	tests := []struct {
		name string
		in   string
		want string
	}{
		{"loopback v4", "127.0.0.1", "loopback"},
		{"private 10", "10.0.0.0", "private"},
		{"private 192.168", "192.168.2.2", "private"},
		{"public v4", "8.8.8.8", "public"},
		{"invalid", "not-an-ip", "invalid"},
		{"private v6 ula", "fd00::1", "private"},
		{"public v6", "2606:4700:4700::1111", "public"},
		{"multicast v4", "224.0.0.1", "reserved"},
		{"link-local v4", "169.254.1.1", "reserved"},
		{"unspecified v4", "0.0.0.0", "reserved"},
		{"documentation v4", "192.0.2.1", "reserved"},
		{"documentation v6", "2001:db8::1", "reserved"},
		{"loopback v6", "::1", "loopback"},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			if got := Classify(tc.in); got != tc.want {
				t.Fatalf("Classify(%q) = %q, want %q", tc.in, got, tc.want)
			}
		})
	}
}

func TestMembership(t *testing.T) {
	tests := []struct {
		name   string
		prefix string
		addr   string
		want   bool
	}{
		{"in /16", "192.168.0.0/16", "192.168.2.2", true},
		{"not in /8", "10.0.0.0/8", "192.168.2.2", false},
		{"v6 in /32", "2606:4700::/32", "2606:4700:4700::1111", true},
		{"v6 not in", "2606:4700::/32", "2001:4860:4860::8888", false},
		{"family mismatch", "10.0.0.0/8", "::1", false},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			p := netip.MustParsePrefix(tc.prefix)
			a := netip.MustParseAddr(tc.addr)
			if got := p.Contains(a); got != tc.want {
				t.Fatalf("%s.Contains(%s) = %v, want %v", tc.prefix, tc.addr, got, tc.want)
			}
		})
	}
}

func TestParseDedup(t *testing.T) {
	prefixes, skipped := ParsePrefixes([]string{
		"192.168.0.0/16",
		" 192.168.0.0/16 ",
		"",
		"garbage",
		"10.0.0.0/8",
	})
	if skipped != 1 {
		t.Fatalf("skipped prefixes = %d, want 1", skipped)
	}
	if len(prefixes) != 2 {
		t.Fatalf("parsed prefixes = %d, want 2", len(prefixes))
	}

	addrs, skipped := ParseAddrs([]string{
		"192.168.2.2",
		"192.168.2.2",
		"",
		"nope",
		"8.8.8.8",
	})
	if skipped != 1 {
		t.Fatalf("skipped addrs = %d, want 1", skipped)
	}
	if len(addrs) != 2 {
		t.Fatalf("parsed addrs = %d, want 2", len(addrs))
	}
}

func TestMatchModes(t *testing.T) {
	prefixes, _ := ParsePrefixes([]string{"192.168.0.0/16", "10.0.0.0/8"})
	addrs, _ := ParseAddrs([]string{"192.168.2.2", "192.168.70.33", "8.8.8.8"})

	tests := []struct {
		mode string
		want []string
	}{
		{ModeIP, []string{"192.168.2.2", "192.168.70.33"}},
		{ModeCIDR, []string{"192.168.0.0/16"}},
		{ModeBoth, []string{"192.168.2.2,192.168.0.0/16", "192.168.70.33,192.168.0.0/16"}},
	}
	for _, tc := range tests {
		t.Run(tc.mode, func(t *testing.T) {
			got := Match(prefixes, addrs, tc.mode)
			sort.Strings(got)
			want := append([]string(nil), tc.want...)
			sort.Strings(want)
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("Match mode %s = %v, want %v", tc.mode, got, want)
			}
		})
	}
}

func TestMatchIPv6(t *testing.T) {
	prefixes, _ := ParsePrefixes([]string{"2606:4700::/32"})
	addrs, _ := ParseAddrs([]string{"2606:4700:4700::1111", "2001:4860:4860::8888"})
	got := Match(prefixes, addrs, ModeIP)
	want := []string{"2606:4700:4700::1111"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Match IPv6 = %v, want %v", got, want)
	}
}

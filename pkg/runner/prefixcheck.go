// Package prefixcheck matches IP addresses against CIDR prefixes and
// classifies single addresses. It relies only on the standard library
// (net/netip) and supports both IPv4 and IPv6.
package prefixcheck

import (
	"net/netip"
	"strings"
)

// Mode selects how Match reports results.
const (
	ModeIP   = "ip"   // print each matching IP once
	ModeCIDR = "cidr" // print each prefix that matched at least one IP once
	ModeBoth = "both" // print each unique "ip,prefix" pair
)

// documentationPrefixes holds ranges reserved for documentation. They are not
// covered by a dedicated netip helper, so Classify checks them explicitly.
var documentationPrefixes = []netip.Prefix{
	netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737 TEST-NET-1
	netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737 TEST-NET-2
	netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737 TEST-NET-3
	netip.MustParsePrefix("2001:db8::/32"),   // RFC 3849 documentation
}

// Classify returns a label for a single address string. Possible labels are
// "loopback", "private", "reserved", "public" and "invalid". The mapping is
// deterministic and evaluated in order of specificity.
func Classify(s string) string {
	addr, err := netip.ParseAddr(strings.TrimSpace(s))
	if err != nil {
		return "invalid"
	}
	addr = addr.Unmap()

	switch {
	case addr.IsLoopback():
		return "loopback"
	case addr.IsPrivate():
		return "private"
	case addr.IsMulticast(),
		addr.IsUnspecified(),
		addr.IsLinkLocalUnicast(),
		addr.IsLinkLocalMulticast(),
		isDocumentation(addr):
		return "reserved"
	case addr.IsGlobalUnicast():
		return "public"
	default:
		return "reserved"
	}
}

func isDocumentation(addr netip.Addr) bool {
	for _, p := range documentationPrefixes {
		if p.Contains(addr) {
			return true
		}
	}
	return false
}

// ParsePrefixes parses one CIDR prefix per line. Blank lines and surrounding
// whitespace are ignored. Unparseable lines are skipped and counted in
// skipped. Each distinct prefix is returned once, in first-seen order.
func ParsePrefixes(lines []string) (prefixes []netip.Prefix, skipped int) {
	seen := make(map[netip.Prefix]struct{})
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		p, err := netip.ParsePrefix(line)
		if err != nil {
			skipped++
			continue
		}
		p = p.Masked()
		if _, ok := seen[p]; ok {
			continue
		}
		seen[p] = struct{}{}
		prefixes = append(prefixes, p)
	}
	return prefixes, skipped
}

// ParseAddrs parses one IP address per line. Blank lines and surrounding
// whitespace are ignored. Unparseable lines are skipped and counted in
// skipped. Each distinct address is returned once, in first-seen order.
func ParseAddrs(lines []string) (addrs []netip.Addr, skipped int) {
	seen := make(map[netip.Addr]struct{})
	for _, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		a, err := netip.ParseAddr(line)
		if err != nil {
			skipped++
			continue
		}
		a = a.Unmap()
		if _, ok := seen[a]; ok {
			continue
		}
		seen[a] = struct{}{}
		addrs = append(addrs, a)
	}
	return addrs, skipped
}

// Match reports membership of addrs within prefixes according to mode. Output
// lines are deduplicated and returned in a deterministic first-seen order.
// Membership is decided solely by Prefix.Contains, which also handles the
// IPv4/IPv6 family boundary. Prefixes and addresses are parsed once by the
// caller; Match performs no reparsing.
func Match(prefixes []netip.Prefix, addrs []netip.Addr, mode string) []string {
	var out []string
	seen := make(map[string]struct{})
	add := func(line string) {
		if _, ok := seen[line]; ok {
			return
		}
		seen[line] = struct{}{}
		out = append(out, line)
	}

	switch mode {
	case ModeCIDR:
		for _, p := range prefixes {
			for _, a := range addrs {
				if p.Contains(a) {
					add(p.String())
					break
				}
			}
		}
	case ModeBoth:
		for _, p := range prefixes {
			for _, a := range addrs {
				if p.Contains(a) {
					add(a.String() + "," + p.String())
				}
			}
		}
	default: // ModeIP
		for _, a := range addrs {
			for _, p := range prefixes {
				if p.Contains(a) {
					add(a.String())
					break
				}
			}
		}
	}
	return out
}

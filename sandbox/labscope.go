package sandbox

// CNC 418 capstone addition (team-owned). A hard-coded target allowlist that
// satisfies the course's Mandatory Sandboxing rule: "Your HTTP/proxy transport
// layer must implement a hard-coded Target Allowlist (restricted to localhost,
// 127.0.0.1, or designated lab subnets)."
//
// The allowed set below is a COMPILED-IN CONSTANT: it cannot be widened by any
// runtime setting, task scope, UI action or environment variable. The only
// knob is ARTEX_LAB_LOCKDOWN, which turns the clamp on or off; when on, every
// egress decision in policy.go is additionally intersected with this set, so an
// operator can never approve a university or public-internet target. Lockdown
// is off by default (so the upstream ARTEX test suite, which exercises public
// addresses, is unaffected) and is switched ON in the capstone's compose files.
//
// This narrows egress only; it never widens it. The existing hard-deny
// (never-list, management networks, default-denied private ranges) still apply
// on top, so e.g. loopback stays reachable only where the base policy already
// allows it.

import (
	"net/netip"
	"os"
	"strings"
	"sync/atomic"
)

// EnvLabLockdown enables the hard-coded lab allowlist clamp.
const EnvLabLockdown = "ARTEX_LAB_LOCKDOWN"

// labAllowedPrefixes is the hard-coded allowlist: loopback and the designated
// isolated Docker lab subnet (purpleledger-target, 172.27.0.0/16). It is not
// read from configuration anywhere.
var labAllowedPrefixes = []netip.Prefix{
	netip.MustParsePrefix("127.0.0.0/8"),      // IPv4 loopback / localhost
	netip.MustParsePrefix("::1/128"),          // IPv6 loopback
	netip.MustParsePrefix("172.27.0.0/16"),    // designated lab subnet (purpleledger-target)
}

// labLockdown holds the current state. Default is read from the environment at
// package load; SetLabLockdown overrides it (used by tests).
var labLockdown atomic.Bool

func init() {
	labLockdown.Store(envTruthy(os.Getenv(EnvLabLockdown)))
}

// envTruthy reports whether an environment value means "on": 1/true/on/yes.
func envTruthy(v string) bool {
	switch strings.ToLower(strings.TrimSpace(v)) {
	case "1", "true", "on", "yes":
		return true
	default:
		return false
	}
}

// LabLockdownEnabled reports whether the hard-coded lab allowlist clamp is active.
func LabLockdownEnabled() bool { return labLockdown.Load() }

// SetLabLockdown turns the clamp on or off. Intended for tests and for an
// explicit startup decision; production enables it via ARTEX_LAB_LOCKDOWN.
func SetLabLockdown(on bool) { labLockdown.Store(on) }

// LabAllowedPrefixes returns a copy of the hard-coded allowlist, for logging.
func LabAllowedPrefixes() []netip.Prefix {
	out := make([]netip.Prefix, len(labAllowedPrefixes))
	copy(out, labAllowedPrefixes)
	return out
}

// labAllows reports whether addr is inside the hard-coded lab allowlist. A
// NAT64-embedded IPv4 address is also decoded and checked against the IPv4
// prefixes, mirroring deniedAddr, so a 64:ff9b::<lab-v4> form is judged by the
// lab host it carries.
func labAllows(addr netip.Addr) bool {
	addr = addr.Unmap().WithZone("")
	for _, pfx := range labAllowedPrefixes {
		if pfx.Contains(addr) {
			return true
		}
	}
	if nat64WKP.Contains(addr) {
		b := addr.As16()
		v4 := netip.AddrFrom4([4]byte(b[12:]))
		for _, pfx := range labAllowedPrefixes {
			if pfx.Addr().Is4() && pfx.Contains(v4) {
				return true
			}
		}
	}
	return false
}

// labBlocks reports whether lockdown is on AND addr is outside the lab
// allowlist: the single predicate policy.go uses to refuse an address.
func labBlocks(addr netip.Addr) bool {
	return LabLockdownEnabled() && !labAllows(addr)
}

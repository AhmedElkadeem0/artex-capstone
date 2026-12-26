package db

import (
	"context"
	"net"
	"net/netip"
	"strings"
)

func isDisallowedInitialGoalHost(host string) bool {
	h := DomainKey(host)
	return h == "" ||
		h == "localhost" ||
		strings.HasSuffix(h, ".localhost") ||
		h == "localdomain" ||
		strings.HasSuffix(h, ".localdomain")
}

// SeedInitialGoalOperatorScope records a single exact-host operator scope row
// inferred from the primary target of an operator-submitted task Goal.
//
// Guardrails enforced atomically before any write:
//   - Only exact-host kinds are accepted: "ip" (strictly /32 or /128, never a
//     CIDR range) or "subdomain" (exact hostname, never widened to root_domain).
//   - No-op if the task already has any approved manual scope row (including
//     linked companies).
//   - Hard-deny prefixes (loopback, link-local, IMDS, management overlays,
//     NAT64 forms), loopback hostname aliases, and all enabled global and
//     task-level asset block rules (including URL rules against targetURL) are
//     checked before inserting.
//
// Callers must invoke this only from authenticated operator task creation,
// never from LLM-triggered paths such as spawn_task.
func (s *AssetStore) SeedInitialGoalOperatorScope(taskID int64, kind, value, targetURL, reason string) (bool, error) {
	if s == nil || taskID <= 0 {
		return false, nil
	}
	raw := strings.TrimSpace(value)
	if raw == "" {
		return false, nil
	}

	var (
		domain    string
		netStr    string
		insertVal string
		domains   []string
		ips       []string
	)
	switch kind {
	case "ip":
		if strings.Contains(raw, "/") {
			return false, nil
		}
		host := strings.Trim(stripHostPort(raw), "[]")
		netStr = ipToHostCIDR(host)
		if netStr == "" {
			return false, nil
		}
		pfx, err := netip.ParsePrefix(netStr)
		if err != nil {
			return false, nil
		}
		insertVal = pfx.Addr().Unmap().String()
		ips = []string{insertVal}
	case "subdomain":
		if strings.ContainsAny(raw, "* \t\r\n/\\@%") {
			return false, nil
		}
		domain = DomainKey(stripHostPort(raw))
		if isDisallowedInitialGoalHost(domain) || strings.ContainsAny(domain, ":%") || net.ParseIP(domain) != nil {
			return false, nil
		}
		insertVal = domain
		domains = []string{domain}
	default:
		return false, nil
	}

	run := func(scoped *AssetStore) (bool, error) {
		var hasManual bool
		if err := scoped.scopeQuerier().QueryRow(`SELECT EXISTS(
			SELECT 1 FROM task_scope
			WHERE task_id=$1 AND approved_by_operator AND source='manual' AND NOT COALESCE(expanded,false)
		)`, taskID).Scan(&hasManual); err != nil {
			return false, err
		}
		if hasManual {
			return false, nil
		}
		blockRules, err := loadTaskBlockRules(scoped.scopeQuerier(), taskID)
		if err != nil {
			return false, err
		}
		if !taskScopeAllowedForTurbo(blockRules, kind, domain, netStr, "", nil) {
			return false, nil
		}
		if u := strings.TrimSpace(targetURL); u != "" {
			if _, _, hit := MatchAssetInterceptRules(blockRules, domains, ips, []string{u}); hit {
				return false, nil
			}
		}
		if _, err := scoped.addScopeInternal(taskID, kind, insertVal, reason, "manual", true, false); err != nil {
			return false, err
		}
		return true, nil
	}

	if s.tx != nil {
		if err := lockTaskRowForScopeWrite(s.tx, taskID); err != nil {
			return false, err
		}
		if err := lockTaskScopeDecisions(context.Background(), s.tx, taskID); err != nil {
			return false, err
		}
		return run(s)
	}
	if s.db == nil {
		return false, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return false, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskRowForScopeWrite(tx, taskID); err != nil {
		return false, err
	}
	if err := lockTaskScopeDecisions(context.Background(), tx, taskID); err != nil {
		return false, err
	}
	seeded, err := run(&AssetStore{db: s.db, company: s.company, tx: tx})
	if err != nil || !seeded {
		return false, err
	}
	if err := tx.Commit(); err != nil {
		return false, err
	}
	return true, nil
}

// SeedLabLockdownScope grants approved "cidr" scope rows for the designated lab
// target subnets (e.g. 172.27.0.0/16) so that, under ARTEX_LAB_LOCKDOWN, an
// operator-created task can reach the private lab targets without a manual CIDR
// scope add. The baseline anti-SSRF egress guard blocks private/non-public IPs
// unless they are in task scope (sandbox/policy.go), and the lab lockdown clamp
// only narrows scope — it never grants it — so lab targets, which are private by
// design, would otherwise be denied at fingerprint time.
//
// Additive and idempotent: it upserts and, unlike SeedInitialGoalOperatorScope,
// does not no-op when the task already has manual scope — the lab subnet grant
// complements the goal's host/domain grant. Callers must pass only the
// designated lab target CIDRs (loopback/unspecified entries of the allowlist are
// the caller's to filter; the egress policy hard-denies them regardless).
func (s *AssetStore) SeedLabLockdownScope(taskID int64, cidrs []string, reason string) (int, error) {
	if s == nil || taskID <= 0 || len(cidrs) == 0 {
		return 0, nil
	}
	run := func(scoped *AssetStore) (int, error) {
		n := 0
		for _, c := range cidrs {
			c = strings.TrimSpace(c)
			if c == "" {
				continue
			}
			if _, err := scoped.addScopeInternal(taskID, "cidr", c, reason, "manual", true, false); err != nil {
				return n, err
			}
			n++
		}
		return n, nil
	}
	if s.tx != nil {
		if err := lockTaskRowForScopeWrite(s.tx, taskID); err != nil {
			return 0, err
		}
		if err := lockTaskScopeDecisions(context.Background(), s.tx, taskID); err != nil {
			return 0, err
		}
		return run(s)
	}
	if s.db == nil {
		return 0, nil
	}
	tx, err := s.db.Begin()
	if err != nil {
		return 0, err
	}
	defer tx.Rollback() //nolint:errcheck
	if err := lockTaskRowForScopeWrite(tx, taskID); err != nil {
		return 0, err
	}
	if err := lockTaskScopeDecisions(context.Background(), tx, taskID); err != nil {
		return 0, err
	}
	n, err := run(&AssetStore{db: s.db, company: s.company, tx: tx})
	if err != nil || n == 0 {
		return 0, err
	}
	if err := tx.Commit(); err != nil {
		return 0, err
	}
	return n, nil
}

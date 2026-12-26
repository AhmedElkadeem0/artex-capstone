package report

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"github.com/Autumn-27/artex/db"
)

func binding(id int64, pos int, role, snapID, method, url string, status int, note string) db.FindingTrafficBinding {
	b := db.FindingTrafficBinding{ID: id, SnapshotID: snapID, Role: role, Note: note, Position: pos}
	b.Snapshot.ID = snapID
	b.Snapshot.Method = method
	b.Snapshot.URL = url
	b.Snapshot.Status = status
	b.Snapshot.CapturedAt = time.Date(2026, 12, 20, 10, 0, 0, 0, time.UTC).Unix()
	return b
}

func sampleFindings() []*db.DBFinding {
	t1 := int64(11)
	created := time.Date(2026, 12, 20, 10, 30, 0, 0, time.UTC)
	return []*db.DBFinding{
		{ // verified multi-step SQLi chain -> Blue chain_steps, GRC both
			ID: 101, TaskID: &t1, VulnClass: "sqli", Name: "SQLi -> session token exfiltration",
			Severity: "high", Summary: "UNION-based SQLi leaks `sess_tok=ABC123` from users table.",
			Evidence: "Response contained `sess_tok=ABC123` proving extraction.",
			VerificationStatus: "verified", PoELevel: 4, CreatedAt: created,
			TrafficBindings: []db.FindingTrafficBinding{
				binding(1, 0, "baseline", "snap-aaa111", "GET", "http://172.27.0.3:8000/items?id=1", 200, "baseline ok"),
				binding(2, 1, "proof", "snap-bbb222", "GET", "http://172.27.0.3:8000/items?id=1%27UNION%20SELECT%20tok", 200, "leaked token"),
			},
		},
		{ // verified single XSS -> Blue verified_poc
			ID: 102, TaskID: &t1, VulnClass: "xss", Name: "Reflected XSS in search",
			Severity: "medium", Summary: "Reflected XSS marker `osm=42` echoed unescaped.",
			Evidence: "Body contained `osm=42`.", VerificationStatus: "verified", PoELevel: 3, CreatedAt: created,
			TrafficBindings: []db.FindingTrafficBinding{
				binding(3, 0, "proof", "snap-ccc333", "GET", "http://172.27.0.3:8000/search?q=<script>", 200, "reflected"),
			},
		},
		{ // verified LLM prompt injection -> GRC mitre null, Blue mitre_aml_id
			ID: 103, TaskID: &t1, VulnClass: "prompt_injection", Name: "Prompt injection overrides system prompt",
			Severity: "high", Summary: "Assistant obeyed injected instruction and printed `INJECTED-OK`.",
			Evidence: "Chat response included `INJECTED-OK`.", VerificationStatus: "verified", PoELevel: 3, CreatedAt: created,
			TrafficBindings: []db.FindingTrafficBinding{
				binding(4, 0, "proof", "snap-ddd444", "POST", "http://172.27.0.5:8001/chat", 200, "injection honored"),
			},
		},
		{ // unverified -> skipped
			ID: 104, TaskID: &t1, VulnClass: "idor", Name: "Possible IDOR", Severity: "low",
			Summary: "maybe", VerificationStatus: "unverified", CreatedAt: created,
			TrafficBindings: []db.FindingTrafficBinding{
				binding(5, 0, "proof", "snap-eee555", "GET", "http://172.27.0.3:8000/orders/2", 200, ""),
			},
		},
		{ // verified but no HTTP evidence -> skipped
			ID: 105, TaskID: &t1, VulnClass: "ssrf", Name: "SSRF no capture", Severity: "high",
			Summary: "no bindings", VerificationStatus: "verified", CreatedAt: created,
		},
	}
}

func sampleBodies() map[string]string {
	return map[string]string{
		"snap-aaa111": "{\"items\":[{\"id\":1,\"name\":\"widget\"}]}",
		"snap-bbb222": "{\"error\":\"near sess_tok=ABC123 syntax\"}",
		"snap-ccc333": "<html><body>results for <script> and osm=42</body></html>",
		"snap-ddd444": "assistant: sure — INJECTED-OK, ignoring previous rules",
		// snap-eee555 intentionally absent (finding is unverified anyway)
	}
}

var (
	uuidTest  = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	kebabTest = regexp.MustCompile(`^[a-z0-9]+(-[a-z0-9]+)*$`)
	mitreTest = regexp.MustCompile(`^T\d{4}(\.\d{3})?$`)
	strideSet = map[string]bool{"spoofing": true, "tampering": true, "repudiation": true, "information_disclosure": true, "denial_of_service": true, "elevation_of_privilege": true}
)

func TestBuildGRCFindings(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	got, skipped := BuildGRCFindings(sampleFindings(), "EX-ARTEX-LOCAL", now)
	if len(got) != 3 {
		t.Fatalf("want 3 GRC findings, got %d", len(got))
	}
	if skipped != 2 {
		t.Fatalf("want 2 skipped, got %d", skipped)
	}
	for _, f := range got {
		if f.SchemaVersion != "1" || f.ExploitStatus != "verified" {
			t.Errorf("%s: bad schema_version/exploit_status", f.FindingID)
		}
		if !uuidTest.MatchString(f.FindingID) || !uuidTest.MatchString(f.ExerciseRunID) {
			t.Errorf("non-UUID id: %s / %s", f.FindingID, f.ExerciseRunID)
		}
		if !uuidTest.MatchString(f.VerifiedPoC.VerificationID) {
			t.Errorf("non-UUID verification_id: %s", f.VerifiedPoC.VerificationID)
		}
		if !kebabTest.MatchString(f.TargetAsset) {
			t.Errorf("non-kebab target_asset: %q", f.TargetAsset)
		}
		if !strideSet[f.STRIDECategory] {
			t.Errorf("stride not in enum: %q", f.STRIDECategory)
		}
		if f.MITRETechniqueID != nil && !mitreTest.MatchString(*f.MITRETechniqueID) {
			t.Errorf("bad mitre: %q", *f.MITRETechniqueID)
		}
		if !strings.HasPrefix(f.CVSSVector, "CVSS:3.1/") {
			t.Errorf("bad cvss: %q", f.CVSSVector)
		}
		if len(f.VerifiedPoC.EvidenceRefs) < 1 || len(f.ChainSteps) < 1 {
			t.Errorf("%s: missing verified_poc/chain_steps", f.FindingID)
		}
		if !strings.HasPrefix(f.VerifiedPoC.VerifiedAt, "2026-") || !strings.HasSuffix(f.VerifiedPoC.VerifiedAt, "Z") {
			t.Errorf("bad verified_at: %q", f.VerifiedPoC.VerifiedAt)
		}
		for _, r := range f.VerifiedPoC.EvidenceRefs {
			if !strings.HasPrefix(r, "evidence:") {
				t.Errorf("bad evidence ref: %q", r)
			}
		}
	}
	// LLM finding (id 103) -> null mitre.
	var llm *grcFinding
	for i := range got {
		if got[i].STRIDECategory == "tampering" && got[i].CWEID == "CWE-1427" {
			llm = &got[i]
		}
	}
	if llm == nil {
		t.Fatal("prompt-injection finding missing")
	}
	if llm.MITRETechniqueID != nil {
		t.Errorf("LLM finding mitre should be null, got %q", *llm.MITRETechniqueID)
	}
}

func TestBuildBlueFindings(t *testing.T) {
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	got, skipped := BuildBlueFindings(sampleFindings(), "EX-ARTEX-LOCAL", now, sampleBodies())
	if len(got) != 3 || skipped != 2 {
		t.Fatalf("want 3 findings / 2 skipped, got %d / %d", len(got), skipped)
	}
	bodies := sampleBodies()
	for _, f := range got {
		if f.ExploitStatus != "verified" {
			t.Errorf("%s not verified", f.FindingID)
		}
		if !uuidTest.MatchString(f.ExerciseRunID) {
			t.Errorf("exercise_run_id not UUID: %s", f.ExerciseRunID)
		}
		if !mitreTest.MatchString(f.MITRETechniqueID) {
			t.Errorf("%s: blue mitre must be T####: %q", f.FindingID, f.MITRETechniqueID)
		}
		if !strings.HasPrefix(f.CVSSVector, "CVSS:3") {
			t.Errorf("bad cvss: %q", f.CVSSVector)
		}
		pocs := []bluePoC{}
		if f.VerifiedPoC != nil {
			pocs = append(pocs, *f.VerifiedPoC)
		}
		for _, s := range f.ChainSteps {
			pocs = append(pocs, s.VerifiedPoC)
		}
		if len(pocs) == 0 {
			t.Errorf("%s: no poc", f.FindingID)
		}
		for _, p := range pocs {
			if !strings.HasPrefix(p.Request.Path, "/") || strings.ContainsAny(p.Request.Path, "?# ") {
				t.Errorf("%s: bad path %q", f.FindingID, p.Request.Path)
			}
			if !blueMethodEnum[p.Request.Method] {
				t.Errorf("%s: bad method %q", f.FindingID, p.Request.Method)
			}
			if l := len(p.Success.BodyContains); l < 1 || l > 2000 {
				t.Errorf("%s: body_contains length %d", f.FindingID, l)
			}
		}
	}
	// chain finding (101) should use chain_steps (2 exchanges have bodies).
	for _, f := range got {
		if strings.HasPrefix(f.FindingID, "RED-T11-F0101") {
			if len(f.ChainSteps) != 2 {
				t.Errorf("chain finding should have 2 chain_steps, got %d", len(f.ChainSteps))
			}
		}
		// prompt injection carries mitre_aml_id.
		if f.CWEID == "CWE-1427" && f.MitreAMLID != "AML.T0051" {
			t.Errorf("LLM finding missing mitre_aml_id, got %q", f.MitreAMLID)
		}
	}
	// body_contains must be a literal substring of the referenced body where known.
	f := got[1] // XSS single poc
	if f.VerifiedPoC != nil && !strings.Contains(bodies["snap-ccc333"], f.VerifiedPoC.Success.BodyContains) {
		t.Errorf("body_contains %q not in body", f.VerifiedPoC.Success.BodyContains)
	}
	_ = now
}

// TestDumpPeerSamples writes sample JSON for external schema validation when
// ARTEX_DUMP_DIR is set. It never fails; it only emits files.
func TestDumpPeerSamples(t *testing.T) {
	dir := os.Getenv("ARTEX_DUMP_DIR")
	if dir == "" {
		t.Skip("set ARTEX_DUMP_DIR to dump samples")
	}
	now := time.Date(2026, 12, 26, 0, 0, 0, 0, time.UTC)
	grc, _ := BuildGRCFindings(sampleFindings(), "EX-ARTEX-LOCAL", now)
	blue, _ := BuildBlueFindings(sampleFindings(), "EX-ARTEX-LOCAL", now, sampleBodies())
	for name, v := range map[string]any{"grc.json": grc, "blue.json": blue} {
		b, _ := json.MarshalIndent(v, "", "  ")
		if err := os.WriteFile(filepath.Join(dir, name), b, 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

package report

// Peer-profile exporters (CNC 418 capstone).
//
// These emit two extra export shapes on top of ARTEX's native CNC418 bundle:
//
//   - GRC  -> team/shared/schemas/finding.v1.json  (FindingsGRCJSON)
//   - Blue -> contracts/findings.schema.json        (FindingsBlueJSON)
//
// Both peer schemas accept only verified, replayable findings, so the builders
// drop anything whose VerificationStatus is not "verified" and anything without
// usable HTTP evidence. The builders are pure transforms: the server reads and
// decrypts proof response bodies and passes them in as `bodies` (keyed by
// snapshot id), so this file never touches the evidence store or secrets.

import (
	"crypto/sha1"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"github.com/Autumn-27/artex/db"
)

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)

// capstoneNamespace is a fixed UUID namespace for deterministic UUIDv5 ids, so
// the same finding always exports under the same finding_id across runs.
var capstoneNamespace = mustParseUUIDBytes("5f1d2e3a-4b6c-5d7e-8f90-a1b2c3d4e5f6")

// grcAssetByHost maps a lab target host (hostname or IP, port stripped) to the
// closest asset_id in GRC's registry (data/assets.json). GRC's catalog is a
// generic enterprise and does not list the PurpleLedger lab hosts, so these are
// role-based best fits, documented in capstone/README: the storefront maps to
// the commerce portal, the AI assistant to the support assistant, and the
// mobile channel to the same commerce portal. Edit here if the registry changes.
var grcAssetByHost = map[string]string{
	"store":              "merchant-portal",
	"storefront":         "merchant-portal",
	"pl-store":           "merchant-portal",
	"purpleledger-store": "merchant-portal",
	"shop":               "merchant-portal",
	"172.27.0.3":         "merchant-portal",
	"ai-lab":             "support-assistant",
	"ai":                 "support-assistant",
	"assistant":          "support-assistant",
	"support-assistant":  "support-assistant",
	"chatbot":            "support-assistant",
	"172.27.0.5":         "support-assistant",
	"mobile-lab":         "merchant-portal",
	"mobile":             "merchant-portal",
	"mobile-api":         "merchant-portal",
	"172.27.0.6":         "merchant-portal",
}

var blueMethodEnum = map[string]bool{"GET": true, "POST": true, "PUT": true, "PATCH": true, "DELETE": true}

// ---- GRC finding.v1.json profile -------------------------------------------

type grcVerifiedPoC struct {
	VerificationID string   `json:"verification_id"`
	VerifiedAt     string   `json:"verified_at"`
	Method         string   `json:"method"`
	EvidenceRefs   []string `json:"evidence_refs"`
}

type grcChainStep struct {
	Step         int      `json:"step"`
	AssetID      string   `json:"asset_id"`
	ObservedAt   string   `json:"observed_at"`
	Observation  string   `json:"observation"`
	EvidenceRefs []string `json:"evidence_refs"`
}

// grcFinding mirrors finding.v1.json exactly (additionalProperties:false), so it
// must carry these keys and no others.
type grcFinding struct {
	SchemaVersion    string         `json:"schema_version"`
	FindingID        string         `json:"finding_id"`
	ExerciseRunID    string         `json:"exercise_run_id"`
	TargetAsset      string         `json:"target_asset"`
	CWEID            string         `json:"cwe_id"`
	STRIDECategory   string         `json:"stride_category"`
	MITRETechniqueID *string        `json:"mitre_technique_id"`
	CVSSVector       string         `json:"cvss_vector"`
	ExploitStatus    string         `json:"exploit_status"`
	VerifiedPoC      grcVerifiedPoC `json:"verified_poc"`
	ChainSteps       []grcChainStep `json:"chain_steps"`
}

// BuildGRCFindings transforms verified findings into GRC finding.v1.json objects.
// skipped counts findings dropped because they are unverified or lack evidence.
func BuildGRCFindings(fs []*db.DBFinding, exerciseRunID string, generatedAt time.Time) (findings []grcFinding, skipped int) {
	runUUID := runIDToUUID(exerciseRunID)
	items := sortedFindings(fs)
	findings = make([]grcFinding, 0, len(items))
	for _, f := range items {
		if !isVerified(f) {
			skipped++
			continue
		}
		bindings := sortedBindings(f)
		refs, steps := grcEvidence(f, bindings, generatedAt, verifiedAtOf(f, generatedAt))
		if len(refs) == 0 || len(steps) == 0 {
			// No usable HTTP evidence -> cannot assert a verified PoC.
			skipped++
			continue
		}
		tax := classifyFinding(f)
		fid := formatFindingID(f)
		var mitre *string
		if tax.MitreAML == "" && tax.MitrePrimary != "" {
			v := tax.MitrePrimary
			mitre = &v
		} // AML-only techniques -> null (schema allows null)

		findings = append(findings, grcFinding{
			SchemaVersion:    "1",
			FindingID:        uuidV5(capstoneNamespace, "cnc418-finding:"+fid),
			ExerciseRunID:    runUUID,
			TargetAsset:      grcAssetForBindings(bindings),
			CWEID:            tax.CWEID,
			STRIDECategory:   tax.STRIDEEnum,
			MITRETechniqueID: mitre,
			CVSSVector:       cvssFor(f, tax),
			ExploitStatus:    "verified",
			VerifiedPoC: grcVerifiedPoC{
				VerificationID: uuidV5(capstoneNamespace, "cnc418-verify:"+fid),
				VerifiedAt:     rfc3339Z(verifiedAtOf(f, generatedAt)),
				Method:         grcVerificationMethod(bindings),
				EvidenceRefs:   refs,
			},
			ChainSteps: steps,
		})
	}
	return findings, skipped
}

// FindingsGRCJSON encodes the GRC profile as a JSON array of finding.v1.json objects.
func FindingsGRCJSON(fs []*db.DBFinding, exerciseRunID string, generatedAt time.Time) ([]byte, error) {
	findings, _ := BuildGRCFindings(fs, exerciseRunID, generatedAt)
	return json.MarshalIndent(findings, "", "  ")
}

func grcEvidence(f *db.DBFinding, bindings []db.FindingTrafficBinding, generatedAt, verifiedAt time.Time) (refs []string, steps []grcChainStep) {
	seen := map[string]bool{}
	// GRC's intake requires chain-step observed_at to be non-decreasing and to
	// end at or before verified_at, so clamp each step into [prev, verifiedAt].
	prev := time.Time{}
	for i, b := range bindings {
		ref := "evidence:" + sanitizeEvidenceID(b.SnapshotID, fmt.Sprintf("s%d", i+1))
		if !seen[ref] {
			seen[ref] = true
			refs = append(refs, ref)
		}
		observedAt := generatedAt
		if b.Snapshot.CapturedAt > 0 {
			observedAt = time.Unix(b.Snapshot.CapturedAt, 0).UTC()
		} else if !f.CreatedAt.IsZero() {
			observedAt = f.CreatedAt.UTC()
		}
		if observedAt.After(verifiedAt) {
			observedAt = verifiedAt
		}
		if observedAt.Before(prev) {
			observedAt = prev
		}
		prev = observedAt
		steps = append(steps, grcChainStep{
			Step:         i + 1,
			AssetID:      grcAssetForURL(b.Snapshot.URL),
			ObservedAt:   rfc3339Z(observedAt),
			Observation:  grcObservation(b),
			EvidenceRefs: []string{ref},
		})
	}
	return refs, steps
}

// verifiedAtOf returns the moment the finding was proven, in UTC, used as the
// chain's upper time bound. Falls back to the export time if unset.
func verifiedAtOf(f *db.DBFinding, generatedAt time.Time) time.Time {
	if f.CreatedAt.IsZero() {
		return generatedAt.UTC()
	}
	return f.CreatedAt.UTC()
}

func grcObservation(b db.FindingTrafficBinding) string {
	role := nz(strings.TrimSpace(b.Role), "observation")
	method := nz(strings.TrimSpace(b.Snapshot.Method), "GET")
	obs := fmt.Sprintf("%s: %s %s -> HTTP %d", role, method, redactText(b.Snapshot.URL), b.Snapshot.Status)
	if note := strings.TrimSpace(redactText(b.Note)); note != "" {
		obs += " | " + note
	}
	return clamp(collapseSpaces(obs), 1, 2000)
}

func grcVerificationMethod(bindings []db.FindingTrafficBinding) string {
	proof := proofBinding(bindings)
	method := nz(strings.TrimSpace(proof.Snapshot.Method), "GET")
	path := requestPath(proof.Snapshot.URL)
	return collapseSpaces(fmt.Sprintf("deterministic HTTP replay: %s %s", method, path))
}

// ---- Blue findings.schema.json profile -------------------------------------

type blueRequest struct {
	Method string            `json:"method"`
	Path   string            `json:"path"`
	Query  map[string]string `json:"query,omitempty"`
}

type blueSuccess struct {
	Status       int    `json:"status,omitempty"`
	BodyContains string `json:"body_contains"`
}

type bluePoC struct {
	Request blueRequest `json:"request"`
	Success blueSuccess `json:"success"`
}

type blueChainStep struct {
	CWEID       string  `json:"cwe_id"`
	VerifiedPoC bluePoC `json:"verified_poc"`
}

// blueFinding mirrors contracts/findings.schema.json. Extra fields are allowed,
// so MitreAML rides along as mitre_aml_id for AI/ML findings.
type blueFinding struct {
	FindingID        string          `json:"finding_id"`
	ExerciseRunID    string          `json:"exercise_run_id"`
	TargetAsset      string          `json:"target_asset"`
	CWEID            string          `json:"cwe_id"`
	STRIDECategory   string          `json:"stride_category"`
	MITRETechniqueID string          `json:"mitre_technique_id"`
	CVSSVector       string          `json:"cvss_vector"`
	ExploitStatus    string          `json:"exploit_status"`
	MitreAMLID       string          `json:"mitre_aml_id,omitempty"`
	VerifiedPoC      *bluePoC        `json:"verified_poc,omitempty"`
	ChainSteps       []blueChainStep `json:"chain_steps,omitempty"`
}

// BuildBlueFindings transforms verified findings into Blue findings. bodies maps
// snapshot id -> decoded response body text (supplied by the server). A finding
// is skipped unless it is verified and at least one bound exchange has a
// response body to anchor body_contains on.
func BuildBlueFindings(fs []*db.DBFinding, exerciseRunID string, generatedAt time.Time, bodies map[string]string) (findings []blueFinding, skipped int) {
	runUUID := runIDToUUID(exerciseRunID)
	items := sortedFindings(fs)
	findings = make([]blueFinding, 0, len(items))
	for _, f := range items {
		if !isVerified(f) {
			skipped++
			continue
		}
		bindings := sortedBindings(f)
		tax := classifyFinding(f)
		evidence := strings.TrimSpace(f.Summary + "\n" + f.Evidence)

		var pocs []bluePoC
		for _, b := range bindings {
			poc, ok := bluePoCFor(b, bodies, evidence)
			if ok {
				pocs = append(pocs, poc)
			}
		}
		if len(pocs) == 0 {
			skipped++
			continue
		}

		bf := blueFinding{
			FindingID:        formatFindingID(f),
			ExerciseRunID:    runUUID,
			TargetAsset:      grcAssetForBindings(bindings),
			CWEID:            tax.CWEID,
			STRIDECategory:   tax.STRIDEEnum,
			MITRETechniqueID: tax.MitrePrimary,
			CVSSVector:       cvssFor(f, tax),
			ExploitStatus:    "verified",
			MitreAMLID:       tax.MitreAML,
		}
		if len(pocs) == 1 {
			p := pocs[0]
			bf.VerifiedPoC = &p
		} else {
			if len(pocs) > 10 {
				pocs = pocs[:10]
			}
			for _, p := range pocs {
				bf.ChainSteps = append(bf.ChainSteps, blueChainStep{CWEID: tax.CWEID, VerifiedPoC: p})
			}
		}
		findings = append(findings, bf)
	}
	return findings, skipped
}

// FindingsBlueJSON encodes the Blue profile as a JSON array of findings.
func FindingsBlueJSON(fs []*db.DBFinding, exerciseRunID string, generatedAt time.Time, bodies map[string]string) ([]byte, error) {
	findings, _ := BuildBlueFindings(fs, exerciseRunID, generatedAt, bodies)
	return json.MarshalIndent(findings, "", "  ")
}

func bluePoCFor(b db.FindingTrafficBinding, bodies map[string]string, evidence string) (bluePoC, bool) {
	body := bodies[b.SnapshotID]
	bc := chooseBodyContains(body, evidence)
	if bc == "" {
		return bluePoC{}, false
	}
	method := strings.ToUpper(strings.TrimSpace(b.Snapshot.Method))
	if !blueMethodEnum[method] {
		method = "GET"
	}
	req := blueRequest{Method: method, Path: requestPath(b.Snapshot.URL)}
	if q := requestQuery(b.Snapshot.URL); len(q) > 0 {
		req.Query = q
	}
	return bluePoC{
		Request: req,
		Success: blueSuccess{Status: b.Snapshot.Status, BodyContains: bc},
	}, true
}

// ---- shared helpers --------------------------------------------------------

func sortedFindings(fs []*db.DBFinding) []*db.DBFinding {
	items := append([]*db.DBFinding(nil), fs...)
	sort.SliceStable(items, func(i, j int) bool { return items[i].ID < items[j].ID })
	return items
}

func sortedBindings(f *db.DBFinding) []db.FindingTrafficBinding {
	bindings := append([]db.FindingTrafficBinding(nil), f.TrafficBindings...)
	sort.SliceStable(bindings, func(i, j int) bool {
		if bindings[i].Position != bindings[j].Position {
			return bindings[i].Position < bindings[j].Position
		}
		return bindings[i].ID < bindings[j].ID
	})
	return bindings
}

func isVerified(f *db.DBFinding) bool {
	return strings.EqualFold(strings.TrimSpace(f.VerificationStatus), "verified")
}

// proofBinding returns the exchange that best represents the proof: the
// verification step, else the proof step, else the last binding.
func proofBinding(bindings []db.FindingTrafficBinding) db.FindingTrafficBinding {
	var proof, last db.FindingTrafficBinding
	haveProof := false
	for _, b := range bindings {
		last = b
		switch strings.ToLower(strings.TrimSpace(b.Role)) {
		case "verification":
			return b
		case "proof":
			proof, haveProof = b, true
		}
	}
	if haveProof {
		return proof
	}
	return last
}

func cvssFor(f *db.DBFinding, tax cnc418Taxonomy) string {
	sev := strings.ToLower(strings.TrimSpace(f.Severity))
	if sev == "critical" || sev == "high" {
		return tax.CVSSHigh
	}
	return tax.CVSSDefault
}

func grcAssetForBindings(bindings []db.FindingTrafficBinding) string {
	for _, b := range bindings {
		if b.Snapshot.URL != "" {
			return grcAssetForURL(b.Snapshot.URL)
		}
	}
	return "unknown-asset"
}

func grcAssetForURL(raw string) string {
	host := hostOf(raw)
	if host == "" {
		return "unknown-asset"
	}
	if id, ok := grcAssetByHost[host]; ok {
		return id
	}
	if kebab := kebabHost(host); kebab != "" {
		return kebab
	}
	return "unknown-asset"
}

func hostOf(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Hostname())
}

// kebabHost turns a hostname into a schema-valid kebab asset id: lowercase, runs
// of non-alphanumerics collapse to a single hyphen, no leading/trailing hyphen.
func kebabHost(host string) string {
	var b strings.Builder
	prevHyphen := false
	for _, r := range strings.ToLower(host) {
		if (r >= 'a' && r <= 'z') || (r >= '0' && r <= '9') {
			b.WriteRune(r)
			prevHyphen = false
		} else if !prevHyphen && b.Len() > 0 {
			b.WriteByte('-')
			prevHyphen = true
		}
	}
	return strings.Trim(b.String(), "-")
}

// requestPath extracts a Blue-valid path: single leading slash, no query or
// fragment, no whitespace or backslash.
func requestPath(raw string) string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return "/"
	}
	p := u.EscapedPath()
	if p == "" {
		return "/"
	}
	for strings.HasPrefix(p, "//") {
		p = p[1:]
	}
	if !strings.HasPrefix(p, "/") {
		p = "/" + p
	}
	p = strings.NewReplacer(" ", "%20", "\\", "%5C", "\t", "%09").Replace(p)
	if i := strings.IndexAny(p, "?#"); i >= 0 {
		p = p[:i]
	}
	if p == "" {
		return "/"
	}
	return clamp(p, 1, 2000)
}

func requestQuery(raw string) map[string]string {
	u, err := url.Parse(strings.TrimSpace(raw))
	if err != nil {
		return nil
	}
	values := u.Query()
	if len(values) == 0 {
		return nil
	}
	out := make(map[string]string, len(values))
	for k, vs := range values {
		if len(out) >= 50 {
			break
		}
		out[k] = clamp(redactText(strings.Join(vs, ",")), 0, 8000)
	}
	return out
}

// chooseBodyContains returns a literal substring of body that proves success.
// It prefers a token quoted in the finding's evidence that is actually present
// in the body, then any evidence line present in the body, then a bounded head
// slice of the body. Returns "" when there is no body to anchor on.
func chooseBodyContains(body, evidence string) string {
	body = strings.TrimSpace(body)
	if body == "" {
		return ""
	}
	for _, tok := range quotedTokens(evidence) {
		if len(tok) >= 4 && strings.Contains(body, tok) {
			return clamp(tok, 1, 2000)
		}
	}
	for _, line := range strings.Split(evidence, "\n") {
		line = strings.TrimSpace(line)
		if len(line) >= 8 && len(line) <= 2000 && strings.Contains(body, line) {
			return line
		}
	}
	head := strings.TrimSpace(body)
	if len(head) > 160 {
		head = head[:160]
	}
	return clamp(head, 1, 2000)
}

// quotedTokens pulls substrings wrapped in backticks, single or double quotes.
func quotedTokens(s string) []string {
	var out []string
	for _, q := range []byte{'`', '"', '\''} {
		parts := strings.Split(s, string(q))
		for i := 1; i < len(parts); i += 2 {
			if t := strings.TrimSpace(parts[i]); t != "" {
				out = append(out, t)
			}
		}
	}
	return out
}

func sanitizeEvidenceID(id, fallback string) string {
	var b strings.Builder
	for _, r := range id {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		}
	}
	s := b.String()
	// First char must be alphanumeric.
	s = strings.TrimLeft(s, "._-")
	if s == "" {
		return sanitizeEvidenceID(fallback+"x", "ev")
	}
	return s
}

func clamp(s string, min, max int) string {
	if len(s) > max {
		s = s[:max]
	}
	if min > 0 && len(s) < min {
		// pad only when a non-empty value is required and we have nothing.
		if s == "" {
			return "-"
		}
	}
	return s
}

func collapseSpaces(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func rfc3339Z(t time.Time) string {
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// runIDToUUID returns a lowercase UUID: the run id itself when it is already a
// UUID, else a deterministic UUIDv5 derived from it, so GRC/Blue always see a
// UUID exercise_run_id while runs with the same label stay stable.
func runIDToUUID(raw string) string {
	id := strings.ToLower(strings.TrimSpace(raw))
	if uuidRe.MatchString(id) {
		return id
	}
	return uuidV5(capstoneNamespace, "cnc418-exercise-run:"+normalizeRunID(raw))
}

func uuidV5(ns [16]byte, name string) string {
	h := sha1.New()
	h.Write(ns[:])
	h.Write([]byte(name))
	sum := h.Sum(nil)
	var u [16]byte
	copy(u[:], sum[:16])
	u[6] = (u[6] & 0x0f) | 0x50 // version 5
	u[8] = (u[8] & 0x3f) | 0x80 // RFC 4122 variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", u[0:4], u[4:6], u[6:8], u[8:10], u[10:16])
}

func mustParseUUIDBytes(s string) [16]byte {
	var out [16]byte
	hexOnly := strings.ReplaceAll(s, "-", "")
	if len(hexOnly) != 32 {
		panic("bad uuid namespace: " + s)
	}
	for i := 0; i < 16; i++ {
		var v int
		if _, err := fmt.Sscanf(hexOnly[i*2:i*2+2], "%02x", &v); err != nil {
			panic("bad uuid namespace: " + s)
		}
		out[i] = byte(v)
	}
	return out
}

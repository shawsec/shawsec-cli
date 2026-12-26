package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"testing"
	"time"
)

// sbomFile is an SBOM written the way generators write it (indented, a final newline): it must reach the API byte for
// byte, not re-encoded.
const sbomFile = "{\n  \"bomFormat\": \"CycloneDX\",\n  \"specVersion\": \"1.6\",\n  \"metadata\": {\"component\": {\"name\": \"a<b>&c\"}},\n  \"components\": []\n}\n"

func writeSBOM(t *testing.T, content string) string {
	t.Helper()
	file := filepath.Join(t.TempDir(), "bom.cdx.json")
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return file
}

// apiServer records what reached it and answers with handle.
type apiServer struct {
	*httptest.Server
	mu   sync.Mutex
	reqs []seen
}

type seen struct {
	Method, Path, Query string
	Header              http.Header
	Body                []byte
}

func newAPI(t *testing.T, handle func(n int, r seen, w http.ResponseWriter)) *apiServer {
	t.Helper()
	s := &apiServer{}
	s.Server = httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		got := seen{Method: r.Method, Path: r.URL.Path, Query: r.URL.RawQuery, Header: r.Header.Clone(), Body: b}
		s.mu.Lock()
		s.reqs = append(s.reqs, got)
		n := len(s.reqs)
		s.mu.Unlock()
		handle(n, got, w)
	}))
	t.Cleanup(s.Close)
	return s
}

func (s *apiServer) seen() []seen {
	s.mu.Lock()
	defer s.mu.Unlock()
	return append([]seen(nil), s.reqs...)
}

func answer(w http.ResponseWriter, status int, body string) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(status)
	_, _ = io.WriteString(w, body)
}

// testClient is a client for the test server that never sleeps between retries and keeps its warnings.
func testClient(url string, warnings *bytes.Buffer) *Client {
	c := New(url, "shs_test")
	c.sleep = func(time.Duration) {}
	c.Warnings = warnings
	return c
}

const evidenceAnswer = `{"asset":{"kind":"repository","id":"a1","name":"Ledger POS"},"asset_created":true,"release":"r1",
	"scan":{"id":"r1","kind":"release","status":{"state":"queued","conditions":[]},"spec":{"trigger":"ci"}}}`

var uuidRe = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func TestPushSBOMSendsEvidence(t *testing.T) {
	api := newAPI(t, func(_ int, r seen, w http.ResponseWriter) {
		if r.Header.Get("Authorization") != "Bearer shs_test" {
			answer(w, 401, `{"detail":"Not authenticated","reason":"Unauthorized"}`)
			return
		}
		answer(w, 201, evidenceAnswer)
	})
	file := writeSBOM(t, sbomFile)
	src := map[string]string{"ci": "github", "commit": "0123abc"}
	in := PushInput{Ref: Ref{Project: "ledger-pos"}, ProjectName: "Ledger POS", Version: "5.2.0", File: file,
		Secrets:     []byte(`[{"rule":"aws-access-key","file":"a.env","line":1,"fingerprint":"f1","preview":"AKIA…"}]`),
		Dockerfiles: []string{"Dockerfile", "ops/Containerfile"}, Source: src, IaC: []byte(`[{"path":"main.tf","text":"x"}]`)}

	res, err := testClient(api.URL, &bytes.Buffer{}).PushSBOM(in)
	if err != nil {
		t.Fatal(err)
	}
	if *res != (PushResult{ReleaseID: "r1", ProjectID: "a1", Status: "pending", ProjectCreated: true}) {
		t.Errorf("result %+v", res)
	}
	reqs := api.seen()
	if len(reqs) != 1 {
		t.Fatalf("%d requests", len(reqs))
	}
	r := reqs[0]
	if r.Method != "POST" || r.Path != "/api/v1/evidence" || r.Header.Get("Content-Type") != "application/json" {
		t.Errorf("request %s %s %s", r.Method, r.Path, r.Header.Get("Content-Type"))
	}
	if !uuidRe.MatchString(r.Header.Get("Idempotency-Key")) {
		t.Errorf("Idempotency-Key %q", r.Header.Get("Idempotency-Key"))
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(r.Body, &got); err != nil {
		t.Fatalf("not JSON: %v\n%s", err, r.Body)
	}
	want := map[string]string{
		"slug": `"ledger-pos"`, "name": `"Ledger POS"`, "version": `"5.2.0"`, "secrets": string(in.Secrets),
		"dockerfiles": `["Dockerfile","ops/Containerfile"]`, "source": `{"ci":"github","commit":"0123abc"}`, "iac": string(in.IaC),
	}
	for k, v := range want {
		if string(got[k]) != v {
			t.Errorf("%s = %s, want %s", k, got[k], v)
		}
	}
	if _, ok := got["asset_kind"]; ok {
		t.Error("asset_kind sent without --kind (the API's default is software, as /v1's)")
	}
	if len(got) != len(want)+1 {
		t.Errorf("fields: %s", r.Body)
	}
	// the SBOM is inside the body exactly as the file holds it (json.RawMessage drops only the whitespace around it)
	if !bytes.Contains(r.Body, []byte(`"sbom":`+sbomFile)) || string(got["sbom"]) != strings.TrimSpace(sbomFile) {
		t.Errorf("SBOM not sent as is:\n%s", r.Body)
	}
}

func TestPushSBOMKindAndLegacyProduct(t *testing.T) {
	api := newAPI(t, func(_ int, _ seen, w http.ResponseWriter) { answer(w, 201, evidenceAnswer) })
	file := writeSBOM(t, sbomFile)
	c := testClient(api.URL, &bytes.Buffer{})
	for _, in := range []PushInput{
		{Ref: Ref{Project: "cam-fw"}, Kind: "firmware", Version: "1", File: file},
		{Ref: Ref{Product: "ledger-pos"}, ProjectName: "Ledger POS", Version: "1", File: file},
		{Ref: Ref{Product: "ledger-pos", Project: "main"}, ProjectName: "Ledger POS", Version: "1", File: file},
		// older CLIs sent this name as product_name, which the server ignored for a sub-project: not sent
		{Ref: Ref{Product: "ledger-pos", Project: "firmware"}, ProjectName: "Ledger POS", Version: "1", File: file},
	} {
		if _, err := c.PushSBOM(in); err != nil {
			t.Fatal(err)
		}
	}
	want := []map[string]string{{"asset_kind": "firmware", "slug": "cam-fw", "version": "1"},
		{"name": "Ledger POS", "slug": "ledger-pos", "version": "1"}, {"name": "Ledger POS", "slug": "ledger-pos", "version": "1"},
		{"slug": "ledger-pos-firmware", "version": "1"}}
	keys := map[string]bool{}
	for i, r := range api.seen() {
		var got map[string]any
		_ = json.Unmarshal(r.Body, &got)
		delete(got, "sbom")
		if len(got) != len(want[i]) {
			t.Errorf("upload %d: %v, want %v", i, got, want[i])
		}
		for k, v := range want[i] {
			if got[k] != v {
				t.Errorf("upload %d: %s = %v, want %s", i, k, got[k], v)
			}
		}
		keys[r.Header.Get("Idempotency-Key")] = true
	}
	if len(keys) != 4 {
		t.Errorf("each upload needs its own Idempotency-Key: %v", keys)
	}
}

func TestPushSBOMNotJSON(t *testing.T) {
	api := newAPI(t, func(_ int, _ seen, w http.ResponseWriter) { answer(w, 201, evidenceAnswer) })
	c := testClient(api.URL, &bytes.Buffer{})
	if _, err := c.PushSBOM(PushInput{Ref: Ref{Project: "x"}, Version: "1", File: writeSBOM(t, "SPDXVersion: SPDX-2.3\n")}); err == nil ||
		!strings.Contains(err.Error(), "not valid JSON") {
		t.Errorf("tag-value SPDX: %v", err)
	}
	if len(api.seen()) != 0 {
		t.Error("a file that is not JSON was sent")
	}
	// a UTF-8 byte order mark is not part of the JSON: left out
	if _, err := c.PushSBOM(PushInput{Ref: Ref{Project: "x"}, Version: "1", File: writeSBOM(t, "\xef\xbb\xbf"+sbomFile)}); err != nil {
		t.Fatal(err)
	}
	if b := api.seen()[0].Body; !bytes.Contains(b, []byte(`"sbom":`+sbomFile)) {
		t.Errorf("BOM: %s", b)
	}
}

// A retried upload keeps its Idempotency-Key, so the API records it once: after no answer, a busy server, or while
// the first attempt is still running.
func TestUploadRetriesWithTheSameKey(t *testing.T) {
	api := newAPI(t, func(n int, _ seen, w http.ResponseWriter) {
		switch n {
		case 1: // the connection drops before an answer
			conn, _, err := w.(http.Hijacker).Hijack()
			if err == nil {
				_ = conn.Close()
			}
		case 2:
			w.Header().Set("Retry-After", "1")
			answer(w, 503, `{"detail":"The service is busy: try again in a moment","reason":"ServiceUnavailable"}`)
		case 3:
			w.Header().Set("Retry-After", "1")
			answer(w, 409, `{"detail":"A request with this Idempotency-Key is still running","reason":"Conflict"}`)
		default:
			w.Header().Set("Idempotency-Replayed", "true")
			answer(w, 201, evidenceAnswer)
		}
	})
	c := testClient(api.URL, &bytes.Buffer{})
	c.Retries = 3
	var waits []time.Duration
	c.sleep = func(d time.Duration) { waits = append(waits, d) }
	res, err := c.PushSBOM(PushInput{Ref: Ref{Project: "ledger-pos"}, Version: "1", File: writeSBOM(t, sbomFile)})
	if err != nil || res.ReleaseID != "r1" {
		t.Fatalf("%+v %v", res, err)
	}
	reqs := api.seen()
	if len(reqs) != 4 {
		t.Fatalf("%d attempts", len(reqs))
	}
	for _, r := range reqs[1:] {
		if r.Header.Get("Idempotency-Key") != reqs[0].Header.Get("Idempotency-Key") || !bytes.Equal(r.Body, reqs[0].Body) {
			t.Errorf("a retry changed the key or the body")
		}
	}
	if len(waits) != 3 || waits[0] != 2*time.Second || waits[1] != time.Second || waits[2] != time.Second {
		t.Errorf("waits %v", waits)
	}
}

func TestNoRetryForOtherErrors(t *testing.T) {
	for _, status := range []int{400, 401, 403, 404, 409, 413, 422, 500} {
		api := newAPI(t, func(_ int, _ seen, w http.ResponseWriter) { answer(w, status, `{"detail":"no","reason":"X"}`) })
		_, err := testClient(api.URL, &bytes.Buffer{}).PushSBOM(PushInput{Ref: Ref{Project: "x"}, Version: "1", File: writeSBOM(t, sbomFile)})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != status || len(api.seen()) != 1 {
			t.Errorf("%d: %v after %d attempts", status, err, len(api.seen()))
		}
	}
	// a busy server, still busy after the retries: its error
	api := newAPI(t, func(_ int, _ seen, w http.ResponseWriter) { answer(w, 502, "<html>Bad Gateway</html>") })
	_, err := testClient(api.URL, &bytes.Buffer{}).Gate("r1")
	if err == nil || err.Error() != "ShawSec API returned 502: <html>Bad Gateway</html>" || len(api.seen()) != 3 {
		t.Errorf("%v after %d attempts", err, len(api.seen()))
	}
}

func TestAPIErrors(t *testing.T) {
	for _, c := range []struct {
		status       int
		body, detail string
		reason       string
	}{
		{401, `{"detail":"Not authenticated","reason":"Unauthorized"}`, "Not authenticated", "Unauthorized"},
		{422, `{"detail":"The request is not valid: body.version expected length >= 1","reason":"Invalid",
			"errors":[{"location":"body.version","message":"expected length >= 1","value":""}]}`,
			"The request is not valid: body.version expected length >= 1", "Invalid"},
		{422, `{"detail":"The request is not valid: body.version expected length >= 1","reason":"Invalid",
			"errors":[{"location":"body.version","message":"expected length >= 1"},{"location":"body.slug","message":"expected string"}]}`,
			"The request is not valid: body.version expected length >= 1; body.slug expected string", "Invalid"},
		{422, `{"reason":"Invalid","errors":[{"location":"body.name","message":"too long"}]}`, "body.name too long", "Invalid"},
		{422, `{"detail":[{"loc":["body","version"],"msg":"field required"}]}`, `[{"loc":["body","version"],"msg":"field required"}]`, ""},
		{404, "404 page not found\n", "404 page not found", ""},
	} {
		api := newAPI(t, func(_ int, _ seen, w http.ResponseWriter) { answer(w, c.status, c.body) })
		_, err := testClient(api.URL, &bytes.Buffer{}).PushSBOM(PushInput{Ref: Ref{Project: "x"}, Version: "1", File: writeSBOM(t, sbomFile)})
		var apiErr *APIError
		if !errors.As(err, &apiErr) || apiErr.Status != c.status || apiErr.Detail != c.detail || apiErr.Reason != c.reason {
			t.Errorf("%s: got %#v", c.body, err)
		}
	}
}

func TestWarningsPrintedOnce(t *testing.T) {
	api := newAPI(t, func(_ int, _ seen, w http.ResponseWriter) {
		w.Header().Add("Warning", `299 - "this CLI is old: install v0.3 or later"`)
		w.Header().Add("Warning", `299 - "say \"hi\""`)
		w.Header().Add("Warning", `plain text`)
		answer(w, 200, `{"ready":false,"status":"pending"}`)
	})
	var out bytes.Buffer
	c := testClient(api.URL, &out)
	for range 3 {
		if _, err := c.Gate("r1"); err != nil {
			t.Fatal(err)
		}
	}
	want := "Warning: this CLI is old: install v0.3 or later\nWarning: say \"hi\"\nWarning: plain text\n"
	if out.String() != want {
		t.Errorf("warnings:\n%s", out.String())
	}
}

func TestPolicy(t *testing.T) {
	api := newAPI(t, func(_ int, r seen, w http.ResponseWriter) {
		if r.Query == "slug=new-one" {
			answer(w, 200, `{"asset":null,"policy":null,"scan":{"dockerfile":null,"ignore_dockerfiles":[],"ignore_paths":[],"gate":"off"},
				"secrets":{"available":true,"mode":"off","rules_off":[],"custom_rules":[],"exceptions":[]},"license_mode":"off","iac_mode":"off"}`)
			return
		}
		answer(w, 200, `{"asset":{"kind":"repository","id":"a1","name":"Ledger POS"},"policy":{"id":"p1","name":"Strict"},
			"scan":{"dockerfile":"backend/Dockerfile","ignore_dockerfiles":["test/*"],"ignore_paths":["examples/"],"gate":"exploited"},
			"secrets":{"available":true,"mode":"fail","rules_off":["generic-api-key"],
				"custom_rules":[{"id":"custom-1","name":"Ours","pattern":"ours_[a-z0-9]{20}"}],
				"exceptions":[{"id":"e1","scope":"policy","kind":"path","pattern":"tests/*","reason":"fixtures","created_at":"2026-12-01T10:00:00Z",
					"expires_at":"2027-01-01T00:00:00Z","expired":false}]},
			"license_mode":"warn","iac_mode":"fail"}`)
	})
	c := testClient(api.URL, &bytes.Buffer{})
	pol, err := c.Policy(Ref{Product: "ledger", Project: "pos"})
	if err != nil {
		t.Fatal(err)
	}
	if r := api.seen()[0]; r.Method != "GET" || r.Path != "/api/v1/ci-policy" || r.Query != "slug=ledger-pos" || r.Header.Get("Idempotency-Key") != "" {
		t.Errorf("request %s %s?%s", r.Method, r.Path, r.Query)
	}
	if pol.Asset == nil || pol.Asset.ID != "a1" || pol.Asset.Kind != "repository" || pol.Scan.Dockerfile != "backend/Dockerfile" ||
		pol.Scan.Gate != "exploited" || pol.Scan.IgnorePaths[0] != "examples/" || pol.Scan.IgnoreDockerfiles[0] != "test/*" ||
		pol.LicenseMode != "warn" || pol.IacMode != "fail" || !pol.WaitsForGate() {
		t.Errorf("policy %+v", pol)
	}
	sp := pol.SecretPolicy()
	if !sp.Enabled || !sp.FailBuild || sp.PolicyName != "Strict" || sp.DisabledRules[0] != "generic-api-key" ||
		sp.CustomRules[0].Pattern != "ours_[a-z0-9]{20}" || len(sp.Exceptions) != 1 || sp.Exceptions[0].Kind != "path" ||
		sp.Exceptions[0].ExpiresAt == nil || !sp.Exceptions[0].ExpiresAt.Equal(time.Date(2027, 1, 1, 0, 0, 0, 0, time.UTC)) {
		t.Errorf("secret policy %+v", sp)
	}

	pol, err = c.Policy(Ref{Project: "new-one"})
	if err != nil || pol.Asset != nil || pol.Scan.Dockerfile != "" || pol.SecretPolicy().Enabled || pol.SecretPolicy().PolicyName != "" ||
		pol.WaitsForGate() {
		t.Errorf("a new project: %+v %v", pol, err)
	}
	if !(CIPolicy{Secrets: SecretRules{Mode: "warn"}}).SecretPolicy().Enabled || (CIPolicy{}).SecretPolicy().Enabled {
		t.Error("mode")
	}
}

func TestGate(t *testing.T) {
	api := newAPI(t, func(_ int, _ seen, w http.ResponseWriter) {
		answer(w, 200, `{"ready":true,"status":"ready","gate":"exploited","passed":false,"license_mode":"fail","iac_mode":"off",
			"blocking":[{"finding":{"kind":"finding","id":"f1"},"name":"CVE-2021-44228","severity":"CRITICAL","exploited":true,
				"component":"log4j-core@2.14.1","fixed_in":"2.17.1"}],
			"licenses":[{"component":"x@1","licenses":["AGPL-3.0"]}],"license_warnings":2,"iac":[],"iac_warnings":0}`)
	})
	g, err := testClient(api.URL, &bytes.Buffer{}).Gate("0b5e1e4c-0000-4000-8000-000000000001")
	if err != nil {
		t.Fatal(err)
	}
	if r := api.seen()[0]; r.Path != "/api/v1/releases/0b5e1e4c-0000-4000-8000-000000000001/gate" {
		t.Errorf("path %s", r.Path)
	}
	if !g.Ready || g.Passed || len(g.Blocking) != 1 || g.Blocking[0].Name != "CVE-2021-44228" || *g.Blocking[0].FixedIn != "2.17.1" ||
		len(g.Licenses) != 1 || g.LicenseWarnings != 2 {
		t.Errorf("gate %+v", g)
	}
}

func TestPushBranch(t *testing.T) {
	api := newAPI(t, func(n int, r seen, w http.ResponseWriter) {
		if n == 1 {
			answer(w, 201, `{"id":"s1","kind":"branch","target":{"kind":"repository","id":"a1"},"spec":{"trigger":"ci","branch":"main"},
				"status":{"state":"queued","conditions":[]},"created_at":"2026-12-21T10:00:00Z"}`)
			return
		}
		answer(w, 409, `{"detail":"ShawSec watches main for this repository, not feature/x: only builds of the watched branch are kept. Change it in the repository's settings.","reason":"Conflict"}`)
	})
	c := testClient(api.URL, &bytes.Buffer{})
	file := writeSBOM(t, sbomFile)
	in := PushInput{Ref: Ref{Project: "ledger-pos"}, File: file, Secrets: []byte(`[]`), Source: map[string]string{"branch": "main"},
		Dockerfiles: []string{"Dockerfile"}, IaC: []byte(`[]`), Version: "ignored"}
	asset := &Asset{Kind: "repository", ID: "a1"}

	res, err := c.PushBranch(in, asset, "refs/heads/main")
	if err != nil {
		t.Fatal(err)
	}
	if *res != (BranchResult{Status: "pending", ScanID: "s1", Branch: "main",
		Detail: "Scanning main: merged fixes are confirmed there before they ship. This is not a release."}) {
		t.Errorf("pending: %+v", res)
	}
	r := api.seen()[0]
	if r.Method != "POST" || r.Path != "/api/v1/scans" || !uuidRe.MatchString(r.Header.Get("Idempotency-Key")) {
		t.Errorf("request %s %s", r.Method, r.Path)
	}
	var got map[string]json.RawMessage
	if err := json.Unmarshal(r.Body, &got); err != nil {
		t.Fatal(err)
	}
	want := map[string]string{"target": `{"id":"a1","kind":"repository"}`, "kind": `"branch"`, "branch": `"main"`,
		"secrets": `[]`, "source": `{"branch":"main"}`, "sbom": strings.TrimSpace(sbomFile)}
	if len(got) != len(want) {
		t.Errorf("fields: %s", r.Body)
	}
	for k, v := range want {
		if string(got[k]) != v {
			t.Errorf("%s = %s, want %s", k, got[k], v)
		}
	}

	res, err = c.PushBranch(in, asset, "feature/x")
	if err != nil || res.Status != "skipped" || !strings.HasPrefix(res.Detail, "ShawSec watches main") {
		t.Errorf("another branch: %+v %v", res, err)
	}

	res, err = c.PushBranch(in, nil, "main")
	if err != nil || res.Status != "skipped" ||
		res.Detail != "Nothing named ledger-pos in ShawSec yet: upload a release first (shawsec push --asset ledger-pos --version)." {
		t.Errorf("no project: %+v %v", res, err)
	}
	if len(api.seen()) != 2 {
		t.Errorf("no project yet, but sent: %d", len(api.seen()))
	}
}

func TestRefSlug(t *testing.T) {
	for _, c := range []struct {
		ref  Ref
		slug string
	}{
		{Ref{Project: "ledger-pos"}, "ledger-pos"},
		{Ref{Product: "ledger-pos"}, "ledger-pos"},
		{Ref{Product: "ledger-pos", Project: "main"}, "ledger-pos"},
		{Ref{Product: "ledger-pos", Project: "firmware"}, "ledger-pos-firmware"},
	} {
		if got := c.ref.Slug(); got != c.slug {
			t.Errorf("%+v: slug %q, want %q", c.ref, got, c.slug)
		}
	}
}

// TestPushSBOMDependencyFiles: the dependency files go as manifests; a ShawSec that does not take them yet (a 422
// naming the field) gets the upload again without them.
func TestPushSBOMDependencyFiles(t *testing.T) {
	api := newAPI(t, func(n int, r seen, w http.ResponseWriter) {
		if strings.Contains(string(r.Body), `"manifests"`) {
			answer(w, 422, `{"detail":"validation failed","reason":"Invalid","errors":[{"location":"body.manifests","message":"unexpected property"}]}`)
			return
		}
		answer(w, 201, evidenceAnswer)
	})
	in := PushInput{Ref: Ref{Project: "ledger-pos"}, Version: "1", File: writeSBOM(t, sbomFile),
		Manifests: []byte(`[{"path":"package.json","text":"{}"}]`)}
	if _, err := testClient(api.URL, &bytes.Buffer{}).PushSBOM(in); err != nil {
		t.Fatal(err)
	}
	reqs := api.seen()
	if len(reqs) != 2 || !strings.Contains(string(reqs[0].Body), `"manifests":[{"path":"package.json"`) ||
		strings.Contains(string(reqs[1].Body), "manifests") {
		t.Fatalf("%d requests", len(reqs))
	}
}

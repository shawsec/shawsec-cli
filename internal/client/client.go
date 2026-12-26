// Package client talks to the ShawSec API, /api/v1 (docs: API-STANDARD.md in the backend). CLIs before this one
// called the old /v1 API, which is gone.
package client

import (
	"bytes"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/shawsec/shawsec-cli/internal/secrets"
)

// apiPrefix is the API the CLI calls.
const apiPrefix = "/api/v1"

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
	// Warnings is where the API's Warning headers are printed, once each (default os.Stderr).
	Warnings io.Writer
	// Retries is how many times a request is sent again after a failure worth retrying: no answer, 429, 502, 503,
	// 504, or an upload with the same Idempotency-Key still running. Uploads are retried with the same key, so the
	// API records them once.
	Retries int

	sleep  func(time.Duration)
	mu     sync.Mutex
	warned map[string]bool
}

func New(baseURL, token string) *Client {
	return &Client{
		BaseURL:  strings.TrimRight(baseURL, "/"),
		Token:    token,
		HTTP:     &http.Client{Timeout: 5 * time.Minute, CheckRedirect: noDowngrade},
		Warnings: os.Stderr,
		Retries:  2,
		sleep:    time.Sleep,
	}
}

// redirectError is a redirect the client refused (never retried).
type redirectError struct{ msg string }

func (e *redirectError) Error() string { return e.msg }

// noDowngrade refuses a redirect from https to http, which would send the token in clear text.
// (Go already drops the Authorization header on a redirect to another host.)
func noDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return &redirectError{"too many redirects"}
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return &redirectError{"refusing a redirect from https to " + req.URL.Scheme}
	}
	return nil
}

// CheckURL makes sure the API address keeps the token private: https, or plain http only to this machine
// (local development). It never echoes credentials in the address.
func CheckURL(raw string) error {
	u, err := url.Parse(raw)
	if err != nil || u.Host == "" {
		return errors.New("SHAWSEC_API_URL is not a valid URL (expected https://...)")
	}
	if u.User != nil {
		return errors.New("SHAWSEC_API_URL must not contain a user name or password; the token goes in SHAWSEC_TOKEN")
	}
	switch u.Scheme {
	case "https":
		return nil
	case "http":
		switch u.Hostname() {
		case "localhost", "127.0.0.1", "::1", "host.docker.internal":
			return nil
		}
		return fmt.Errorf("SHAWSEC_API_URL uses http:// for %s: the token would be sent unencrypted. Use https://", u.Hostname())
	}
	return fmt.Errorf("SHAWSEC_API_URL has an unsupported scheme %q (expected https)", u.Scheme)
}

// Ref names the project an upload or a policy read is for.
//
// Project is the project's slug, e.g. "ledger-pos" (created on its first upload). Product is the deprecated form
// (--product, from when projects sat inside products): with it, Project is the sub-project inside it, and the pair
// maps to one slug (see Slug), as the server mapped it for older CLIs.
type Ref struct {
	Project string
	Product string // deprecated
}

// Slug is the project the server uploads to: Project, or for the deprecated form Product when Project is "" or
// "main", else "Product-Project".
func (r Ref) Slug() string {
	if r.Product == "" {
		return r.Project
	}
	if r.Project == "" || r.Project == "main" {
		return r.Product
	}
	return r.Product + "-" + r.Project
}

// legacyMain is the deprecated form naming the product itself (no sub-project, or "main").
func (r Ref) legacyMain() bool { return r.Product != "" && (r.Project == "" || r.Project == "main") }

type PushInput struct {
	Ref
	Version     string
	File        string
	ProjectName string   // display name, used when the project is created
	Kind        string   // software | container | firmware | mobile | device; "": software
	Secrets     []byte   // JSON list of secret findings (no values), sent when secret scanning is on
	Dockerfiles []string // Dockerfile/Containerfile paths found in the repository, for the project's scan policy
	Source      any      // where it was built (source.Info), sent as JSON; nil: not sent
	IaC         []byte   // JSON list of {path, text}: infrastructure-as-code files, secrets masked; nil: not sent
	Manifests   []byte   // JSON list of {path, text}: the dependency files, secrets masked; nil: not sent
}

// assetName is the display name to send. With the deprecated --product and a sub-project, older CLIs sent the name
// as product_name, which the server used only for the product itself: such an upload gets the name from the slug.
func (in PushInput) assetName() string {
	if in.Product != "" && !in.legacyMain() {
		return ""
	}
	return in.ProjectName
}

type PushResult struct {
	ReleaseID      string
	ProjectID      string
	Status         string // pending | processing | ready | failed
	ProjectCreated bool
}

// APIError is an error answer: its HTTP status and the API's Status object (detail for people, reason for
// programs, and the fields at fault).
type APIError struct {
	Status int
	Detail string // detail, with any field errors it doesn't already name
	Reason string // NotFound, Conflict, Invalid, …; "" when the answer was not an API Status
	Errors []FieldError
}

// FieldError is one field at fault in a request that was not valid.
type FieldError struct {
	Location string `json:"location"`
	Message  string `json:"message"`
}

func (e *APIError) Error() string {
	return fmt.Sprintf("ShawSec API returned %d: %s", e.Status, e.Detail)
}

// names reports whether the error is about the request's field (its detail, or a field error's location).
func (e *APIError) names(field string) bool {
	if strings.Contains(e.Detail, field) {
		return true
	}
	for _, f := range e.Errors {
		if strings.Contains(f.Location, field) || strings.Contains(f.Message, field) {
			return true
		}
	}
	return false
}

// Asset is a repository or container image, as the API names it.
type Asset struct {
	Kind string `json:"kind"` // repository | container
	ID   string `json:"id"`
	Name string `json:"name"`
}

// scanAnswer is the part of an /api/v1 Scan the CLI reads.
type scanAnswer struct {
	ID   string `json:"id"`
	Spec struct {
		Branch *string `json:"branch"`
	} `json:"spec"`
	Status struct {
		State string `json:"state"`
	} `json:"status"`
}

// releaseStatus is a release scan's state in the words the CLI prints (a release's status).
var releaseStatus = map[string]string{"queued": "pending", "running": "processing", "done": "ready", "failed": "failed"}

// PushSBOM sends the SBOM of a release, with what CI found along with it, as evidence.
func (c *Client) PushSBOM(in PushInput) (*PushResult, error) {
	sbom, err := readSBOM(in.File)
	if err != nil {
		return nil, err
	}
	var b body
	b.str("slug", in.Slug())
	if name := in.assetName(); name != "" {
		b.str("name", name)
	}
	if in.Kind != "" {
		b.str("asset_kind", in.Kind)
	}
	b.str("version", in.Version)
	b.raw("sbom", sbom)
	if err := in.alongside(&b, true); err != nil {
		return nil, err
	}
	raw, err := c.send(http.MethodPost, apiPrefix+"/evidence", b.bytes(), newKey())
	var apiErr *APIError
	if err != nil && in.Manifests != nil && errors.As(err, &apiErr) && apiErr.Status == 422 && apiErr.names("manifests") {
		// a ShawSec that does not read dependency files yet: the upload goes without them
		in.Manifests = nil
		return c.PushSBOM(in)
	}
	if err != nil {
		return nil, err
	}
	var ev struct {
		Asset        Asset      `json:"asset"`
		AssetCreated bool       `json:"asset_created"`
		Release      string     `json:"release"`
		Scan         scanAnswer `json:"scan"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		return nil, fmt.Errorf("unexpected response: %w", err)
	}
	status := releaseStatus[ev.Scan.Status.State]
	if status == "" {
		status = ev.Scan.Status.State
	}
	return &PushResult{ReleaseID: ev.Release, ProjectID: ev.Asset.ID, Status: status, ProjectCreated: ev.AssetCreated}, nil
}

// alongside adds what CI sends with an SBOM: the secrets report and source, and for a release the Dockerfiles seen
// and the infrastructure-as-code files.
func (in PushInput) alongside(b *body, release bool) error {
	if in.Secrets != nil {
		if !json.Valid(in.Secrets) {
			return errors.New("the secrets report is not valid JSON")
		}
		b.raw("secrets", in.Secrets)
	}
	if release && in.Dockerfiles != nil {
		d, _ := json.Marshal(in.Dockerfiles)
		b.raw("dockerfiles", d)
	}
	if in.Source != nil {
		s, err := json.Marshal(in.Source)
		if err != nil {
			return fmt.Errorf("source: %w", err)
		}
		b.raw("source", s)
	}
	if release && in.IaC != nil {
		if !json.Valid(in.IaC) {
			return errors.New("the infrastructure-as-code files are not valid JSON")
		}
		b.raw("iac", in.IaC)
	}
	if release && in.Manifests != nil {
		if !json.Valid(in.Manifests) {
			return errors.New("the dependency files are not valid JSON")
		}
		b.raw("manifests", in.Manifests)
	}
	return nil
}

// readSBOM reads the SBOM file. The API takes it as a JSON value, so it is sent byte for byte inside the request
// (a leading UTF-8 byte order mark, which is not part of the JSON, is left out).
func readSBOM(path string) ([]byte, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("open SBOM: %w", err)
	}
	data = bytes.TrimPrefix(data, []byte("\xef\xbb\xbf"))
	if !json.Valid(data) {
		return nil, fmt.Errorf("%s: SBOM is not valid JSON. Supported: CycloneDX JSON and SPDX JSON", path)
	}
	return data, nil
}

// ScanPolicy is how a project is scanned, set in ShawSec (project settings > Scan policy).
type ScanPolicy struct {
	Dockerfile        string   `json:"dockerfile"`         // the Dockerfile of the image that ships (null: "")
	IgnoreDockerfiles []string `json:"ignore_dockerfiles"` // patterns
	IgnorePaths       []string `json:"ignore_paths"`       // patterns, for source scans
	Gate              string   `json:"gate"`               // off | exploited | critical_fixable
}

// SecretRules is secret scanning as CI applies it.
type SecretRules struct {
	Mode        string               `json:"mode"`      // off | warn | fail
	RulesOff    []string             `json:"rules_off"` // kinds of secret not looked for
	CustomRules []secrets.CustomRule `json:"custom_rules"`
	Exceptions  []secrets.Exception  `json:"exceptions"`
}

// PolicyRef names the policy a project's rules come from.
type PolicyRef struct {
	ID   string `json:"id"`
	Name string `json:"name"`
}

// CIPolicy is everything the CLI reads before scanning and uploading.
type CIPolicy struct {
	Asset       *Asset      `json:"asset"`  // nil: no project has the slug yet
	Policy      *PolicyRef  `json:"policy"` // nil: no project yet, or an API without it
	Scan        ScanPolicy  `json:"scan"`
	Secrets     SecretRules `json:"secrets"`
	LicenseMode string      `json:"license_mode"` // off | warn | fail
	IacMode     string      `json:"iac_mode"`     // off | warn | fail: not off sends the infrastructure-as-code files
	Plan        *Plan       `json:"plan"`         // nil: an API without it
}

// Plan is which optional scans the organization's plan includes. SAST never runs in CI: it comes from connecting
// the repository in ShawSec.
type Plan struct {
	Secrets  bool `json:"secrets"`
	Licenses bool `json:"licenses"`
	Iac      bool `json:"iac"`
	Sast     bool `json:"sast"`
}

// WaitsForGate is whether the build waits for ShawSec's verdict: a vulnerability gate, or licences or
// infrastructure as code set to fail the build.
func (p CIPolicy) WaitsForGate() bool {
	return (p.Scan.Gate != "" && p.Scan.Gate != "off") || p.LicenseMode == "fail" || p.IacMode == "fail"
}

// SecretPolicy is the secret-scanning policy the scan applies.
func (p CIPolicy) SecretPolicy() secrets.Policy {
	mode := p.Secrets.Mode
	out := secrets.Policy{Enabled: mode != "" && mode != "off", FailBuild: mode == "fail", Exceptions: p.Secrets.Exceptions,
		DisabledRules: p.Secrets.RulesOff, CustomRules: p.Secrets.CustomRules}
	if p.Policy != nil {
		out.PolicyName = p.Policy.Name
	}
	return out
}

// Policy fetches the project's CI policy (a project that does not exist yet has the organization's defaults).
func (c *Client) Policy(ref Ref) (*CIPolicy, error) {
	var out CIPolicy
	if err := c.getJSON(apiPrefix+"/ci-policy", url.Values{"slug": {ref.Slug()}}, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// GateFinding is one finding that fails the build.
type GateFinding struct {
	Name      string  `json:"name"`
	Severity  *string `json:"severity"`
	Exploited bool    `json:"exploited"`
	Component string  `json:"component"`
	FixedIn   *string `json:"fixed_in"`
}

// Gate is whether a release passes the project's build gate; Ready is false while ShawSec is still matching.
type Gate struct {
	Ready           bool          `json:"ready"`
	Status          string        `json:"status"`
	Gate            string        `json:"gate"`
	Passed          bool          `json:"passed"`
	Blocking        []GateFinding `json:"blocking"`
	Licenses        []GateLicense `json:"licenses"`
	LicenseWarnings int           `json:"license_warnings"`
	Iac             []GateIac     `json:"iac"`
	IacWarnings     int           `json:"iac_warnings"`
}

// GateLicense is a component whose licence the project's policy denies.
type GateLicense struct {
	Component string   `json:"component"`
	Licenses  []string `json:"licenses"`
}

// GateIac is an infrastructure-as-code issue that fails the build.
type GateIac struct {
	Rule     string `json:"rule"`
	Severity string `json:"severity"`
	Title    string `json:"title"`
	File     string `json:"file"`
	Line     int    `json:"line"`
}

func (c *Client) Gate(releaseID string) (*Gate, error) {
	var out Gate
	if err := c.getJSON(apiPrefix+"/releases/"+url.PathEscape(releaseID)+"/gate", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// BranchResult is ShawSec's answer to a branch scan: pending (kept), or skipped (not the project's watched branch).
type BranchResult struct {
	Status string
	Detail string
	ScanID string
	Branch string
}

// PushBranch uploads a scan of a push to a branch. It is not a release: ShawSec keeps it only for the project's
// watched branch, to confirm merged fixes before they ship. target is the project, from its CI policy (nil: no
// project has the slug yet, so there is nothing to scan).
func (c *Client) PushBranch(in PushInput, target *Asset, branch string) (*BranchResult, error) {
	branch = strings.TrimPrefix(strings.TrimSpace(branch), "refs/heads/")
	if target == nil {
		slug := in.Slug()
		return &BranchResult{Status: "skipped", Branch: branch,
			Detail: "Nothing named " + slug + " in ShawSec yet: upload a release first (shawsec push --asset " + slug + " --version)."}, nil
	}
	sbom, err := readSBOM(in.File)
	if err != nil {
		return nil, err
	}
	var b body
	t, _ := json.Marshal(map[string]string{"kind": target.Kind, "id": target.ID})
	b.raw("target", t)
	b.str("kind", "branch")
	b.str("branch", branch)
	b.raw("sbom", sbom)
	if err := in.alongside(&b, false); err != nil {
		return nil, err
	}
	raw, err := c.send(http.MethodPost, apiPrefix+"/scans", b.bytes(), newKey())
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == http.StatusConflict {
		// not the watched branch: only builds of the watched branch are kept
		return &BranchResult{Status: "skipped", Branch: branch, Detail: apiErr.Detail}, nil
	}
	if err != nil {
		return nil, err
	}
	var scan scanAnswer
	if err := json.Unmarshal(raw, &scan); err != nil {
		return nil, fmt.Errorf("unexpected response: %w", err)
	}
	if scan.Spec.Branch != nil {
		branch = *scan.Spec.Branch
	}
	return &BranchResult{Status: "pending", ScanID: scan.ID, Branch: branch,
		Detail: "Scanning " + branch + ": merged fixes are confirmed there before they ship. This is not a release."}, nil
}

// --- requests

func (c *Client) getJSON(path string, q url.Values, out any) error {
	if len(q) > 0 {
		path += "?" + q.Encode()
	}
	raw, err := c.send(http.MethodGet, path, nil, "")
	if err != nil {
		return err
	}
	return json.Unmarshal(raw, out)
}

// send makes a request and returns the body of a 2xx answer, else an *APIError. A request worth retrying is sent
// again (see Retries); a POST only with an Idempotency-Key, the same each time.
func (c *Client) send(method, path string, payload []byte, key string) ([]byte, error) {
	for attempt := 0; ; attempt++ {
		raw, retry, wait, err := c.once(method, path, payload, key)
		if !retry || attempt >= c.Retries {
			return raw, err
		}
		if wait <= 0 {
			wait = time.Duration(attempt+1) * 2 * time.Second
		}
		c.pause(wait)
	}
}

func (c *Client) pause(d time.Duration) {
	if c.sleep != nil {
		c.sleep(d)
		return
	}
	time.Sleep(d)
}

// once sends the request one time: the 2xx body or the error, and whether (and after how long) to try again.
func (c *Client) once(method, path string, payload []byte, key string) ([]byte, bool, time.Duration, error) {
	var rd io.Reader
	if payload != nil {
		rd = bytes.NewReader(payload)
	}
	req, err := http.NewRequest(method, c.BaseURL+path, rd)
	if err != nil {
		return nil, false, 0, err
	}
	if c.Token != "" { // a sign-in starts without one
		req.Header.Set("Authorization", "Bearer "+c.Token)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "shawsec-cli")
	if payload != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	if key != "" {
		req.Header.Set("Idempotency-Key", key)
	}
	safe := method == http.MethodGet || key != "" // a retry can't record anything twice
	resp, err := c.HTTP.Do(req)
	if err != nil {
		var re *redirectError
		var ne net.Error
		timeout := errors.As(err, &ne) && ne.Timeout()
		retry := safe && !errors.As(err, &re) && !timeout
		what := method + " " + strings.SplitN(path, "?", 2)[0]
		if method == http.MethodPost {
			what = "upload"
		}
		return nil, retry, 0, fmt.Errorf("%s: %w", what, err)
	}
	defer func() { _ = resp.Body.Close() }()
	c.warn(resp.Header)
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode < 300 {
		return raw, false, 0, nil
	}
	retry := false
	switch resp.StatusCode {
	case http.StatusTooManyRequests, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		retry = safe
	case http.StatusConflict: // the same upload is still running: ask again, and get its answer when it is done
		retry = key != "" && resp.Header.Get("Retry-After") != ""
	}
	return nil, retry, retryAfter(resp.Header), apiErrorOf(resp.StatusCode, raw)
}

// retryAfter is the Retry-After header in seconds (at most 30); 0 when absent.
func retryAfter(h http.Header) time.Duration {
	n, err := strconv.Atoi(strings.TrimSpace(h.Get("Retry-After")))
	if err != nil || n < 0 {
		return 0
	}
	return time.Duration(min(n, 30)) * time.Second
}

// apiErrorOf reads an error answer: /api/v1's Status {detail, reason, errors}, or anything else as text.
func apiErrorOf(status int, raw []byte) *APIError {
	e := &APIError{Status: status}
	var st struct {
		Detail any          `json:"detail"`
		Reason string       `json:"reason"`
		Errors []FieldError `json:"errors"`
	}
	if json.Unmarshal(raw, &st) != nil || (st.Detail == nil && len(st.Errors) == 0) {
		e.Detail = strings.TrimSpace(string(raw))
		return e
	}
	e.Reason, e.Errors = st.Reason, st.Errors
	switch d := st.Detail.(type) {
	case string:
		e.Detail = d
	case nil:
	default:
		b, _ := json.Marshal(d)
		e.Detail = string(b)
	}
	for _, f := range st.Errors {
		field := strings.TrimSpace(f.Location + " " + f.Message)
		if field == "" || strings.Contains(e.Detail, field) {
			continue
		}
		if e.Detail != "" {
			e.Detail += "; "
		}
		e.Detail += field
	}
	return e
}

// warningRe is an RFC 7234 Warning value: code, agent, "quoted text" (Kubernetes sends 299 - "text").
var warningRe = regexp.MustCompile(`^\d{3}\s+\S+\s+"((?:[^"\\]|\\.)*)"`)

// warn prints the answer's Warning headers to Warnings, as kubectl does ("Warning: text"), each text once.
func (c *Client) warn(h http.Header) {
	vals := h.Values("Warning")
	if len(vals) == 0 || c.Warnings == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.warned == nil {
		c.warned = map[string]bool{}
	}
	for _, v := range vals {
		text := strings.TrimSpace(v)
		if m := warningRe.FindStringSubmatch(text); m != nil {
			text = strings.NewReplacer(`\"`, `"`, `\\`, `\`).Replace(m[1])
		}
		if text == "" || c.warned[text] {
			continue
		}
		c.warned[text] = true
		_, _ = fmt.Fprintln(c.Warnings, "Warning:", text)
	}
}

// newKey is a fresh Idempotency-Key: a random UUID (version 4).
func newKey() string {
	var b [16]byte
	_, _ = rand.Read(b[:])
	b[6] = b[6]&0x0f | 0x40
	b[8] = b[8]&0x3f | 0x80
	h := hex.EncodeToString(b[:])
	return h[:8] + "-" + h[8:12] + "-" + h[12:16] + "-" + h[16:20] + "-" + h[20:]
}

// body writes a JSON object whose values are strings or JSON sent as it is (an SBOM keeps its bytes).
type body struct {
	buf bytes.Buffer
}

func (b *body) key(k string) {
	if b.buf.Len() == 0 {
		b.buf.WriteByte('{')
	} else {
		b.buf.WriteByte(',')
	}
	q, _ := json.Marshal(k)
	b.buf.Write(q)
	b.buf.WriteByte(':')
}

func (b *body) str(k, v string) {
	b.key(k)
	q, _ := json.Marshal(v)
	b.buf.Write(q)
}

// raw adds a value that is already JSON (checked by the caller).
func (b *body) raw(k string, v []byte) {
	b.key(k)
	b.buf.Write(v)
}

func (b *body) bytes() []byte {
	if b.buf.Len() == 0 {
		return []byte("{}")
	}
	return append(b.buf.Bytes(), '}')
}

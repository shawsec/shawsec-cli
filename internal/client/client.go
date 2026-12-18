// Package client talks to the ShawSec API.
package client

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"
)

type Client struct {
	BaseURL string
	Token   string
	HTTP    *http.Client
}

func New(baseURL, token string) *Client {
	return &Client{
		BaseURL: strings.TrimRight(baseURL, "/"),
		Token:   token,
		HTTP:    &http.Client{Timeout: 5 * time.Minute, CheckRedirect: noDowngrade},
	}
}

// noDowngrade refuses a redirect from https to http, which would send the token in clear text.
// (Go already drops the Authorization header on a redirect to another host.)
func noDowngrade(req *http.Request, via []*http.Request) error {
	if len(via) >= 5 {
		return errors.New("too many redirects")
	}
	if via[0].URL.Scheme == "https" && req.URL.Scheme != "https" {
		return errors.New("refusing a redirect from https to " + req.URL.Scheme)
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
// (--product, from when projects sat inside products): when set, it is sent as the legacy "product" field with
// Project as the sub-project inside it, and the server maps the pair to one project slug (see Slug).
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

// fields is how the ref is sent, as form fields or query parameters.
func (r Ref) fields() map[string]string {
	if r.Product == "" {
		return map[string]string{"project": r.Project}
	}
	f := map[string]string{"product": r.Product}
	if r.Project != "" {
		f["project"] = r.Project
	}
	return f
}

func (r Ref) query() url.Values {
	q := url.Values{}
	for k, v := range r.fields() {
		q.Set(k, v)
	}
	return q
}

type PushInput struct {
	Ref
	Version     string
	File        string
	ProjectName string   // display name, used when the project is created
	Kind        string   // software | firmware | mobile | device
	Secrets     []byte   // JSON list of secret findings (no values), sent when secret scanning is on
	Dockerfiles []string // Dockerfile/Containerfile paths found in the repository, for the project's scan policy
	Source      any      // where it was built (source.Info), sent as JSON; nil: not sent
	IaC         []byte   // JSON list of {path, text}: infrastructure-as-code files, secrets masked; nil: not sent
}

type PushResult struct {
	ReleaseID      string `json:"release_id"`
	ProjectID      string `json:"project_id"`
	Status         string `json:"status"`
	ProjectCreated bool   `json:"project_created"`
}

// APIError carries the HTTP status and the API's "detail" message.
type APIError struct {
	Status int
	Detail string
}

func (e *APIError) Error() string {
	return fmt.Sprintf("ShawSec API returned %d: %s", e.Status, e.Detail)
}

func (c *Client) PushSBOM(in PushInput) (*PushResult, error) {
	fields := in.Ref.fields()
	fields["version"], fields["kind"] = in.Version, in.Kind
	if in.ProjectName != "" {
		if in.Product != "" {
			fields["product_name"] = in.ProjectName // the deprecated form, as older CLIs sent it
		} else {
			fields["project_name"] = in.ProjectName
		}
	}
	if in.Dockerfiles != nil {
		b, _ := json.Marshal(in.Dockerfiles)
		fields["dockerfiles"] = string(b)
	}
	raw, err := c.upload("/v1/ingest/sbom", fields, in)
	if err != nil {
		return nil, err
	}
	var out PushResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("unexpected response: %w", err)
	}
	return &out, nil
}

func (c *Client) getJSON(path string, q url.Values, out any) error {
	u := c.BaseURL + path
	if len(q) > 0 {
		u += "?" + q.Encode()
	}
	req, err := http.NewRequest(http.MethodGet, u, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("User-Agent", "shawsec-cli")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return fmt.Errorf("GET %s: %w", path, err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return &APIError{Status: resp.StatusCode, Detail: detail(raw)}
	}
	return json.Unmarshal(raw, out)
}

// SecretPolicy fetches a project's secret-scanning policy into out.
func (c *Client) SecretPolicy(ref Ref, out any) error {
	return c.getJSON("/v1/secret-scanning", ref.query(), out)
}

// ScanPolicy is how a project is scanned, set in ShawSec (project settings > Scan policy).
type ScanPolicy struct {
	Dockerfile        string   `json:"dockerfile"`         // the Dockerfile of the image that ships
	IgnoreDockerfiles []string `json:"ignore_dockerfiles"` // patterns
	IgnorePaths       []string `json:"ignore_paths"`       // patterns, for source scans
	Gate              string   `json:"gate"`               // off | exploited | critical_fixable
}

// CIPolicy is everything the CLI reads before scanning and uploading. Secrets decodes into secrets.Policy.
type CIPolicy struct {
	Scan        ScanPolicy      `json:"scan"`
	Secrets     json.RawMessage `json:"secrets"`
	LicenseMode string          `json:"license_mode"` // off | warn | fail
	IacMode     string          `json:"iac_mode"`     // off | warn | fail: not off sends the infrastructure-as-code files
}

// WaitsForGate is whether the build waits for ShawSec's verdict: a vulnerability gate, or licences or
// infrastructure as code set to fail the build.
func (p CIPolicy) WaitsForGate() bool {
	return (p.Scan.Gate != "" && p.Scan.Gate != "off") || p.LicenseMode == "fail" || p.IacMode == "fail"
}

// Policy fetches the project's CI policy. An older ShawSec without /v1/ci/policy gets the defaults plus
// its secret-scanning policy.
func (c *Client) Policy(ref Ref) (*CIPolicy, error) {
	var out CIPolicy
	err := c.getJSON("/v1/ci/policy", ref.query(), &out)
	var apiErr *APIError
	if errors.As(err, &apiErr) && apiErr.Status == 404 {
		var raw json.RawMessage
		if err := c.SecretPolicy(ref, &raw); err != nil {
			return nil, err
		}
		return &CIPolicy{Scan: ScanPolicy{Gate: "off"}, Secrets: raw}, nil
	}
	if err != nil {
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
	if err := c.getJSON("/v1/releases/"+url.PathEscape(releaseID)+"/gate", nil, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

func detail(raw []byte) string {
	var e struct {
		Detail any `json:"detail"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Detail != nil {
		if s, ok := e.Detail.(string); ok {
			return s
		}
		b, _ := json.Marshal(e.Detail)
		return string(b)
	}
	return strings.TrimSpace(string(raw))
}

// BranchResult is ShawSec's answer to a branch scan: pending (kept), or skipped (not the project's watched branch).
type BranchResult struct {
	Status string `json:"status"`
	Detail string `json:"detail"`
	ScanID string `json:"scan_id"`
	Branch string `json:"branch"`
}

// PushBranch uploads a scan of a push to a branch. It is not a release: ShawSec keeps it only for the project's
// watched branch, to confirm merged fixes before they ship.
func (c *Client) PushBranch(in PushInput, branch string) (*BranchResult, error) {
	fields := in.Ref.fields()
	fields["branch"] = branch
	raw, err := c.upload("/v1/ingest/branch", fields, in)
	if err != nil {
		return nil, err
	}
	var out BranchResult
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, fmt.Errorf("unexpected response: %w", err)
	}
	return &out, nil
}

// upload posts the SBOM file with form fields (plus the secrets report and source, when set) and returns the body.
func (c *Client) upload(path string, fields map[string]string, in PushInput) ([]byte, error) {
	f, err := os.Open(in.File)
	if err != nil {
		return nil, fmt.Errorf("open SBOM: %w", err)
	}
	defer f.Close()
	if in.Secrets != nil {
		fields["secrets"] = string(in.Secrets)
	}
	if in.Source != nil {
		b, _ := json.Marshal(in.Source)
		fields["source"] = string(b)
	}
	var body bytes.Buffer
	w := multipart.NewWriter(&body)
	for k, v := range fields {
		if v != "" {
			_ = w.WriteField(k, v)
		}
	}
	part, err := w.CreateFormFile("file", filepath.Base(in.File))
	if err != nil {
		return nil, err
	}
	if _, err := io.Copy(part, f); err != nil {
		return nil, err
	}
	if in.IaC != nil {
		part, err := w.CreateFormFile("iac", "iac.json")
		if err != nil {
			return nil, err
		}
		if _, err := part.Write(in.IaC); err != nil {
			return nil, err
		}
	}
	if err := w.Close(); err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, c.BaseURL+path, &body)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Authorization", "Bearer "+c.Token)
	req.Header.Set("Content-Type", w.FormDataContentType())
	req.Header.Set("User-Agent", "shawsec-cli")
	resp, err := c.HTTP.Do(req)
	if err != nil {
		return nil, fmt.Errorf("upload: %w", err)
	}
	defer resp.Body.Close()
	raw, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode >= 300 {
		return nil, &APIError{Status: resp.StatusCode, Detail: detail(raw)}
	}
	return raw, nil
}

package client

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

func TestPushSBOM(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/ingest/sbom" || r.Header.Get("Authorization") != "Bearer shs_test" {
			w.WriteHeader(http.StatusUnauthorized)
			_, _ = w.Write([]byte(`{"detail":"Not authenticated"}`))
			return
		}
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Fatal(err)
		}
		if r.FormValue("project") != "ledger-pos" || r.FormValue("project_name") != "Ledger POS" || r.FormValue("version") != "5.2.0" ||
			r.FormValue("product") != "" {
			t.Errorf("unexpected fields: %v", r.MultipartForm.Value)
		}
		if _, _, err := r.FormFile("file"); err != nil {
			t.Errorf("file missing: %v", err)
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(PushResult{ReleaseID: "r1", ProjectID: "p1", Status: "pending", ProjectCreated: true})
	}))
	defer srv.Close()

	file := filepath.Join(t.TempDir(), "bom.json")
	_ = os.WriteFile(file, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`), 0o600)

	res, err := New(srv.URL, "shs_test").PushSBOM(PushInput{Ref: Ref{Project: "ledger-pos"}, ProjectName: "Ledger POS", Version: "5.2.0", File: file, Kind: "software"})
	if err != nil || res.ReleaseID != "r1" || res.ProjectID != "p1" || !res.ProjectCreated {
		t.Fatalf("got %+v, %v", res, err)
	}

	_, err = New(srv.URL, "shs_wrong").PushSBOM(PushInput{Ref: Ref{Project: "x"}, Version: "1", File: file})
	apiErr, ok := err.(*APIError)
	if !ok || apiErr.Status != 401 || apiErr.Detail != "Not authenticated" {
		t.Fatalf("want 401 APIError, got %v", err)
	}
}

// The deprecated --product form is sent as the legacy fields, for the server to map.
func TestPushSBOMLegacyProduct(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if err := r.ParseMultipartForm(1 << 20); err != nil {
			t.Fatal(err)
		}
		if r.FormValue("product") != "ledger-pos" || r.FormValue("project") != "firmware" || r.FormValue("product_name") != "Ledger POS" ||
			r.FormValue("project_name") != "" {
			t.Errorf("unexpected fields: %v", r.MultipartForm.Value)
		}
		w.WriteHeader(http.StatusAccepted)
		_ = json.NewEncoder(w).Encode(PushResult{ReleaseID: "r1", ProjectID: "p1", Status: "pending"})
	}))
	defer srv.Close()
	file := filepath.Join(t.TempDir(), "bom.json")
	_ = os.WriteFile(file, []byte(`{"bomFormat":"CycloneDX","specVersion":"1.6","components":[]}`), 0o600)
	in := PushInput{Ref: Ref{Product: "ledger-pos", Project: "firmware"}, ProjectName: "Ledger POS", Version: "1", File: file}
	if _, err := New(srv.URL, "shs_test").PushSBOM(in); err != nil {
		t.Fatal(err)
	}
}

func TestRefSlugAndQuery(t *testing.T) {
	for _, c := range []struct {
		ref  Ref
		slug string
		q    string
	}{
		{Ref{Project: "ledger-pos"}, "ledger-pos", "project=ledger-pos"},
		{Ref{Product: "ledger-pos"}, "ledger-pos", "product=ledger-pos"},
		{Ref{Product: "ledger-pos", Project: "main"}, "ledger-pos", "product=ledger-pos&project=main"},
		{Ref{Product: "ledger-pos", Project: "firmware"}, "ledger-pos-firmware", "product=ledger-pos&project=firmware"},
	} {
		if got := c.ref.Slug(); got != c.slug {
			t.Errorf("%+v: slug %q, want %q", c.ref, got, c.slug)
		}
		if got := c.ref.query().Encode(); got != c.q {
			t.Errorf("%+v: query %q, want %q", c.ref, got, c.q)
		}
	}
}

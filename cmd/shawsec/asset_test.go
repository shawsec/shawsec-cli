package main

import (
	"flag"
	"io"
	"os"
	"path/filepath"
	"testing"
)

func TestAssetRef(t *testing.T) {
	parse := func(args ...string) (*flag.FlagSet, string, string, string) {
		fs := flag.NewFlagSet("push", flag.ContinueOnError)
		fs.SetOutput(io.Discard)
		a := fs.String("asset", "", "")
		p := fs.String("project", "", "")
		q := fs.String("product", "", "")
		if err := fs.Parse(args); err != nil {
			t.Fatal(err)
		}
		return fs, *a, *p, *q
	}
	t.Setenv("SHAWSEC_PROJECT", "")
	t.Setenv("SHAWSEC_PRODUCT", "")
	for _, tc := range []struct {
		args []string
		env  map[string]string
		want string
	}{
		{[]string{"--asset", "ledger-pos"}, nil, "ledger-pos"},
		{[]string{"--asset", "ledger-pos", "--project", "old"}, nil, "ledger-pos"},
		{[]string{"--project", "old"}, nil, "old"},
		{nil, map[string]string{"SHAWSEC_PROJECT": "from-env"}, "from-env"},
		{[]string{"--product", "router", "--project", "fw"}, nil, "router-fw"},
		{nil, map[string]string{"SHAWSEC_PRODUCT": "router"}, "router"},
		{nil, nil, ""},
	} {
		for k, v := range tc.env {
			t.Setenv(k, v)
		}
		fs, a, p, q := parse(tc.args...)
		if got := assetRef(fs, a, p, q).Slug(); got != tc.want {
			t.Errorf("%v %v: %q, want %q", tc.args, tc.env, got, tc.want)
		}
		for k := range tc.env {
			t.Setenv(k, "")
		}
	}
}

// TestImageSBOM: an image's SBOM (CycloneDX metadata.component.type container) sends no dependency files.
func TestImageSBOM(t *testing.T) {
	dir := t.TempDir()
	for name, want := range map[string]bool{
		`{"metadata":{"component":{"type":"container","name":"app"}},"components":[]}`:   true,
		`{"metadata":{"component":{"type":"application","name":"app"}},"components":[]}`: false,
		`{"components":[]}`: false,
		`not json`:          false,
	} {
		p := filepath.Join(dir, "bom.json")
		if err := os.WriteFile(p, []byte(name), 0o600); err != nil {
			t.Fatal(err)
		}
		if imageSBOM(p) != want {
			t.Errorf("%s: want %v", name, want)
		}
	}
	if imageSBOM(filepath.Join(dir, "none.json")) {
		t.Error("a missing file")
	}
}

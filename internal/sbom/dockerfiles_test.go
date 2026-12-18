package sbom

import (
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func TestFindDockerfiles(t *testing.T) {
	root := t.TempDir()
	for _, f := range []string{"Dockerfile.prod", "Dockerfile.dev", "api/Containerfile", "deploy/worker.Dockerfile",
		"node_modules/pkg/Dockerfile", "docs/dockerfile-guide.md", "README.md"} {
		p := filepath.Join(root, f)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte("FROM alpine\n"), 0o644)
	}
	got := FindDockerfiles(root)
	want := []string{"Dockerfile.dev", "Dockerfile.prod", "api/Containerfile", "deploy/worker.Dockerfile"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestMatch(t *testing.T) {
	cases := []struct {
		pattern, path string
		want          bool
	}{
		{"Dockerfile.dev", "Dockerfile.dev", true},
		{"Dockerfile.dev", "api/Dockerfile.dev", true}, // no slash: any folder
		{"*.dev", "Dockerfile.dev", true},
		{"test/**", "test/e2e/Dockerfile", true},
		{"test/", "test/Dockerfile", true},
		{"test/*", "test/e2e/Dockerfile", false},
		{"tests/**", "src/tests/x.py", false},
		{"**/fixtures/**", "src/fixtures/a.json", true},
	}
	for _, c := range cases {
		if got := Match(c.pattern, c.path); got != c.want {
			t.Errorf("Match(%q, %q) = %v, want %v", c.pattern, c.path, got, c.want)
		}
	}
}

func TestPickDockerfile(t *testing.T) {
	found := []string{"Dockerfile.dev", "Dockerfile.prod", "test/Dockerfile"}
	if got, _ := PickDockerfile(found, "Dockerfile.prod", nil); got != "Dockerfile.prod" {
		t.Fatalf("policy choice: got %q", got)
	}
	if got, _ := PickDockerfile(found, "", []string{"Dockerfile.dev", "test/**"}); got != "Dockerfile.prod" {
		t.Fatalf("only one left after ignoring: got %q", got)
	}
	got, left := PickDockerfile(found, "", nil)
	if got != "" || len(left) != 3 {
		t.Fatalf("ambiguous: got %q, %v", got, left)
	}
	// the default: Dockerfile at the root, whatever else is there
	if got, _ := PickDockerfile([]string{"backend/Dockerfile", "Dockerfile", "frontend/Dockerfile"}, "", nil); got != "Dockerfile" {
		t.Fatalf("root default: got %q", got)
	}
}

func TestBaseImage(t *testing.T) {
	dir := t.TempDir()
	write := func(body string) string {
		p := filepath.Join(dir, "Dockerfile")
		_ = os.WriteFile(p, []byte(body), 0o644)
		return p
	}
	if got := BaseImage(write("FROM golang:1.23 AS build\nRUN go build\nFROM --platform=linux/amd64 gcr.io/distroless/static:nonroot\nCOPY --from=build /app /app\n")); got != "gcr.io/distroless/static:nonroot" {
		t.Fatalf("multi-stage: got %q", got)
	}
	if got := BaseImage(write("FROM node:22-alpine AS base\nFROM base AS deps\nRUN npm ci\nFROM deps\n")); got != "node:22-alpine" {
		t.Fatalf("stage chain: got %q", got)
	}
	if got := BaseImage(write("FROM golang AS b\nFROM scratch\n")); got != "" {
		t.Fatalf("scratch: got %q", got)
	}
}

package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteGitHub(t *testing.T) {
	dir := t.TempDir()
	out, sum := filepath.Join(dir, "out"), filepath.Join(dir, "sum")
	t.Setenv("GITHUB_OUTPUT", out)
	t.Setenv("GITHUB_STEP_SUMMARY", sum)
	writeGitHub(ghReport{Asset: "ledger-pos", Version: "v1.2.0\nevil=1", ReleaseID: "r1", Status: "ready", Gate: "failed", Secrets: 2})
	got, _ := os.ReadFile(out)
	want := "asset=ledger-pos\ngate=failed\nrelease-id=r1\nstatus=ready\nversion=v1.2.0 evil=1\n"
	if string(got) != want {
		t.Fatalf("outputs:\n%s", got)
	}
	s, _ := os.ReadFile(sum)
	if !strings.Contains(string(s), "| Build gate | ❌ Failed (2 secret(s) to fix) |") || !strings.Contains(string(s), "`ledger-pos`") {
		t.Fatalf("summary:\n%s", s)
	}
}

func TestWriteGitHubOutsideActions(t *testing.T) {
	t.Setenv("GITHUB_OUTPUT", "")
	t.Setenv("GITHUB_STEP_SUMMARY", "")
	writeGitHub(ghReport{Asset: "x"}) // writes nothing, and does not fail
}

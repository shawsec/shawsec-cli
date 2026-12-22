package main

import (
	"fmt"
	"os"
	"sort"
	"strings"
)

// ghReport is what a push did, for GitHub Actions: the step's outputs and the job summary (shawsec/scan-action
// reads them). Outside GitHub Actions nothing is written.
type ghReport struct {
	Asset     string
	Version   string
	ReleaseID string
	Status    string // the release's status: pending, processing, ready or failed
	Gate      string // off, passed, failed, timeout or error
	Secrets   int    // secrets that failed the build
}

// writeGitHub writes the report as the step's outputs and adds it to the job summary.
func writeGitHub(r ghReport) {
	writeGitHubOutputs(map[string]string{"asset": r.Asset, "version": r.Version, "release-id": r.ReleaseID,
		"status": r.Status, "gate": r.Gate})
	path := os.Getenv("GITHUB_STEP_SUMMARY")
	if path == "" {
		return
	}
	gate := map[string]string{"off": "Off", "passed": "✅ Passed", "failed": "❌ Failed", "timeout": "⏱ No verdict in time",
		"error": "⚠️ Could not be read"}[r.Gate]
	if r.Secrets > 0 {
		gate += fmt.Sprintf(" (%d secret(s) to fix)", r.Secrets)
	}
	md := "### ShawSec\n\n| | |\n|---|---|\n" +
		"| Asset | `" + oneLine(r.Asset) + "` |\n| Version | `" + oneLine(r.Version) + "` |\n" +
		"| Release | " + oneLine(r.Status) + " |\n| Build gate | " + gate + " |\n"
	appendFile(path, md+"\n")
}

// writeGitHubOutputs adds key=value lines to $GITHUB_OUTPUT, sorted, each value on one line.
func writeGitHubOutputs(kv map[string]string) {
	path := os.Getenv("GITHUB_OUTPUT")
	if path == "" {
		return
	}
	keys := make([]string, 0, len(kv))
	for k := range kv {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	var b strings.Builder
	for _, k := range keys {
		b.WriteString(k + "=" + oneLine(kv[k]) + "\n")
	}
	appendFile(path, b.String())
}

// oneLine keeps a value from spilling into the next output or table row.
func oneLine(s string) string {
	return strings.NewReplacer("\r", " ", "\n", " ", "|", "/", "`", "'").Replace(s)
}

// appendFile adds text to a file GitHub gave the step; a failure is only a note (the upload already happened).
func appendFile(path, text string) {
	f, err := os.OpenFile(path, os.O_APPEND|os.O_WRONLY|os.O_CREATE, 0o600)
	if err == nil {
		_, err = f.WriteString(text)
		if cerr := f.Close(); err == nil {
			err = cerr
		}
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "note: could not write the GitHub Actions outputs:", err)
	}
}

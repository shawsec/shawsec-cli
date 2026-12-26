// Package manifests finds where a repository declares its dependencies (.csproj, package.json, requirements.txt,
// pyproject.toml, Pipfile, go.mod, pom.xml, build.gradle, Gemfile, Cargo.toml, composer.json…) for ShawSec to read.
// Files are read, secrets in them masked, and sent with the upload; ShawSec keeps only the lines that name a package
// (whether a vulnerable package is the repository's own choice, and the line its upgrade changes), never the files.
package manifests

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/shawsec/shawsec-cli/internal/iac"
	"github.com/shawsec/shawsec-cli/internal/secrets"
)

const (
	MaxFiles = 400
	MaxFile  = 500_000
	MaxTotal = 4_000_000
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true, "bin": true,
	"obj": true, ".gradle": true, ".idea": true, ".vscode": true, "target": true, "dist": true, "build": true,
	".terraform": true, "bower_components": true,
}

var reqFile = regexp.MustCompile(`^(requirements|constraints)[\w.-]*\.(txt|in)$`)

// Is reports whether a file name is a dependency file ShawSec reads.
func Is(name string) bool {
	n := strings.ToLower(name)
	switch filepath.Ext(n) {
	case ".csproj", ".fsproj", ".vbproj":
		return true
	}
	switch n {
	case "directory.packages.props", "directory.build.props", "packages.config", "package.json", "composer.json",
		"pyproject.toml", "pipfile", "go.mod", "pom.xml", "build.gradle", "build.gradle.kts", "libs.versions.toml",
		"gemfile", "cargo.toml":
		return true
	}
	return reqFile.MatchString(n)
}

// Find returns the dependency files under root, secrets masked, at most MaxFiles and MaxTotal bytes. skip lists path
// patterns to leave out (the policy's ignore_paths, matched by match).
func Find(root string, skip []string, match func(pattern, path string) bool) []iac.File {
	var out []iac.File
	total := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || len(out) >= MaxFiles || total >= MaxTotal {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.HasPrefix(d.Name(), ".") || strings.Count(rel, "/") >= 10) {
				return filepath.SkipDir
			}
			return nil
		}
		if !d.Type().IsRegular() || !Is(d.Name()) {
			return nil
		}
		for _, pat := range skip {
			if match != nil && match(pat, rel) {
				return nil
			}
		}
		if info, err := d.Info(); err != nil || info.Size() > MaxFile || total+int(info.Size()) > MaxTotal {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(raw[:min(len(raw), 8000)], 0) >= 0 {
			return nil
		}
		total += len(raw)
		out = append(out, iac.File{Path: rel, Text: string(secrets.Redact(raw))})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

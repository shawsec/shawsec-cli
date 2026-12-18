// Package iac finds a repository's infrastructure as code (Terraform, OpenTofu, Terragrunt, Kubernetes manifests, Helm
// charts, CloudFormation, Pulumi YAML, Ansible, Azure Bicep and ARM templates) for ShawSec to check. Files are read, secrets in them masked, and sent with the upload; ShawSec keeps
// only what it found, never the files. Nothing is planned, applied or run.
package iac

import (
	"bytes"
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"github.com/shawsec/shawsec-cli/internal/secrets"
)

const (
	MaxFiles = 300
	MaxFile  = 300_000
	MaxTotal = 6_000_000
)

var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true,
	".terraform": true, ".terragrunt-cache": true, ".gradle": true, ".idea": true, ".vscode": true, "target": true,
	".github": true, "dist": true, "build": true,
}

var notInfra = map[string]bool{"package.json": true, "package-lock.json": true, "tsconfig.json": true, "composer.json": true}

// hint matches YAML or JSON that is a Kubernetes manifest, a CloudFormation or ARM template, or an Ansible playbook.
var hint = regexp.MustCompile(`(?m)^\s*apiVersion\s*:|AWSTemplateFormatVersion|["']?Type["']?\s*:\s*["']?AWS::|` +
	`deploymentTemplate\.json|^\s*-?\s*(hosts|tasks|import_playbook)\s*:|ansible\.builtin\.`)

// tgHint matches Terragrunt configuration in a .hcl file.
var tgHint = regexp.MustCompile(`(?m)^\s*(remote_state|include|inputs\s*=|terraform\s*\{)`)

// byName are files sent for their name alone: Helm charts, Pulumi projects and stacks, Ansible Galaxy requirements.
var byName = regexp.MustCompile(`^(chart\.yaml|pulumi(\.[\w-]+)?\.ya?ml|requirements\.ya?ml)$`)
var valuesName = regexp.MustCompile(`^values[\w.-]*\.ya?ml$`)

// File is one file as sent to ShawSec.
type File struct {
	Path string `json:"path"`
	Text string `json:"text"`
}

// Find returns the infrastructure-as-code files under root, secrets masked, at most MaxFiles and MaxTotal bytes.
// skip lists path patterns to leave out (the policy's ignore_paths, matched by match).
func Find(root string, skip []string, match func(pattern, path string) bool) []File {
	var out []File
	total := 0
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil || len(out) >= MaxFiles || total >= MaxTotal {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || strings.Count(rel, "/") >= 8) {
				return filepath.SkipDir
			}
			return nil
		}
		name := strings.ToLower(d.Name())
		if !d.Type().IsRegular() || notInfra[name] || strings.HasSuffix(name, "-lock.json") {
			return nil
		}
		ext := filepath.Ext(name)
		hcl := ext == ".tf" || ext == ".tofu" // Terraform and OpenTofu
		always := hcl || ext == ".bicep" || name == "terragrunt.hcl" || byName.MatchString(name) ||
			// a Helm chart's values, next to its Chart.yaml
			(valuesName.MatchString(name) && exists(filepath.Join(filepath.Dir(p), "Chart.yaml")))
		if !always && ext != ".yaml" && ext != ".yml" && ext != ".json" && ext != ".template" && ext != ".hcl" {
			return nil
		}
		if name == ".terraform.lock.hcl" {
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
		head := raw[:min(len(raw), 50_000)]
		if !always && ((ext == ".hcl" && !tgHint.Match(head)) || (ext != ".hcl" && !hint.Match(head))) {
			return nil
		}
		total += len(raw)
		out = append(out, File{Path: rel, Text: string(secrets.Redact(raw))})
		return nil
	})
	sort.Slice(out, func(i, j int) bool { return out[i].Path < out[j].Path })
	return out
}

// JSON is the files as the upload sends them; nil when there are none.
func JSON(files []File) []byte {
	if len(files) == 0 {
		return nil
	}
	b, _ := json.Marshal(files)
	return b
}

func exists(p string) bool {
	_, err := os.Stat(p)
	return err == nil
}

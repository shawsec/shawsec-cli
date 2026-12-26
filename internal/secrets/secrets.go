// Package secrets finds credentials committed to a source tree. Only the rule, place, a masked preview,
// a one-way fingerprint and the lines around it, with every secret found in the file masked, leave the machine:
// never the secret itself.
package secrets

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

type rule struct {
	id         string
	re         *regexp.Regexp
	group      int               // capture group holding the secret (0: whole match)
	minEntropy float64           // for loose rules: skip low-randomness values such as "password123"
	loose      bool              // value-based rule: skip placeholders like changeme, ${VAR}, <token>
	minLen     int               // skip shorter values (the organization's own patterns: 8)
	valid      func(string) bool // a value the pattern finds must pass it too (a ShawSec token's checksum)
}

// Rules, most specific first; each line reports at most one secret per rule.
var rules = []rule{
	{id: "private-key", re: regexp.MustCompile(`-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP |ENCRYPTED )?PRIVATE KEY(?: BLOCK)?-----`)},
	{id: "aws-access-key-id", re: regexp.MustCompile(`\b((?:AKIA|ASIA|ABIA|ACCA)[0-9A-Z]{16})\b`), group: 1},
	{id: "aws-secret-access-key", re: regexp.MustCompile(`(?i)aws.{0,20}(?:secret|private).{0,20}[=:]\s*["']?([A-Za-z0-9/+]{40})\b`), group: 1, minEntropy: 3.5},
	{id: "github-token", re: regexp.MustCompile(`\b((?:gh[pousr]_[A-Za-z0-9]{36,255})|github_pat_[A-Za-z0-9_]{60,255})\b`), group: 1},
	{id: "gitlab-token", re: regexp.MustCompile(`\b(glpat-[A-Za-z0-9_-]{20,})\b`), group: 1},
	{id: "slack-token", re: regexp.MustCompile(`\b(xox[abposr]-[A-Za-z0-9-]{10,})\b`), group: 1},
	{id: "slack-webhook", re: regexp.MustCompile(`https://hooks\.slack\.com/services/[A-Za-z0-9_/]{20,}`)},
	{id: "stripe-secret-key", re: regexp.MustCompile(`\b((?:sk|rk)_live_[0-9A-Za-z]{20,})\b`), group: 1},
	{id: "google-api-key", re: regexp.MustCompile(`\b(AIza[0-9A-Za-z_-]{35})\b`), group: 1},
	{id: "openai-api-key", re: regexp.MustCompile(`\b(sk-(?:proj-|svcacct-)?[A-Za-z0-9_-]{40,})\b`), group: 1, minEntropy: 3.5},
	{id: "anthropic-api-key", re: regexp.MustCompile(`\b(sk-ant-[A-Za-z0-9_-]{40,})\b`), group: 1},
	{id: "npm-token", re: regexp.MustCompile(`\b(npm_[A-Za-z0-9]{36})\b`), group: 1},
	{id: "sendgrid-api-key", re: regexp.MustCompile(`\b(SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43})\b`), group: 1},
	{id: "shawsec-token", re: regexp.MustCompile(`\b((?:shs|shsd|shsk)_(?:[0-9A-Za-z]{46}|[A-Za-z0-9_-]{43}))(?:$|[^\w-])`), group: 1, valid: shawsecToken},
	{id: "jwt", re: regexp.MustCompile(`\b(eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{16,})\b`), group: 1},
	// user:password@host in a URL (database and broker connection strings)
	{id: "password-in-url", re: regexp.MustCompile(`\b[a-z][a-z0-9+.-]{1,20}://[^\s:/@"']{1,64}:([^\s:/@"']{4,128})@[^\s/"']+`), group: 1, minEntropy: 2.5, loose: true},
	// NAME=value where the name says it is a secret: .env files, YAML, JSON, shell
	{id: "generic-secret", re: regexp.MustCompile(`(?i)\b[A-Z0-9_.-]*(?:PASSWORD|PASSWD|PWD|SECRET|TOKEN|API_?KEY|ACCESS_?KEY|PRIVATE_?KEY|AUTH_?KEY|CLIENT_?SECRET)[A-Z0-9_.-]*["']?\s*[:=]\s*["']?([^\s"',;]{8,200})`), group: 1, minEntropy: 3.0, loose: true},
}

var placeholder = regexp.MustCompile(`(?i)example|changeme|change_me|change-me|placeholder|your[_-]|xxxx|\*\*\*|redacted|dummy|sample|\$\{|\{\{|<[^>]*>|^\$[A-Z_]+$|^%[A-Z_]+%$|^(true|false|null|none|undefined)$`)

// Skipped folders and files: dependencies, build output, VCS data, lock files full of hashes.
var skipDirs = map[string]bool{".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true,
	"__pycache__": true, "dist": true, "build": true, "target": true, ".gradle": true, "bin": true, "obj": true,
	".terraform": true, ".next": true, ".idea": true}
var skipFiles = map[string]bool{"package-lock.json": true, "yarn.lock": true, "pnpm-lock.yaml": true, "go.sum": true,
	"Cargo.lock": true, "poetry.lock": true, "composer.lock": true, "Gemfile.lock": true, "packages.lock.json": true}
var skipExt = map[string]bool{".png": true, ".jpg": true, ".jpeg": true, ".gif": true, ".ico": true, ".pdf": true,
	".zip": true, ".gz": true, ".tar": true, ".jar": true, ".so": true, ".dll": true, ".exe": true, ".woff": true,
	".woff2": true, ".ttf": true, ".mp4": true, ".svg": true, ".lock": true, ".sum": true, ".min.js": true}

const maxFile = 2 << 20

// Finding is one secret, ready to report: the value itself stays unexported and is never serialized.
type Finding struct {
	Rule        string   `json:"rule"`
	File        string   `json:"file"`
	Line        int      `json:"line"`
	Fingerprint string   `json:"fingerprint"`
	Preview     string   `json:"preview"`
	Context     *Context `json:"context,omitempty"`
	value       string   // only while scanning, to mask it in the context; never serialized
}

// Context is the code around a secret, for people fixing it: up to ContextLines lines before and after, with
// every secret found in the file masked (Mask) and private-key blocks blanked. Span is where the masked secret
// sits on its own line ([start, end) in characters).
type Context struct {
	Start int      `json:"start"`
	Lines []string `json:"lines"`
	Span  []int    `json:"span,omitempty"`
}

// ContextLines is how many lines of code are kept on each side of a secret. 0 sends no code
// (SHAWSEC_SECRET_CODE=off).
var ContextLines = 5

// Mask shows a secret as its first 4 and last 2 characters with dots between, as the preview does; short ones as dots.
func Mask(v string) string {
	r := []rune(v)
	if len(r) < 12 {
		return "••••••••"
	}
	n := len(r) - 6
	if n < 4 {
		n = 4
	}
	if n > 24 {
		n = 24
	}
	return string(r[:4]) + strings.Repeat("•", n) + string(r[len(r)-2:])
}

var pemBegin = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)
var pemEnd = regexp.MustCompile(`-----END [A-Z ]*PRIVATE KEY(?: BLOCK)?-----`)

// withContext adds each finding's surrounding lines, masked. values holds every secret value found in the file.
func withContext(found []Finding, values []string, raw []byte) {
	if ContextLines <= 0 || len(found) == 0 {
		return
	}
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	// lines inside a private key block are blanked: the rule matches only the header
	inKey := make([]bool, len(lines))
	open := false
	for i, l := range lines {
		if pemBegin.MatchString(l) {
			open = true
			continue
		}
		if pemEnd.MatchString(l) {
			open = false
			continue
		}
		inKey[i] = open
	}
	sorted := append([]string(nil), values...)
	sort.Slice(sorted, func(i, j int) bool { return len(sorted[i]) > len(sorted[j]) })
	maskLine := func(i int) string {
		if inKey[i] {
			return "••••••••••••••••••••••••••••••••"
		}
		// mask first, then shorten: cutting first could split a secret so the cut-off part is no longer
		// recognised and goes out unmasked
		l := lines[i]
		for _, v := range sorted {
			l = strings.ReplaceAll(l, v, Mask(v))
		}
		if r := []rune(l); len(r) > 400 {
			l = string(r[:400])
		}
		return l
	}
	for k := range found {
		f := &found[k]
		first := max(1, f.Line-ContextLines)
		last := min(len(lines), f.Line+ContextLines)
		ctx := &Context{Start: first}
		for n := first; n <= last; n++ {
			ctx.Lines = append(ctx.Lines, maskLine(n-1))
		}
		if v := f.value; v != "" && f.Line-1 < len(lines) {
			own := lines[f.Line-1]
			if len(own) > 400 {
				own = own[:400]
			}
			if i := strings.Index(own, v); i >= 0 {
				before := maskLine(f.Line - 1)
				// the masked value starts where the masked text before it ends
				prefix := own[:i]
				for _, o := range sorted {
					prefix = strings.ReplaceAll(prefix, o, Mask(o))
				}
				start := len([]rune(prefix))
				if br := []rune(before); start <= len(br) && strings.HasPrefix(string(br[start:]), Mask(v)) {
					ctx.Span = []int{start, start + len([]rune(Mask(v)))}
				}
			}
		}
		f.value = ""
		f.Context = ctx
	}
}

// Scan walks root and returns the secrets it finds, sorted by file and line. skip lists extra paths
// (relative to root) to leave out, such as the SBOM file being uploaded.
func Scan(root string, skip ...string) ([]Finding, error) {
	found, _, err := ScanIgnoring(root, IgnoreSet{}, skip...)
	return found, err
}

// ScanIgnoring is Scan leaving out what the repository's .shawsecignore lists (a folder it covers is not walked).
// ignored counts the files left out that way.
func ScanIgnoring(root string, ignore IgnoreSet, skip ...string) (found []Finding, ignored int, err error) {
	skipSet := map[string]bool{}
	for _, s := range skip {
		if rel, err := filepath.Rel(root, s); err == nil {
			skipSet[filepath.ToSlash(rel)] = true
		}
	}
	var out []Finding
	err = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, p)
		rel = filepath.ToSlash(rel)
		if d.IsDir() {
			if p != root && (skipDirs[d.Name()] || !ignore.Empty() && ignore.Ignored(rel+"/")) {
				return filepath.SkipDir
			}
			return nil
		}
		if !ignore.Empty() && ignore.Ignored(rel) {
			ignored++
			return nil
		}
		lower := strings.ToLower(d.Name())
		if skipSet[rel] || skipFiles[d.Name()] || skipExt[filepath.Ext(lower)] || strings.HasSuffix(lower, ".min.js") || !d.Type().IsRegular() {
			return nil
		}
		if info, err := d.Info(); err != nil || info.Size() > maxFile {
			return nil
		}
		raw, err := os.ReadFile(p)
		if err != nil || bytes.IndexByte(raw[:min(len(raw), 8000)], 0) >= 0 { // binary
			return nil
		}
		out = append(out, scanText(rel, raw)...)
		return nil
	})
	sort.Slice(out, func(i, j int) bool {
		if out[i].File != out[j].File {
			return out[i].File < out[j].File
		}
		return out[i].Line < out[j].Line
	})
	return out, ignored, err
}

func scanText(file string, raw []byte) []Finding {
	var out []Finding
	var values []string
	defer func() { withContext(out, values, raw) }()
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	line := 0
	for sc.Scan() {
		line++
		text := sc.Text()
		if len(text) > 4000 { // minified or generated: too noisy
			continue
		}
		for _, h := range lineSecrets(text, file, true) {
			values = append(values, h.value)
			out = append(out, Finding{Rule: h.rule, File: file, Line: line, Fingerprint: Fingerprint(h.value), Preview: preview(h.value), value: h.value})
		}
	}
	return out
}

type lineHit struct{ rule, value string }

// lineSecrets is every secret on one line, the most specific rule first. path is the file's: with filter, a value
// that is code (a call, a name the code reads, an unquoted value in a source file) is not taken for a secret, as
// ShawSec's own scan decides (notAValue).
func lineSecrets(text, path string, filter bool) []lineHit {
	var out []lineHit
	seen := map[string]bool{}
	code := isCode(path)
	for _, r := range ordered {
		m := r.re.FindStringSubmatchIndex(text)
		if m == nil {
			continue
		}
		start := m[2*r.group]
		if start < 0 {
			continue
		}
		value := text[start:m[2*r.group+1]]
		if seen[value] || documented[value] {
			continue // a more specific rule already reported it
		}
		if len(value) < r.minLen {
			continue
		}
		if r.loose && placeholder.MatchString(value) {
			continue
		}
		if filter && r.loose && notAValue(text, start, value, code, r.id == "generic-secret") {
			continue
		}
		if r.minEntropy > 0 && entropy(value) < r.minEntropy {
			continue
		}
		if r.valid != nil && !r.valid(value) {
			continue
		}
		seen[value] = true
		out = append(out, lineHit{r.id, value})
	}
	return out
}

// Redact returns the text with every secret the scanner recognises masked (Mask) and private key blocks blanked:
// for files sent to ShawSec to be checked, such as infrastructure as code. Lines over 4000 characters are dropped.
func Redact(raw []byte) []byte {
	lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
	inKey := false
	for i, l := range lines {
		switch {
		case pemBegin.MatchString(l):
			inKey = true
			continue
		case pemEnd.MatchString(l):
			inKey = false
			continue
		case inKey:
			lines[i] = "••••••••"
			continue
		case len(l) > 4000:
			lines[i] = ""
			continue
		}
		hits := lineSecrets(l, "", false) // masking before upload: anything that may be one
		sort.Slice(hits, func(a, b int) bool { return len(hits[a].value) > len(hits[b].value) })
		for _, h := range hits {
			l = strings.ReplaceAll(l, h.value, Mask(h.value))
		}
		lines[i] = l
	}
	return []byte(strings.Join(lines, "\n"))
}

// Fingerprint identifies a secret value without revealing it (the same value gives the same fingerprint).
func Fingerprint(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:16])
}

func preview(v string) string {
	r := []rune(v)
	if len(r) < 12 {
		return "…" // too short to show any of it safely
	}
	return string(r[:4]) + "…" + string(r[len(r)-2:])
}

// entropy is the Shannon entropy in bits per character: random keys score high, words and test values low.
func entropy(s string) float64 {
	counts := map[rune]int{}
	for _, c := range s {
		counts[c]++
	}
	n := float64(len([]rune(s)))
	h := 0.0
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// codeExt are source files: there a value the name-based rule finds unquoted is code (token = jwt.sign(...)).
var codeExt = []string{".ts", ".tsx", ".js", ".jsx", ".mjs", ".cjs", ".py", ".go", ".java", ".kt", ".kts", ".scala", ".cs",
	".rb", ".php", ".rs", ".swift", ".c", ".cc", ".cpp", ".h", ".hpp", ".dart", ".groovy"}

func isCode(path string) bool {
	p := strings.ToLower(path)
	for _, e := range codeExt {
		if strings.HasSuffix(p, e) {
			return true
		}
	}
	return false
}

// documented are the example credentials vendors publish in their documentation (AWS's access key pairs): found in
// a README or .env.example, they are not anyone's secret. Gitleaks leaves them out too.
var documented = map[string]bool{
	"AKIAIOSFODNN7EXAMPLE": true, "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY": true,
	"AKIAI44QH8DHBEXAMPLE": true, "je7MtGbClwBF/2Zp9Utk/h3yCo8nvbEXAMPLEKEY": true,
}

var (
	reDottedName = regexp.MustCompile(`^[a-z][a-z0-9_-]*(\.[a-z][a-z0-9_-]*)+$`)
	reCall       = regexp.MustCompile(`^[A-Za-z_$][A-Za-z0-9_$.]*\(`)
	reReference  = regexp.MustCompile(`^[A-Za-z_$][\p{L}\p{N}_$]*(?:\??\.[A-Za-z_$][\p{L}\p{N}_$]*)+(?:\??[.(\[].*)?$|^[A-Za-z_$][\p{L}\p{N}_$]*[(\[].*$`)
)

// notAValue reports whether what a value-based rule found is not a value: text other than ASCII, and for the
// name-based rule a dotted lower-case name (a message key), a call (jwt.sign(), a value followed by a space inside
// quotes (a sentence), an unquoted value in source code, or a name the code reads (process.env.DB_PASSWORD).
func notAValue(text string, start int, value string, code, named bool) bool {
	for _, r := range value {
		if r > 127 {
			return true
		}
	}
	if !named {
		return false
	}
	if reDottedName.MatchString(value) || reCall.MatchString(value) {
		return true
	}
	quoted := start > 0 && strings.ContainsRune("\"'`", rune(text[start-1]))
	end := start + len(value)
	if quoted && end < len(text) && text[end] == ' ' {
		return true
	}
	return !quoted && (code || reReference.MatchString(value))
}

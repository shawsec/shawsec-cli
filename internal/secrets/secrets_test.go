package secrets

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Fake credentials built at run time, so this file does not itself look like it holds secrets.
var (
	awsKey  = "AK" + "IA" + "Z7QJ4XK2M9PLW3RT"
	ghToken = "gh" + "p_" + "a8Kq2Lm9Zx4Rt7Vb1Nc6Wd3Ys5Pf0Hj8Ge2T"
	dbPass  = "Xk9" + "#qLm2vR8tZw"
)

func write(t *testing.T, dir, name, body string) {
	t.Helper()
	p := filepath.Join(dir, name)
	_ = os.MkdirAll(filepath.Dir(p), 0o755)
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestScan(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "src/settings.py", "AWS_KEY = '"+awsKey+"'\nDEBUG = True\n")
	write(t, dir, "deploy/ci.yml", "token: "+ghToken+"\n")
	write(t, dir, ".env", "DATABASE_URL=postgres://app:"+dbPass+"@db:5432/app\nAPI_TOKEN="+dbPass+"\n")
	// test values and placeholders are not secrets
	write(t, dir, ".env.ci", "DB_PASSWORD=test\nAPI_KEY=changeme\nSECRET_KEY=${SECRET_KEY}\nTOKEN=<your-token>\nPASSWORD=password\n")
	write(t, dir, "node_modules/lib/index.js", "const k = '"+awsKey+"'\n")
	write(t, dir, "package-lock.json", "\"integrity\": \"sha512-"+strings.Repeat("Ab3", 30)+"\"\n")

	got, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	where := map[string]string{}
	for _, f := range got {
		where[f.File+":"+f.Rule] = f.Preview
		if strings.Contains(f.Preview, awsKey) || strings.Contains(f.Preview, dbPass) {
			t.Fatalf("preview reveals the secret: %+v", f)
		}
	}
	for _, want := range []string{"src/settings.py:aws-access-key-id", "deploy/ci.yml:github-token", ".env:password-in-url", ".env:generic-secret"} {
		if _, ok := where[want]; !ok {
			t.Errorf("missing %s; got %v", want, where)
		}
	}
	if len(got) != 4 {
		t.Errorf("want 4 findings, got %d: %v", len(got), where)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), awsKey) || strings.Contains(string(raw), ghToken) || strings.Contains(string(raw), dbPass) {
		t.Fatal("serialized findings contain a secret value")
	}
}

func TestPolicyExceptions(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	p := Policy{Exceptions: []Exception{
		{Kind: "path", Pattern: ".env.ci"},
		{Kind: "path", Pattern: "tests/*"},
		{Kind: "rule", Pattern: "jwt"},
		{Kind: "fingerprint", Pattern: Fingerprint("known-test-value")},
		{Kind: "path", Pattern: "old/*", ExpiresAt: &past},
	}}
	cases := []struct {
		f    Finding
		want bool
	}{
		{Finding{Rule: "generic-secret", File: "services/api/.env.ci"}, true},
		{Finding{Rule: "generic-secret", File: "tests/fixtures/deep/key.txt"}, true},
		{Finding{Rule: "generic-secret", File: "src/tests.py"}, false},
		{Finding{Rule: "jwt", File: "a.js"}, true},
		{Finding{Rule: "github-token", File: "a.js", Fingerprint: Fingerprint("known-test-value")}, true},
		{Finding{Rule: "github-token", File: "old/a.js"}, false}, // expired
	}
	for _, c := range cases {
		if got := p.Allowed(c.f, now) != nil; got != c.want {
			t.Errorf("%+v: allowed = %v, want %v", c.f, got, c.want)
		}
	}
}

func TestContextMasksSecretsAndKeys(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	for i := 1; i <= 12; i++ {
		if i == 8 {
			b.WriteString("AWS_KEY = '" + awsKey + "'  # same as " + awsKey + "\n")
			continue
		}
		b.WriteString("line " + strings.Repeat("x", i) + "\n")
	}
	write(t, dir, "app/settings.py", b.String())
	write(t, dir, "deploy/key.pem", "-----BEGIN RSA PRIVATE KEY-----\nMIIEowIBAAKCAQEAq7BFUpkGp3+LQmlQ\nTOPSECRETKEYBODYLINE2abcdef\n-----END RSA PRIVATE KEY-----\n")

	got, err := Scan(dir)
	if err != nil {
		t.Fatal(err)
	}
	by := map[string]Finding{}
	for _, f := range got {
		by[f.Rule] = f
	}
	aws := by["aws-access-key-id"]
	if aws.Context == nil || aws.Context.Start != 3 || len(aws.Context.Lines) != 11 {
		t.Fatalf("want lines 3-13 (5 each side, file has 12 + trailing empty): %+v", aws.Context)
	}
	own := aws.Context.Lines[aws.Line-aws.Context.Start]
	if strings.Contains(own, awsKey) || strings.Count(own, Mask(awsKey)) != 2 {
		t.Fatalf("secret line not masked: %q", own)
	}
	r := []rune(own)
	if s := aws.Context.Span; len(s) != 2 || string(r[s[0]:s[1]]) != Mask(awsKey) {
		t.Fatalf("span %v does not point at the masked secret in %q", aws.Context.Span, own)
	}
	key := by["private-key"]
	if key.Context == nil {
		t.Fatal("no context for the private key")
	}
	joined := strings.Join(key.Context.Lines, "\n")
	if strings.Contains(joined, "MIIEow") || strings.Contains(joined, "TOPSECRET") {
		t.Fatalf("private key body sent: %q", joined)
	}
	raw, _ := json.Marshal(got)
	if strings.Contains(string(raw), awsKey) || strings.Contains(string(raw), "TOPSECRET") {
		t.Fatal("serialized findings contain a secret")
	}

	ContextLines = 0
	defer func() { ContextLines = 5 }()
	got, _ = Scan(dir)
	for _, f := range got {
		if f.Context != nil {
			t.Fatal("SHAWSEC_SECRET_CODE=off still sends code")
		}
	}
}

// A secret that straddles the 400-character cut of a context line must still be masked: cutting first used to
// leave the start of the secret in clear text.
func TestContextMasksSecretAtLineCut(t *testing.T) {
	line := strings.Repeat("x", 380) + " t = '" + ghToken + "'"
	found := scanText("a.txt", []byte("# header\n"+line+"\n"))
	if len(found) == 0 {
		t.Fatal("token not found")
	}
	raw, _ := json.Marshal(found)
	for _, part := range []string{ghToken, ghToken[:10], ghToken[4:12]} {
		if strings.Contains(string(raw), part) {
			t.Fatalf("report leaks part of the secret %q", part)
		}
	}
}

func TestPolicyWantedDropsDisabledKinds(t *testing.T) {
	found := []Finding{{Rule: "jwt", File: "a"}, {Rule: "github-token", File: "b"}, {Rule: "jwt", File: "c"}}
	got := Policy{DisabledRules: []string{"jwt"}}.Wanted(found)
	if len(got) != 1 || got[0].Rule != "github-token" {
		t.Fatalf("got %+v", got)
	}
	if len(Policy{}.Wanted(found)) != 3 || len(found) != 3 {
		t.Fatal("no disabled rules must keep everything and not touch the input")
	}
}

func TestCustomRules(t *testing.T) {
	defer UseCustom(nil)
	skipped := UseCustom([]CustomRule{
		{ID: "custom-acme-token", Name: "Acme token", Pattern: `\b(acme_[A-Za-z0-9]{24})\b`},
		{ID: "custom-broken", Name: "Broken", Pattern: `acme_(?=x)`},     // lookahead: not in Go
		{ID: "custom-empty", Name: "Empty", Pattern: `x*`},               // matches an empty line
		{ID: "custom-short", Name: "Short", Pattern: `\bK-([0-9]{3})\b`}, // values under 8 characters are skipped
	})
	if len(skipped) != 2 {
		t.Fatalf("skipped %v", skipped)
	}
	src := "client = Client(\"acme_" + strings.Repeat("Q7x", 8) + "\")\nid = K-123\n"
	found := scanText("client.py", []byte(src))
	if len(found) != 1 || found[0].Rule != "custom-acme-token" || found[0].Line != 1 {
		t.Fatalf("got %+v", found)
	}
	if strings.Contains(strings.Join(found[0].Context.Lines, "\n"), "Q7xQ7x") {
		t.Fatal("the secret must be masked in the context")
	}
	// a known service format is still named by its built-in rule, and the generic rule comes after custom ones
	UseCustom([]CustomRule{{ID: "custom-any-token", Name: "Any token", Pattern: `TOKEN\s*=\s*"([A-Za-z0-9]{20,})"`}})
	found = scanText("x.env", []byte(`API_TOKEN = "`+strings.Repeat("aZ3", 8)+`"`+"\n"))
	if len(found) != 1 || found[0].Rule != "custom-any-token" {
		t.Fatalf("custom should win over generic-secret: %+v", found)
	}
}

// TestCodeIsNotASecret: what the name-based rule finds in code is not a value (as ShawSec's own scan decides): a
// call, a name the code reads, an unquoted value in a source file; a quoted one still is.
func TestCodeIsNotASecret(t *testing.T) {
	pass := "Storefront" + "2024!x"
	for _, c := range []struct {
		line, path string
		want       bool
	}{
		{`  const token = jwt.sign({ user: req.body.user }, JWT_SECRET, { algorithm: "HS256" });`, "src/server.js", false},
		{`  password: process.env.DB_PASSWORD,`, "config/db.yml", false},
		{`DB_PASSWORD = settings.DATABASE_PASSWORD_VALUE`, "app/conf.py", false},
		{`  password: "` + pass + `",`, "src/server.js", true},
		{`DB_PASSWORD=` + pass, ".env", true},
		{`api_token: ` + pass, "deploy/values.yaml", true},
	} {
		got := false
		for _, h := range lineSecrets(c.line, c.path, true) {
			got = got || h.rule == "generic-secret"
		}
		if got != c.want {
			t.Errorf("%s %q: %v", c.path, c.line, got)
		}
	}
}

// TestDocumentedExamples: AWS's documentation key pair, in a .env.example, is nobody's secret.
func TestDocumentedExamples(t *testing.T) {
	id, secret := "AKIAIOSFODNN7"+"EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCY"+"EXAMPLEKEY"
	for _, line := range []string{"AWS_ACCESS_KEY_ID=" + id, "AWS_SECRET_ACCESS_KEY=" + secret} {
		if hits := lineSecrets(line, ".env.example", true); len(hits) != 0 {
			t.Errorf("%s: %v", line, hits)
		}
	}
	if hits := lineSecrets("AWS_ACCESS_KEY_ID=AKIAQ7X2"+"EXAMPLEKEY77", ".env", true); len(hits) == 0 {
		t.Error("a made-up key is still one")
	}
}

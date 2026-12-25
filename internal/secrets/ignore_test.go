package secrets

import (
	"reflect"
	"strings"
	"testing"
)

func TestParseIgnore(t *testing.T) {
	raw := "# test values only\n\ntest/fixtures/\n*.example\n  .env.ci  \n!keep.env\n*.example\n" + strings.Repeat("x", 501) + "\n"
	got, skipped := ParseIgnore([]byte(raw))
	want := []string{"test/fixtures/*", "*.example", ".env.ci"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("patterns = %q, want %q", got, want)
	}
	if len(skipped) != 2 || !strings.Contains(skipped[0], "negation") || !strings.Contains(skipped[1], "500") {
		t.Fatalf("skipped = %q", skipped)
	}
}

func TestParseIgnoreKeepsAtMost200(t *testing.T) {
	var b strings.Builder
	for i := range 205 {
		b.WriteString("dir" + strings.Repeat("a", i%7) + "/f" + string(rune('a'+i%26)) + string(rune('a'+i/26)) + "\n")
	}
	got, skipped := ParseIgnore([]byte(b.String()))
	if len(got) != 200 || len(skipped) != 5 {
		t.Fatalf("kept %d, skipped %d", len(got), len(skipped))
	}
}

func TestIgnored(t *testing.T) {
	set := CompileIgnore([]string{"test/fixtures/*", "*.example", ".env.ci", "/root.env", "docs/*.md"})
	for rel, want := range map[string]bool{
		"test/fixtures/a.json":     true,
		"test/fixtures/deep/b.yml": true,
		"test/fixtures/":           true, // the folder: the walk skips it whole
		"src/test/fixtures/a.json": false,
		"config/app.example":       true,
		"app.example.js":           false,
		".env.ci":                  true,
		"deploy/.env.ci":           true,
		".env":                     false,
		"root.env":                 true,
		"sub/root.env":             false,
		"docs/readme.md":           true,
		"docs/a/b.md":              true, // "*" also crosses folders
		"src/docs/readme.md":       false,
		"example/":                 false, // a name pattern never leaves out a whole folder
	} {
		if got := set.Ignored(rel); got != want {
			t.Errorf("Ignored(%q) = %v, want %v", rel, got, want)
		}
	}
	if !(IgnoreSet{}).Empty() || set.Empty() || (IgnoreSet{}).Ignored("a") {
		t.Fatal("an empty set leaves nothing out")
	}
}

func TestScanIgnoring(t *testing.T) {
	dir := t.TempDir()
	write(t, dir, "src/settings.py", "AWS_KEY = '"+awsKey+"'\n")
	write(t, dir, "test/fixtures/ci.yml", "token: "+ghToken+"\n")
	write(t, dir, "config/app.example", "AWS_KEY = '"+awsKey+"'\n")
	write(t, dir, IgnoreFile, "# CI values\ntest/fixtures/\n*.example\n")

	patterns, skipped, err := ReadIgnore(dir)
	if err != nil || len(skipped) != 0 {
		t.Fatal(err, skipped)
	}
	got, ignored, err := ScanIgnoring(dir, CompileIgnore(patterns))
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 || got[0].File != "src/settings.py" {
		t.Fatalf("found %+v, want only src/settings.py", got)
	}
	// the fixtures folder is skipped whole (not counted); app.example is one file left out
	if ignored != 1 {
		t.Fatalf("ignored = %d, want 1", ignored)
	}
}

func TestReadIgnoreWithoutFile(t *testing.T) {
	patterns, skipped, err := ReadIgnore(t.TempDir())
	if patterns != nil || skipped != nil || err != nil {
		t.Fatal(patterns, skipped, err)
	}
}

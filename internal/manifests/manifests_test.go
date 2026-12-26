package manifests

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestFindDependencyFiles(t *testing.T) {
	root := t.TempDir()
	write := func(p, text string) {
		t.Helper()
		full := filepath.Join(root, filepath.FromSlash(p))
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	key := "AKIA" + "ABCDEFGHIJKLMNOP"
	write("src/Api/Api.csproj", `<PackageReference Include="Newtonsoft.Json" Version="12.0.1" />`)
	write("web/package.json", `{"dependencies": {"lodash": "4.17.15"}, "config": {"key": "`+key+`"}}`)
	write("packages/ui/package.json", `{"dependencies": {"react": "18.0.0"}}`)
	write("node_modules/lodash/package.json", `{}`)
	write("requirements-dev.txt", "pytest==7.0.0\n")
	write("go.mod", "module x\n")
	write("legacy/pom.xml", "<project/>")
	write("README.md", "not a dependency file")
	write("ignored/Gemfile", "gem 'rails'")
	files := Find(root, []string{"ignored/**"}, func(pattern, path string) bool { return strings.HasPrefix(path, "ignored/") })
	var got []string
	for _, f := range files {
		got = append(got, f.Path)
		if strings.Contains(f.Text, key) {
			t.Errorf("%s: a secret was sent", f.Path)
		}
	}
	want := "go.mod legacy/pom.xml packages/ui/package.json requirements-dev.txt src/Api/Api.csproj web/package.json"
	if strings.Join(got, " ") != want {
		t.Fatalf("got %v", got)
	}
}

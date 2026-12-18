package sbom

import (
	"encoding/base64"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

func argsFor(name string, t Target) []string {
	for _, g := range generators {
		if g.name == name {
			return g.args(t, "out.json")
		}
	}
	return nil
}

func TestGeneratorArgs(t *testing.T) {
	dir := Target{Path: "./src"}
	img := Target{Image: "ghcr.io/acme/app:1.2.0"}
	cases := []struct {
		tool string
		t    Target
		want []string
	}{
		{"syft", dir, []string{"scan", "./src", "-o", "cyclonedx-json=out.json", "-q"}},
		{"syft", img, []string{"scan", "ghcr.io/acme/app:1.2.0", "-o", "cyclonedx-json=out.json", "-q"}},
		{"trivy", dir, []string{"fs", "--format", "cyclonedx", "--output", "out.json", "./src"}},
		{"trivy", img, []string{"image", "--format", "cyclonedx", "--output", "out.json", "ghcr.io/acme/app:1.2.0"}},
		{"cdxgen", img, []string{"-t", "docker", "-o", "out.json", "ghcr.io/acme/app:1.2.0"}},
	}
	for _, c := range cases {
		if got := argsFor(c.tool, c.t); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s %v: got %v, want %v", c.tool, c.t, got, c.want)
		}
	}
}

func TestNoGenerator(t *testing.T) {
	old := lookPath
	defer func() { lookPath = old }()
	lookPath = func(string) (string, error) { return "", ErrNoGenerator }
	if _, err := Generate(Target{Path: "."}, "x.json", ""); err != ErrNoGenerator {
		t.Fatalf("want ErrNoGenerator, got %v", err)
	}
}

func TestBuildImage(t *testing.T) {
	oldLook, oldRun := lookPath, runCmd
	defer func() { lookPath, runCmd = oldLook, oldRun }()
	lookPath = func(name string) (string, error) {
		if name == "podman" {
			return "/usr/bin/podman", nil
		}
		return "", ErrNoBuilder
	}
	var calls [][]string
	runCmd = func(bin string, args ...string) error {
		calls = append(calls, append([]string{bin}, args...))
		return nil
	}

	ref, cleanup, err := BuildImage("app/Containerfile", "app", "", []string{"VERSION=1.2"})
	if err != nil {
		t.Fatal(err)
	}
	if len(ref) < len("podman:shawsec-scan:") || ref[:len("podman:shawsec-scan:")] != "podman:shawsec-scan:" {
		t.Fatalf("unexpected ref %q", ref)
	}
	tag := ref[len("podman:"):]
	want := []string{"/usr/bin/podman", "build", "-f", "app/Containerfile", "-t", tag, "--build-arg", "VERSION=1.2", "app"}
	if !reflect.DeepEqual(calls[0], want) {
		t.Fatalf("build: got %v, want %v", calls[0], want)
	}
	cleanup()
	if !reflect.DeepEqual(calls[1], []string{"/usr/bin/podman", "rmi", "-f", tag}) {
		t.Fatalf("cleanup: got %v", calls[1])
	}
	if plainRef(ref) != tag {
		t.Fatalf("plainRef(%q) = %q", ref, plainRef(ref))
	}
}

func TestWheelPackage(t *testing.T) {
	cases := map[string][3]string{
		"/opt/wheels/requests-2.25.0-py2.py3-none-any.whl":                          {"requests", "2.25.0", "ok"},
		"Django_Rest_Framework-3.14.0-py3-none-any.whl":                             {"django-rest-framework", "3.14.0", "ok"},
		"numpy-1.26.4-1-cp312-cp312-manylinux_2_17_x86_64.manylinux2014_x86_64.whl": {"numpy", "1.26.4", "ok"},
		"notes.txt":      {"", "", ""},
		"broken-1.0.whl": {"", "", ""},
	}
	for file, want := range cases {
		name, ver, ok := wheelPackage(file)
		if ok != (want[2] == "ok") || name != want[0] || ver != want[1] {
			t.Errorf("%s: got %q %q %v", file, name, ver, ok)
		}
	}
}

func TestRustHint(t *testing.T) {
	dir := t.TempDir()
	sbomFile := filepath.Join(dir, "bom.json")
	_ = os.WriteFile(sbomFile, []byte(`{"components":[]}`), 0o644)
	if RustHint(dir, sbomFile) != "" {
		t.Fatal("no Cargo.lock: expected no hint")
	}
	_ = os.MkdirAll(filepath.Join(dir, "app"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "app", "Cargo.lock"), []byte("# lock"), 0o644)
	if RustHint(dir, sbomFile) == "" {
		t.Fatal("Cargo.lock and no crates: expected a hint")
	}
	_ = os.WriteFile(sbomFile, []byte(`{"components":[{"purl":"pkg:cargo/smallvec@1.6.0"}]}`), 0o644)
	if RustHint(dir, sbomFile) != "" {
		t.Fatal("crates present: expected no hint")
	}
}

func TestGradleHint(t *testing.T) {
	dir := t.TempDir()
	sbomFile := filepath.Join(dir, "bom.json")
	_ = os.WriteFile(sbomFile, []byte(`{"components":[]}`), 0o644)
	_ = os.MkdirAll(filepath.Join(dir, "app"), 0o755)
	_ = os.WriteFile(filepath.Join(dir, "app", "build.gradle.kts"), []byte(""), 0o644)
	if GradleHint(dir, sbomFile) == "" {
		t.Fatal("Gradle project without lock file: expected a hint")
	}
	_ = os.WriteFile(filepath.Join(dir, "app", "gradle.lockfile"), []byte(""), 0o644)
	if GradleHint(dir, sbomFile) != "" {
		t.Fatal("lock file present: expected no hint")
	}
}

func TestImageLayers(t *testing.T) {
	cfg := base64.StdEncoding.EncodeToString([]byte(`{"history":[
		{"created_by":"ADD rootfs.tar.gz / # buildkit"},
		{"created_by":"CMD [\"/bin/sh\"]","empty_layer":true},
		{"created_by":"RUN /bin/sh -c pip install   requests==2.25.0 # buildkit"},
		{"created_by":"/bin/sh -c #(nop) COPY file:abc in /app "}]}`))
	raw := []byte(`{"source":{"type":"image","metadata":{"layers":[
		{"digest":"sha256:a","size":10},{"digest":"sha256:b","size":20},{"digest":"sha256:c","size":3}],
		"config":"` + cfg + `"}}}`)
	layers, err := imageLayers(raw, 2) // the last 2 history entries are this build's
	if err != nil || len(layers) != 3 {
		t.Fatalf("layers = %v, %v", layers, err)
	}
	if !layers[0].Base || layers[1].Base {
		t.Fatalf("base flags wrong: %+v", layers)
	}
	if layers[1].CreatedBy != "RUN pip install requests==2.25.0" || layers[2].CreatedBy != "COPY file:abc in /app" {
		t.Fatalf("steps = %q / %q", layers[1].CreatedBy, layers[2].CreatedBy)
	}
}

func TestOwnSteps(t *testing.T) {
	f := filepath.Join(t.TempDir(), "Containerfile")
	_ = os.WriteFile(f, []byte("# build\nFROM golang:1.23 AS build\nRUN go build \\\n  -o /x\nFROM --platform=linux/amd64 alpine:3.20 AS run\nRUN apk add curl\n\nFROM run\nCOPY --from=build /x /x\nCMD [\"/x\"]\n"), 0o644)
	if got := OwnSteps(f); got != 3 { // RUN apk (stage run) + COPY + CMD
		t.Fatalf("OwnSteps = %d", got)
	}
}

func TestTargetSource(t *testing.T) {
	cases := map[string]Target{"source": {Path: "."}, "image": {Image: "app:1"}, "dockerfile": {Image: "docker:x", FromDockerfile: true}}
	for want, tgt := range cases {
		if got := tgt.Source(); got != want {
			t.Fatalf("%+v: Source() = %q, want %q", tgt, got, want)
		}
	}
}

func TestDeclaredNuget(t *testing.T) {
	dir := t.TempDir()
	write := func(name, body string) {
		p := filepath.Join(dir, name)
		_ = os.MkdirAll(filepath.Dir(p), 0o755)
		_ = os.WriteFile(p, []byte(body), 0o644)
	}
	write("src/App/App.csproj", `<Project Sdk="Microsoft.NET.Sdk"><ItemGroup>
		<PackageReference Include="Newtonsoft.Json" Version="12.0.1" />
		<PackageReference Include="Serilog"><Version>2.10.0</Version></PackageReference>
		<PackageReference Include="Floating" Version="1.*" />
		<PackageReference Include="Central" />
		<Compile Include="x.cs" /></ItemGroup></Project>`)
	write("Directory.Packages.props", `<Project><ItemGroup><PackageVersion Include="Central" Version="[3.1.0]" /></ItemGroup></Project>`)
	write("legacy/packages.config", `<packages><package id="log4net" version="2.0.8" targetFramework="net48" /></packages>`)
	write("src/App/bin/Debug/ignored.csproj", `<Project><ItemGroup><PackageReference Include="Nope" Version="1.0.0" /></ItemGroup></Project>`)
	got := map[string]string{}
	for _, r := range declaredNuget(dir) {
		got[r.name] = r.version
	}
	want := map[string]string{"Newtonsoft.Json": "12.0.1", "Serilog": "2.10.0", "Central": "3.1.0", "log4net": "2.0.8"}
	if len(got) != len(want) {
		t.Fatalf("got %v, want %v", got, want)
	}
	for k, v := range want {
		if got[k] != v {
			t.Fatalf("%s = %q, want %q (all: %v)", k, got[k], v, got)
		}
	}
}

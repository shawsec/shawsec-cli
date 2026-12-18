package sbom

import (
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
)

// A Dockerfile or Containerfile does not say which package versions end up in the image
// ("apt-get install curl" installs whatever is current at build time), so the accurate SBOM
// comes from building the image and scanning the result.

// builders, in order of preference. Each builds the context into a local image tag.
var builders = []struct {
	name   string
	scheme string // how syft finds the built image
	args   func(file, context, tag string, buildArgs []string) []string
	rm     func(tag string) []string
}{
	{"docker", "docker", buildCmd, rmiCmd},
	{"podman", "podman", buildCmd, rmiCmd},
	// buildah stores images where podman reads them.
	{"buildah", "podman", buildCmd, func(tag string) []string { return []string{"rmi", tag} }},
}

func buildCmd(file, context, tag string, buildArgs []string) []string {
	args := []string{"build", "-f", file, "-t", tag}
	for _, a := range buildArgs {
		args = append(args, "--build-arg", a)
	}
	return append(args, context)
}

func rmiCmd(tag string) []string { return []string{"rmi", "-f", tag} }

var ErrNoBuilder = errors.New("building a Dockerfile/Containerfile needs docker, podman or buildah on PATH")

// runCmd is replaceable in tests.
var runCmd = func(bin string, args ...string) error {
	cmd := exec.Command(bin, args...)
	cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
	return cmd.Run()
}

// FindContainerfile returns the Dockerfile or Containerfile in dir, preferring Containerfile.
func FindContainerfile(dir string) (string, error) {
	for _, name := range []string{"Containerfile", "Dockerfile"} {
		p := filepath.Join(dir, name)
		if st, err := os.Stat(p); err == nil && !st.IsDir() {
			return p, nil
		}
	}
	return "", fmt.Errorf("no Containerfile or Dockerfile in %s", dir)
}

// BuildImage builds file with context into a temporary local image. It returns the image
// reference for syft (e.g. "docker:shawsec-scan:1a2b3c4d") and a cleanup that removes it.
func BuildImage(file, context, prefer string, buildArgs []string) (ref string, cleanup func(), err error) {
	suffix := make([]byte, 4)
	_, _ = rand.Read(suffix)
	tag := "shawsec-scan:" + hex.EncodeToString(suffix)
	for _, b := range builders {
		if prefer != "" && b.name != prefer {
			continue
		}
		bin, lerr := lookPath(b.name)
		if lerr != nil {
			continue
		}
		fmt.Fprintf(os.Stderr, "building %s with %s\n", file, b.name)
		if err := runCmd(bin, b.args(file, context, tag, buildArgs)...); err != nil {
			return "", nil, fmt.Errorf("%s build failed: %w", b.name, err)
		}
		return b.scheme + ":" + tag, func() { _ = runCmd(bin, b.rm(tag)...) }, nil
	}
	return "", nil, ErrNoBuilder
}

// plainRef drops a syft source scheme ("docker:app:1" -> "app:1") for tools that do not use them.
func plainRef(ref string) string {
	for _, s := range []string{"docker:", "podman:", "registry:", "containerd:"} {
		if strings.HasPrefix(ref, s) {
			return strings.TrimPrefix(ref, s)
		}
	}
	return ref
}

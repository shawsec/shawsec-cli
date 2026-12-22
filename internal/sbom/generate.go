// Package sbom generates SBOMs by calling well-known open-source generators.
package sbom

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"strings"
)

// Target is what to scan: a directory or archive, or a container image reference.
type Target struct {
	Path  string // directory or archive, used when Image is empty
	Image string // container image, e.g. ghcr.io/acme/app:1.2.0 (local Docker/Podman first, then the registry)
	// OwnSteps is how many instructions the Dockerfile's final stage has (0: unknown), to tell the
	// layers this build added from those of its base image.
	OwnSteps int
	// FromDockerfile is set when the CLI built Image from a Dockerfile/Containerfile.
	FromDockerfile bool
	// Dockerfile is the file Image was built from (a hint: it names the base image), relative to the repo.
	Dockerfile string
	// Exclude lists repository path patterns a source scan skips (the project's ignored paths).
	Exclude []string
}

// Source says how the target is scanned, as ShawSec reports it: source, dockerfile or image.
func (t Target) Source() string {
	switch {
	case t.Image != "" && t.FromDockerfile:
		return "dockerfile"
	case t.Image != "":
		return "image"
	default:
		return "source"
	}
}

func (t Target) String() string {
	if t.Image != "" {
		return t.Image
	}
	return t.Path
}

// Generators, in order of preference. Each writes CycloneDX JSON to the output file.
var generators = []struct {
	name string
	args func(t Target, out string) []string
}{
	// syft resolves an image from the local Docker/Podman daemon first, then pulls it from the registry.
	{"syft", func(t Target, o string) []string {
		args := []string{"scan", t.String(), "-o", "cyclonedx-json=" + o, "-q"}
		if t.Image == "" {
			for _, x := range t.Exclude {
				args = append(args, "--exclude", "./"+strings.TrimPrefix(x, "./"))
			}
		}
		return args
	}},
	{"cdxgen", func(t Target, o string) []string {
		if t.Image != "" {
			return []string{"-t", "docker", "-o", o, plainRef(t.Image)}
		}
		args := []string{"-r", "-o", o}
		for _, x := range t.Exclude {
			args = append(args, "--exclude", x)
		}
		return append(args, t.Path)
	}},
	{"trivy", func(t Target, o string) []string {
		if t.Image != "" {
			return []string{"image", "--format", "cyclonedx", "--output", o, plainRef(t.Image)}
		}
		args := []string{"fs", "--format", "cyclonedx", "--output", o}
		for _, x := range t.Exclude {
			if d, ok := strings.CutSuffix(strings.TrimSuffix(x, "/"), "/**"); ok || !strings.Contains(x, "*") {
				args = append(args, "--skip-dirs", d)
			} else {
				args = append(args, "--skip-files", x)
			}
		}
		return append(args, t.Path)
	}},
}

var ErrNoGenerator = errors.New("no SBOM generator found: install syft (recommended), cdxgen or trivy, " +
	"or pass an existing SBOM to 'shawsec push'. Firmware: use Yocto create-spdx, 'west spdx' (Zephyr) or esp-idf-sbom")

// lookPath is replaceable in tests.
var lookPath = exec.LookPath

// Generate writes a CycloneDX JSON SBOM for target to out and returns the generator used.
func Generate(target Target, out, prefer string) (string, error) {
	for _, g := range generators {
		if prefer != "" && g.name != prefer {
			continue
		}
		bin, err := lookPath(g.name)
		if err != nil {
			continue
		}
		args := g.args(target, out)
		var listing string
		if g.name == "syft" {
			// Also write syft's own JSON: its file listing finds Python wheels that were copied in but not
			// installed, and for images it holds the layers and the build step behind each.
			if f, err := os.CreateTemp("", "shawsec-files-*.json"); err == nil {
				listing = f.Name()
				_ = f.Close()
				defer func() { _ = os.Remove(listing) }() // a leftover temp file is harmless
				args = append(args, "-o", "syft-json="+listing)
			}
		}
		cmd := exec.Command(bin, args...)
		cmd.Stdout, cmd.Stderr = os.Stderr, os.Stderr
		if listing != "" {
			cmd.Env = append(os.Environ(), "SYFT_FILE_METADATA_SELECTION=all", "SYFT_FILE_METADATA_DIGESTS=")
		}
		if err := cmd.Run(); err != nil {
			return g.name, fmt.Errorf("%s failed: %w", g.name, err)
		}
		if target.Image == "" {
			if n, noLock, err := addDeclaredNuget(out, target.Path); err != nil {
				fmt.Fprintln(os.Stderr, "warning: could not read .NET project files:", err)
			} else {
				if n > 0 {
					fmt.Fprintf(os.Stderr, "added %d NuGet package(s) declared in .NET project files\n", n)
				}
				if noLock {
					fmt.Fprintln(os.Stderr, "note: .NET projects without packages.lock.json: only directly referenced packages are\n"+
						"listed. For the full tree, add <RestorePackagesWithLockFile>true</RestorePackagesWithLockFile> to\n"+
						"Directory.Build.props (or each project), run dotnet restore once and commit packages.lock.json.")
				}
			}
		}
		if err := addMetaProperty(out, "shawsec:scan:source", target.Source()); err != nil {
			fmt.Fprintln(os.Stderr, "warning: could not record how the SBOM was made:", err)
		}
		if target.Image != "" && target.Dockerfile != "" {
			_ = addMetaProperty(out, "shawsec:image:dockerfile", target.Dockerfile)
			if base := BaseImage(target.Dockerfile); base != "" {
				_ = addMetaProperty(out, "shawsec:image:base", base)
			}
		}
		if listing != "" {
			if n, err := addWheelFiles(out, listing); err != nil {
				fmt.Fprintln(os.Stderr, "warning: could not check for Python wheel files:", err)
			} else if n > 0 {
				fmt.Fprintf(os.Stderr, "added %d Python package(s) found as wheel files (not installed)\n", n)
			}
			if err := dropFiles(out); err != nil {
				fmt.Fprintln(os.Stderr, "warning: could not tidy the SBOM:", err)
			}
			if raw, err := os.ReadFile(listing); err == nil {
				if layers, err := imageLayers(raw, target.OwnSteps); err == nil && len(layers) > 0 {
					if err := addLayers(out, layers); err != nil {
						fmt.Fprintln(os.Stderr, "warning: could not record image layers:", err)
					} else {
						fmt.Fprintln(os.Stderr, layerNote(layers))
					}
				}
			}
		}
		return g.name, nil
	}
	return "", ErrNoGenerator
}

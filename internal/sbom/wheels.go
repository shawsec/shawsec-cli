package sbom

import (
	"encoding/json"
	"fmt"
	"os"
	"path"
	"regexp"
	"strings"
)

// Python wheels that are copied into an image or folder but never installed have no
// installed-package metadata, so syft does not list them. Their file names follow the wheel
// spec ({name}-{version}(-{build})?-{python}-{abi}-{platform}.whl), which is enough to
// identify the package and version.

var nameNorm = regexp.MustCompile(`[-_.]+`)

// wheelPackage returns the PyPI name and version from a wheel file name.
func wheelPackage(file string) (name, version string, ok bool) {
	base := path.Base(file)
	if !strings.HasSuffix(base, ".whl") {
		return "", "", false
	}
	parts := strings.Split(strings.TrimSuffix(base, ".whl"), "-")
	if len(parts) != 5 && len(parts) != 6 {
		return "", "", false
	}
	return strings.ToLower(nameNorm.ReplaceAllString(parts[0], "-")), parts[1], true
}

// addWheelFiles adds a component for every wheel listed in syft's JSON output that the
// CycloneDX SBOM does not already contain. It returns how many were added.
func addWheelFiles(cdxPath, syftJSONPath string) (int, error) {
	var listing struct {
		Files []struct {
			Location struct {
				Path string `json:"path"`
			} `json:"location"`
		} `json:"files"`
	}
	raw, err := os.ReadFile(syftJSONPath)
	if err != nil {
		return 0, err
	}
	if err := json.Unmarshal(raw, &listing); err != nil {
		return 0, fmt.Errorf("reading syft file listing: %w", err)
	}

	raw, err = os.ReadFile(cdxPath)
	if err != nil {
		return 0, err
	}
	var bom map[string]any
	if err := json.Unmarshal(raw, &bom); err != nil {
		return 0, fmt.Errorf("reading SBOM: %w", err)
	}
	comps, _ := bom["components"].([]any)
	have := map[string]bool{}
	for _, c := range comps {
		if m, ok := c.(map[string]any); ok {
			if p, ok := m["purl"].(string); ok {
				have[strings.ToLower(p)] = true
			}
		}
	}

	added := 0
	for _, f := range listing.Files {
		name, version, ok := wheelPackage(f.Location.Path)
		if !ok {
			continue
		}
		purl := "pkg:pypi/" + name + "@" + version
		if have[strings.ToLower(purl)] {
			continue
		}
		have[strings.ToLower(purl)] = true
		comps = append(comps, map[string]any{
			"type": "library", "name": name, "version": version, "purl": purl,
			"properties": []any{
				map[string]any{"name": "shawsec:found-by", "value": "wheel-file"},
				map[string]any{"name": "syft:location:0:path", "value": f.Location.Path},
			},
		})
		added++
	}
	if added == 0 {
		return 0, nil
	}
	bom["components"] = comps
	out, err := json.Marshal(bom)
	if err != nil {
		return 0, err
	}
	return added, os.WriteFile(cdxPath, out, 0o644)
}

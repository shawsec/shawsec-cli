package sbom

import (
	"encoding/json"
	"encoding/xml"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// .NET projects usually list NuGet packages in project files (.csproj/.fsproj/.vbproj), and older ones
// in packages.config; central package management keeps versions in Directory.Packages.props. SBOM tools
// read only lock files (packages.lock.json) and published apps (*.deps.json), so without a lock file a
// .NET repository shows no packages. These readers add the packages declared with an exact version.

type nugetRef struct{ name, version, file string }

type msbuild struct {
	ItemGroups []struct {
		Refs []struct {
			Include      string `xml:"Include,attr"`
			Update       string `xml:"Update,attr"`
			Version      string `xml:"Version,attr"`
			VersionChild string `xml:"Version"`
			VersionOver  string `xml:"VersionOverride,attr"`
		} `xml:",any"`
	} `xml:"ItemGroup"`
}

type packagesConfig struct {
	Packages []struct {
		ID      string `xml:"id,attr"`
		Version string `xml:"version,attr"`
	} `xml:"package"`
}

var exactVersion = regexp.MustCompile(`^\[?(\d+(\.\d+){1,3}([-+][0-9A-Za-z.-]+)?)\]?$`)

// exact returns the version when v names one version ("1.2.3" or "[1.2.3]"), not a range or wildcard.
func exact(v string) (string, bool) {
	m := exactVersion.FindStringSubmatch(strings.TrimSpace(v))
	if m == nil {
		return "", false
	}
	return m[1], true
}

func readXML(path string, into any) bool {
	raw, err := os.ReadFile(path)
	if err != nil || len(raw) > 5<<20 {
		return false
	}
	return xml.Unmarshal(raw, into) == nil
}

// declaredNuget walks root and returns NuGet packages declared with an exact version.
func declaredNuget(root string) []nugetRef {
	var projects, central, configs []string
	_ = filepath.WalkDir(root, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if d.IsDir() {
			switch d.Name() {
			case ".git", "node_modules", "bin", "obj", "packages", ".vs":
				return filepath.SkipDir
			}
			return nil
		}
		switch ext := strings.ToLower(filepath.Ext(d.Name())); {
		case ext == ".csproj" || ext == ".fsproj" || ext == ".vbproj" || d.Name() == "Directory.Build.props":
			projects = append(projects, p)
		case d.Name() == "Directory.Packages.props":
			central = append(central, p)
		case strings.EqualFold(d.Name(), "packages.config"):
			configs = append(configs, p)
		}
		return nil
	})

	centralVersion := map[string]string{} // lower-case package id -> version
	for _, f := range central {
		var m msbuild
		if !readXML(f, &m) {
			continue
		}
		for _, g := range m.ItemGroups {
			for _, r := range g.Refs {
				id := r.Include
				if id == "" {
					id = r.Update
				}
				v := r.Version
				if v == "" {
					v = r.VersionChild
				}
				if ver, ok := exact(v); ok && id != "" {
					centralVersion[strings.ToLower(id)] = ver
				}
			}
		}
	}

	var out []nugetRef
	for _, f := range projects {
		var m msbuild
		if !readXML(f, &m) {
			continue
		}
		for _, g := range m.ItemGroups {
			for _, r := range g.Refs {
				if r.Include == "" || strings.Contains(r.Include, "$(") {
					continue
				}
				v := firstNonEmpty(r.VersionOver, r.Version, r.VersionChild, centralVersion[strings.ToLower(r.Include)])
				if ver, ok := exact(v); ok {
					out = append(out, nugetRef{r.Include, ver, f})
				}
			}
		}
	}
	for _, f := range configs {
		var c packagesConfig
		if !readXML(f, &c) {
			continue
		}
		for _, p := range c.Packages {
			if ver, ok := exact(p.Version); ok && p.ID != "" {
				out = append(out, nugetRef{p.ID, ver, f})
			}
		}
	}
	return out
}

func firstNonEmpty(vs ...string) string {
	for _, v := range vs {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}

// addDeclaredNuget adds packages declared in .NET project files that the SBOM does not have yet.
// It returns how many were added and whether the repository has .NET projects without a lock file.
func addDeclaredNuget(cdxPath, root string) (added int, noLock bool, err error) {
	refs := declaredNuget(root)
	if len(refs) == 0 {
		return 0, false, nil
	}
	noLock = !hasFile(root, "packages.lock.json")
	raw, err := os.ReadFile(cdxPath)
	if err != nil {
		return 0, noLock, err
	}
	var bom map[string]any
	if err := json.Unmarshal(raw, &bom); err != nil {
		return 0, noLock, err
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
	for _, r := range refs {
		purl := "pkg:nuget/" + r.name + "@" + r.version
		if have[strings.ToLower(purl)] {
			continue
		}
		have[strings.ToLower(purl)] = true
		rel, _ := filepath.Rel(root, r.file)
		comps = append(comps, map[string]any{
			"type": "library", "name": r.name, "version": r.version, "purl": purl,
			"properties": []any{
				map[string]any{"name": "shawsec:found-by", "value": "dotnet-project-file"},
				map[string]any{"name": "syft:location:0:path", "value": "/" + filepath.ToSlash(rel)},
			},
		})
		added++
	}
	if added == 0 {
		return 0, noLock, nil
	}
	bom["components"] = comps
	out, err := json.Marshal(bom)
	if err != nil {
		return 0, noLock, err
	}
	return added, noLock, os.WriteFile(cdxPath, out, 0o644)
}

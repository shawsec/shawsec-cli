package sbom

import (
	"bufio"
	"io/fs"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Folders never searched for Dockerfiles: dependencies and tool caches, not the project's own builds.
var skipDirs = map[string]bool{
	".git": true, "node_modules": true, "vendor": true, ".venv": true, "venv": true, "__pycache__": true,
	".terraform": true, ".gradle": true, ".idea": true, ".vscode": true, "target": true,
}

// IsDockerfile reports whether a file name is a Dockerfile or Containerfile, with the usual variants:
// Dockerfile, Dockerfile.prod, prod.Dockerfile, api.dockerfile, Containerfile.dev.
func IsDockerfile(name string) bool {
	n := strings.ToLower(name)
	for _, base := range []string{"dockerfile", "containerfile"} {
		if n == base || strings.HasPrefix(n, base+".") || strings.HasSuffix(n, "."+base) {
			return true
		}
	}
	return false
}

// FindDockerfiles lists the Dockerfiles/Containerfiles under root (paths relative to root, with /),
// at most 200, a few folders deep.
func FindDockerfiles(root string) []string {
	var out []string
	_ = filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		rel, _ := filepath.Rel(root, path)
		if d.IsDir() {
			if path != root && (skipDirs[d.Name()] || strings.Count(filepath.ToSlash(rel), "/") >= 5) {
				return filepath.SkipDir
			}
			return nil
		}
		if IsDockerfile(d.Name()) && len(out) < 200 {
			out = append(out, filepath.ToSlash(rel))
		}
		return nil
	})
	sort.Strings(out)
	return out
}

// Match reports whether a repository path matches a pattern: * is any characters except /, ** any
// characters including /, a pattern without / matches the file name in any folder, and a pattern
// ending in / or /** matches everything under that folder.
func Match(pattern, path string) bool {
	pattern = strings.TrimPrefix(strings.TrimSpace(pattern), "./")
	path = strings.TrimPrefix(filepath.ToSlash(path), "./")
	if pattern == "" {
		return false
	}
	if strings.HasSuffix(pattern, "/") {
		pattern += "**"
	}
	if !strings.Contains(pattern, "/") {
		path = path[strings.LastIndex(path, "/")+1:]
	}
	var re strings.Builder
	re.WriteString("^")
	for i := 0; i < len(pattern); i++ {
		switch {
		case strings.HasPrefix(pattern[i:], "**"):
			re.WriteString(".*")
			i++
		case pattern[i] == '*':
			re.WriteString("[^/]*")
		case pattern[i] == '?':
			re.WriteString("[^/]")
		default:
			re.WriteString(regexp.QuoteMeta(string(pattern[i])))
		}
	}
	re.WriteString("$")
	ok, _ := regexp.MatchString(re.String(), path)
	return ok
}

func matchAny(patterns []string, path string) bool {
	for _, p := range patterns {
		if Match(p, path) {
			return true
		}
	}
	return false
}

// PickDockerfile chooses the Dockerfile of the image that ships: the one the policy names, else the only
// one found that the policy does not ignore. It returns "" and the candidates when it cannot tell.
func PickDockerfile(found []string, chosen string, ignore []string) (string, []string) {
	if chosen != "" {
		return chosen, nil
	}
	var left []string
	for _, f := range found {
		if !matchAny(ignore, f) {
			left = append(left, f)
		}
	}
	if len(left) == 1 {
		return left[0], nil
	}
	// the default: Dockerfile (or Containerfile) at the root
	for _, name := range []string{"Dockerfile", "Containerfile"} {
		for _, f := range left {
			if path.Clean(filepath.ToSlash(f)) == name {
				return f, nil
			}
		}
	}
	return "", left
}

// BaseImage is the image the Dockerfile's final stage starts from ("" for scratch or when unknown),
// following stage names: FROM golang:1.23 AS build ... FROM build.
func BaseImage(dockerfile string) string {
	f, err := os.Open(dockerfile)
	if err != nil {
		return ""
	}
	defer func() { _ = f.Close() }() // read only: nothing to lose on close
	stages := map[string]string{}    // stage name -> the image it starts from
	last := ""
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1<<20), 1<<20)
	for sc.Scan() {
		fields := strings.Fields(sc.Text())
		if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
			continue
		}
		args := fields[1:]
		for len(args) > 0 && strings.HasPrefix(args[0], "--") {
			args = args[1:]
		}
		if len(args) == 0 {
			continue
		}
		from := args[0]
		if base, ok := stages[strings.ToLower(from)]; ok {
			from = base
		}
		if len(args) >= 3 && strings.EqualFold(args[1], "AS") {
			stages[strings.ToLower(args[2])] = from
		}
		last = from
	}
	if strings.EqualFold(last, "scratch") {
		return ""
	}
	return last
}

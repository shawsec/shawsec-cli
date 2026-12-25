package secrets

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

// IgnoreFile lists, at the repository root, the files secret scanning leaves out: fixtures, examples, values only CI
// uses. ShawSec's own scans of the repository read the same file, so both leave out the same files.
const IgnoreFile = ".shawsecignore"

const (
	maxIgnoreLines = 200
	maxIgnoreLen   = 500
)

// ReadIgnore reads root's .shawsecignore: one pattern a line, # starts a comment line, blank lines are skipped. A
// pattern without "/" matches the file name in any folder (*.example); with "/" it matches from the root, "*" also
// crosses folders (test/fixtures/*); a trailing "/" means everything under the folder. Lines it cannot use (a "!"
// negation, too long, past the 200th) are returned in skipped, with why. No file: no patterns and no error.
func ReadIgnore(root string) (patterns, skipped []string, err error) {
	raw, err := os.ReadFile(filepath.Join(root, IgnoreFile))
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil, nil
	}
	if err != nil {
		return nil, nil, err
	}
	patterns, skipped = ParseIgnore(raw)
	return patterns, skipped, nil
}

// ParseIgnore reads the lines of a .shawsecignore file (see ReadIgnore).
func ParseIgnore(raw []byte) (patterns, skipped []string) {
	sc := bufio.NewScanner(bytes.NewReader(raw))
	sc.Buffer(make([]byte, 64*1024), 1<<20)
	seen := map[string]bool{}
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		switch {
		case line == "" || strings.HasPrefix(line, "#"):
			continue
		case strings.HasPrefix(line, "!"):
			skipped = append(skipped, line+": negation is not supported")
			continue
		case len(line) > maxIgnoreLen:
			skipped = append(skipped, line[:40]+"…: longer than 500 characters")
			continue
		case len(patterns) >= maxIgnoreLines:
			skipped = append(skipped, line+": more than 200 patterns")
			continue
		}
		if strings.HasSuffix(line, "/") {
			line += "*"
		}
		if !seen[line] {
			seen[line] = true
			patterns = append(patterns, line)
		}
	}
	return patterns, skipped
}

// IgnoreSet is the patterns of a .shawsecignore file, compiled once for a whole scan.
type IgnoreSet struct {
	pats []ignorePat
}

type ignorePat struct {
	re       *regexp.Regexp
	nameOnly bool // no "/": matches the file name in any folder
}

// CompileIgnore compiles the patterns ReadIgnore returned. A pattern that starts with "/" is anchored at the root.
func CompileIgnore(patterns []string) IgnoreSet {
	var set IgnoreSet
	for _, p := range patterns {
		nameOnly := !strings.Contains(p, "/")
		re, err := regexp.Compile(globRegexp(strings.TrimLeft(p, "/")))
		if err != nil {
			continue // QuoteMeta'd: cannot happen
		}
		set.pats = append(set.pats, ignorePat{re: re, nameOnly: nameOnly})
	}
	return set
}

// Empty reports whether the set leaves nothing out.
func (s IgnoreSet) Empty() bool { return len(s.pats) == 0 }

// Ignored reports whether rel (a path from the root, with "/") is left out. A folder is asked about as "dir/": the
// walk then skips it whole.
func (s IgnoreSet) Ignored(rel string) bool {
	rel = strings.TrimLeft(filepath.ToSlash(rel), "/")
	name := rel[strings.LastIndex(strings.TrimSuffix(rel, "/"), "/")+1:]
	for _, p := range s.pats {
		target := rel
		if p.nameOnly {
			target = strings.TrimSuffix(name, "/")
			if strings.HasSuffix(rel, "/") {
				continue // a name pattern leaves out files, never a whole folder
			}
		}
		if p.re.MatchString(target) {
			return true
		}
	}
	return false
}

// globRegexp is pathMatches' glob: "*" also crosses folders, "?" is one character.
func globRegexp(pattern string) string {
	var b strings.Builder
	b.WriteString("^")
	for _, c := range pattern {
		switch c {
		case '*':
			b.WriteString(".*")
		case '?':
			b.WriteString(".")
		default:
			b.WriteString(regexp.QuoteMeta(string(c)))
		}
	}
	b.WriteString("$")
	return b.String()
}

package secrets

import (
	"regexp"
	"strings"
	"time"
)

// Policy is the project's secret-scanning policy, as the ShawSec API returns it.
type Policy struct {
	Enabled       bool         `json:"enabled"`
	FailBuild     bool         `json:"fail_build"`
	Exceptions    []Exception  `json:"exceptions"`
	DisabledRules []string     `json:"disabled_rules"` // kinds of secret the policy does not look for
	CustomRules   []CustomRule `json:"custom_rules"`   // the organization's own kinds of secret
	PolicyName    string       `json:"policy_name"`
}

// CustomRule is one of the organization's own kinds of secret, from its policy: a regular expression whose first
// group (or whole match) is the secret.
type CustomRule struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Pattern string `json:"pattern"`
}

const maxCustom = 20

// ordered is the rules Scan applies, most specific first: the built-in ones for known services, then the
// organization's own patterns, then the loose value-based ones (so a known format is named, not "generic").
var ordered = order(nil)

func order(custom []rule) []rule {
	var specific, loose []rule
	for _, r := range rules {
		if r.loose {
			loose = append(loose, r)
		} else {
			specific = append(specific, r)
		}
	}
	return append(append(specific, custom...), loose...)
}

// UseCustom adds the policy's own patterns to what Scan looks for. Go's regular expressions run in time linear in
// the line, so a pattern cannot stall CI; one that does not compile, matches an empty line or breaks the limits is
// skipped and named in the result, and the scan goes on without it.
func UseCustom(cs []CustomRule) (skipped []string) {
	var custom []rule
	for i, c := range cs {
		switch {
		case i >= maxCustom:
			skipped = append(skipped, c.Name+": more than 20 patterns")
			continue
		case !strings.HasPrefix(c.ID, "custom-") || len(c.Pattern) > 300:
			skipped = append(skipped, c.Name+": not a valid custom pattern")
			continue
		}
		re, err := regexp.Compile(c.Pattern)
		if err != nil {
			skipped = append(skipped, c.Name+": "+err.Error())
			continue
		}
		if re.MatchString("") {
			skipped = append(skipped, c.Name+": matches an empty line")
			continue
		}
		group := 0
		if re.NumSubexp() > 0 {
			group = 1
		}
		custom = append(custom, rule{id: c.ID, re: re, group: group, minLen: 8})
	}
	ordered = order(custom)
	return skipped
}

// Wanted drops findings of the kinds the policy turned off.
func (p Policy) Wanted(found []Finding) []Finding {
	if len(p.DisabledRules) == 0 {
		return found
	}
	off := map[string]bool{}
	for _, r := range p.DisabledRules {
		off[r] = true
	}
	out := found[:0:0]
	for _, f := range found {
		if !off[f.Rule] {
			out = append(out, f)
		}
	}
	return out
}

// Exception allows secrets by file pattern ("path"), kind ("rule") or one value ("fingerprint").
type Exception struct {
	Kind      string     `json:"kind"`
	Pattern   string     `json:"pattern"`
	Reason    string     `json:"reason"`
	ExpiresAt *time.Time `json:"expires_at"`
}

// Covers reports whether the exception allows f. Same rules as the server (app/services/secrets.py).
func (e Exception) Covers(f Finding, now time.Time) bool {
	if e.ExpiresAt != nil && !e.ExpiresAt.After(now) {
		return false
	}
	switch e.Kind {
	case "path":
		return pathMatches(e.Pattern, f.File)
	case "rule":
		return e.Pattern == f.Rule
	case "fingerprint":
		return e.Pattern == f.Fingerprint
	}
	return false
}

// Allowed returns the exception covering f, if any.
func (p Policy) Allowed(f Finding, now time.Time) *Exception {
	for i := range p.Exceptions {
		if p.Exceptions[i].Covers(f, now) {
			return &p.Exceptions[i]
		}
	}
	return nil
}

// pathMatches is a glob where '*' also crosses folders (tests/* covers tests/a/b.txt) and a pattern
// without '/' matches the file name in any folder (.env.ci).
func pathMatches(pattern, file string) bool {
	file = strings.TrimLeft(file, "/")
	pattern = strings.TrimLeft(strings.TrimSpace(pattern), "/")
	if !strings.Contains(pattern, "/") {
		file = file[strings.LastIndex(file, "/")+1:]
	}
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
	ok, _ := regexp.MatchString(b.String(), file)
	return ok
}

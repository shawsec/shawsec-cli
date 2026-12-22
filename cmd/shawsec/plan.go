package main

import (
	"strings"

	"github.com/shawsec/shawsec-cli/internal/client"
)

// scanSummary says what this run checks, what the scanning rules turn off and what the plan does not include, so a
// missing scan is never a surprise. Nothing from an API that does not send the plan.
func scanSummary(p client.CIPolicy) []string {
	if p.Plan == nil {
		return nil
	}
	on := []string{"dependencies (SCA)"}
	var rules, plan []string
	for _, s := range []struct {
		name   string
		inPlan bool
		mode   string
	}{
		{"secrets", p.Plan.Secrets, p.Secrets.Mode},
		{"licences", p.Plan.Licenses, p.LicenseMode},
		{"infrastructure as code", p.Plan.Iac, p.IacMode},
	} {
		switch {
		case !s.inPlan:
			plan = append(plan, s.name)
		case s.mode == "" || s.mode == "off":
			rules = append(rules, s.name)
		default:
			on = append(on, s.name)
		}
	}
	out := []string{"scanning: " + strings.Join(on, ", ")}
	if len(rules) > 0 {
		out = append(out, "off in your scanning rules: "+strings.Join(rules, ", "))
	}
	if len(plan) > 0 {
		out = append(out, "not in your plan: "+strings.Join(plan, ", "))
	}
	if p.Plan.Sast {
		out = append(out, "code scanning (SAST) is not run in CI: connect the repository in ShawSec for it")
	}
	return out
}

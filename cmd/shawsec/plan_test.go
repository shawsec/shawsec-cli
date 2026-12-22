package main

import (
	"reflect"
	"testing"

	"github.com/shawsec/shawsec-cli/internal/client"
)

func TestScanSummary(t *testing.T) {
	pol := func(plan *client.Plan, secrets, licences, iac string) client.CIPolicy {
		p := client.CIPolicy{Plan: plan, LicenseMode: licences, IacMode: iac}
		p.Secrets.Mode = secrets
		return p
	}
	for _, c := range []struct {
		name string
		in   client.CIPolicy
		want []string
	}{
		{"an API without the plan", pol(nil, "warn", "warn", "warn"), nil},
		{"everything", pol(&client.Plan{Secrets: true, Licenses: true, Iac: true, Sast: true}, "fail", "warn", "warn"),
			[]string{"scanning: dependencies (SCA), secrets, licences, infrastructure as code",
				"code scanning (SAST) is not run in CI: connect the repository in ShawSec for it"}},
		{"starter, secrets off in the rules", pol(&client.Plan{Secrets: true, Licenses: true}, "off", "warn", "off"),
			[]string{"scanning: dependencies (SCA), licences", "off in your scanning rules: secrets",
				"not in your plan: infrastructure as code"}},
	} {
		if got := scanSummary(c.in); !reflect.DeepEqual(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}

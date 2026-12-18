package sbom

import (
	"strings"
	"testing"
)

func TestCleanStepRedactsBuildArgsAndSecrets(t *testing.T) {
	cases := map[string]string{
		"RUN |2 NPM_TOKEN=npm_abcdef123456 VERSION=1.2 /bin/sh -c npm ci # buildkit": "RUN NPM_TOKEN=*** VERSION=*** npm ci",
		"|1 GH_PAT=ghp_xyz /bin/sh -c make":                                          "RUN GH_PAT=*** make",
		"ENV API_KEY=sk-live-123 DEBUG=1":                                            "ENV API_KEY=*** DEBUG=1",
		"/bin/sh -c #(nop)  ENV DB_PASSWORD hunter2hunter2":                          "ENV DB_PASSWORD ***",
		"RUN apt-get install -y curl":                                                "RUN apt-get install -y curl",
		"COPY . /app # buildkit":                                                     "COPY . /app",
	}
	for in, want := range cases {
		got := cleanStep(in)
		if got != want {
			t.Errorf("cleanStep(%q) = %q, want %q", in, got, want)
		}
		for _, leak := range []string{"npm_abcdef", "ghp_xyz", "sk-live", "hunter2"} {
			if strings.Contains(got, leak) {
				t.Errorf("cleanStep(%q) leaks %q", in, leak)
			}
		}
	}
}

package source

import "testing"

func TestStripCredentials(t *testing.T) {
	cases := map[string]string{
		"https://gitlab-ci-token:glcbt-abc123@gitlab.com/acme/app.git": "https://gitlab.com/acme/app.git",
		"https://x-access-token:ghs_abc@github.com/acme/app":           "https://github.com/acme/app",
		"https://github.com/acme/app":                                  "https://github.com/acme/app",
		"git@github.com:acme/app.git":                                  "git@github.com:acme/app.git",
		"":                                                             "",
	}
	for in, want := range cases {
		if got := stripCredentials(in); got != want {
			t.Errorf("stripCredentials(%q) = %q, want %q", in, got, want)
		}
	}
	env := map[string]string{"JENKINS_URL": "https://ci", "GIT_URL": "https://bot:s3cr3t@git.acme.com/app.git", "GIT_COMMIT": "abc", "BRANCH_NAME": "main"}
	in := Detect(func(k string) string { return env[k] }, t.TempDir())
	if in.RepoURL != "https://git.acme.com/app.git" {
		t.Fatalf("credentials kept in repo URL: %q", in.RepoURL)
	}
}

package source

import "testing"

func env(m map[string]string) func(string) string { return func(k string) string { return m[k] } }

func TestGitHubActions(t *testing.T) {
	in := Detect(env(map[string]string{
		"GITHUB_ACTIONS": "true", "GITHUB_SERVER_URL": "https://github.com", "GITHUB_REPOSITORY": "acme/router",
		"GITHUB_SHA": "abc123", "GITHUB_REF_NAME": "v1.2.0", "GITHUB_RUN_ID": "77",
	}), t.TempDir())
	if in.RepoURL != "https://github.com/acme/router" || in.Commit != "abc123" || in.Branch != "v1.2.0" ||
		in.RunURL != "https://github.com/acme/router/actions/runs/77" || in.CI != "github" {
		t.Fatalf("%+v", in)
	}
}

func TestGitLabAndJenkins(t *testing.T) {
	in := Detect(env(map[string]string{"GITLAB_CI": "true", "CI_PROJECT_URL": "https://gitlab.com/acme/fw",
		"CI_COMMIT_SHA": "f00d", "CI_COMMIT_REF_NAME": "main", "CI_JOB_URL": "https://gitlab.com/acme/fw/-/jobs/9"}), t.TempDir())
	if in.CI != "gitlab" || in.Branch != "main" || in.RunURL != "https://gitlab.com/acme/fw/-/jobs/9" {
		t.Fatalf("%+v", in)
	}
	in = Detect(env(map[string]string{"JENKINS_URL": "https://ci", "GIT_URL": "git@github.com:acme/x.git",
		"GIT_BRANCH": "origin/main", "GIT_COMMIT": "beef"}), t.TempDir())
	if in.CI != "jenkins" || in.Branch != "main" || in.RepoURL != "git@github.com:acme/x.git" {
		t.Fatalf("%+v", in)
	}
}

func TestNoCINoGit(t *testing.T) {
	if in := Detect(env(nil), t.TempDir()); in != (Info{}) {
		t.Fatalf("%+v", in)
	}
}

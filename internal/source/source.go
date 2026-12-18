// Package source finds where a build comes from: repository, commit, branch and the CI run, from the
// CI platform's environment variables, else from the local git checkout. ShawSec links findings back
// to the code with it. It never reads tokens: the server also strips any credential from the URL.
package source

import (
	"net/url"
	"os"
	"os/exec"
	"strings"
)

type Info struct {
	RepoURL string `json:"repo_url,omitempty"`
	Commit  string `json:"commit,omitempty"`
	Branch  string `json:"branch,omitempty"`
	CI      string `json:"ci,omitempty"`
	RunURL  string `json:"run_url,omitempty"`
}

// Detect reads the environment (getenv) and, for anything missing, git in dir.
func Detect(getenv func(string) string, dir string) Info {
	e := getenv
	var in Info
	switch {
	case e("GITHUB_ACTIONS") == "true":
		server := e("GITHUB_SERVER_URL")
		in = Info{CI: "github", RepoURL: server + "/" + e("GITHUB_REPOSITORY"), Commit: e("GITHUB_SHA"),
			Branch: first(e("GITHUB_HEAD_REF"), e("GITHUB_REF_NAME"))}
		if id := e("GITHUB_RUN_ID"); id != "" {
			in.RunURL = server + "/" + e("GITHUB_REPOSITORY") + "/actions/runs/" + id
		}
	case e("GITLAB_CI") == "true":
		in = Info{CI: "gitlab", RepoURL: e("CI_PROJECT_URL"), Commit: e("CI_COMMIT_SHA"),
			Branch: first(e("CI_COMMIT_BRANCH"), e("CI_COMMIT_REF_NAME")), RunURL: first(e("CI_JOB_URL"), e("CI_PIPELINE_URL"))}
	case e("BITBUCKET_BUILD_NUMBER") != "":
		in = Info{CI: "bitbucket", RepoURL: e("BITBUCKET_GIT_HTTP_ORIGIN"), Commit: e("BITBUCKET_COMMIT"), Branch: e("BITBUCKET_BRANCH")}
		if in.RepoURL != "" {
			in.RunURL = in.RepoURL + "/pipelines/results/" + e("BITBUCKET_BUILD_NUMBER")
		}
	case e("TF_BUILD") == "True":
		in = Info{CI: "azure", RepoURL: e("BUILD_REPOSITORY_URI"), Commit: e("BUILD_SOURCEVERSION"), Branch: e("BUILD_SOURCEBRANCHNAME")}
		if c, p, id := e("SYSTEM_COLLECTIONURI"), e("SYSTEM_TEAMPROJECT"), e("BUILD_BUILDID"); c != "" && id != "" {
			in.RunURL = strings.TrimRight(c, "/") + "/" + p + "/_build/results?buildId=" + id
		}
	case e("CIRCLECI") == "true":
		in = Info{CI: "circleci", RepoURL: e("CIRCLE_REPOSITORY_URL"), Commit: e("CIRCLE_SHA1"), Branch: e("CIRCLE_BRANCH"), RunURL: e("CIRCLE_BUILD_URL")}
	case e("JENKINS_URL") != "":
		in = Info{CI: "jenkins", RepoURL: e("GIT_URL"), Commit: e("GIT_COMMIT"),
			Branch: strings.TrimPrefix(first(e("BRANCH_NAME"), e("GIT_BRANCH")), "origin/"), RunURL: e("BUILD_URL")}
	}
	if in.RepoURL == "" {
		in.RepoURL = git(dir, "remote", "get-url", "origin")
	}
	if in.Commit == "" {
		in.Commit = git(dir, "rev-parse", "HEAD")
	}
	if in.Branch == "" {
		if b := git(dir, "rev-parse", "--abbrev-ref", "HEAD"); b != "HEAD" {
			in.Branch = b
		}
	}
	in.RepoURL, in.RunURL = stripCredentials(in.RepoURL), stripCredentials(in.RunURL)
	return in
}

// stripCredentials drops a user name and password from a URL (https://gitlab-ci-token:TOKEN@host/repo):
// clone URLs often carry the CI job's token, which must not leave the machine.
func stripCredentials(raw string) string {
	if raw == "" {
		return raw
	}
	if u, err := url.Parse(raw); err == nil && u.Scheme != "" {
		u.User = nil
		return u.String()
	}
	// scp-like (git@host:org/repo.git) or unparsable: cut anything before the last '@' in the authority part
	if i := strings.Index(raw, "://"); i >= 0 {
		rest := raw[i+3:]
		host := rest
		if j := strings.IndexByte(rest, '/'); j >= 0 {
			host = rest[:j]
		}
		if k := strings.LastIndexByte(host, '@'); k >= 0 {
			return raw[:i+3] + rest[k+1:]
		}
	}
	return raw
}

// Getenv is os.Getenv, for callers.
var Getenv = os.Getenv

func first(v ...string) string {
	for _, s := range v {
		if s != "" {
			return s
		}
	}
	return ""
}

func git(dir string, args ...string) string {
	cmd := exec.Command("git", append([]string{"-C", dir}, args...)...)
	out, err := cmd.Output()
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(out))
}

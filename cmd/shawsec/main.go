// shawsec: generate SBOMs and send them to ShawSec from any CI pipeline; sign in as yourself to use Teelo AI from
// an editor or an AI agent (shawsec mcp).
package main

import (
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/shawsec/shawsec-cli/internal/client"
	"github.com/shawsec/shawsec-cli/internal/iac"
	"github.com/shawsec/shawsec-cli/internal/manifests"
	"github.com/shawsec/shawsec-cli/internal/sbom"
	"github.com/shawsec/shawsec-cli/internal/secrets"
	"github.com/shawsec/shawsec-cli/internal/source"
)

var version = "dev" // set at build time: -ldflags "-X main.version=v0.1.0"

const usage = `shawsec: know what you ship, and hear when it is exploited (ShawSec, from your CI pipeline)

Usage:
  shawsec sbom [path] [-o bom.cdx.json] [--tool syft|cdxgen|trivy]
  shawsec sbom --image ghcr.io/acme/app:1.2.0 [-o bom.cdx.json]

  What can be scanned (with syft):
    a directory           source code, or any root filesystem: LXC/LXD (/var/lib/lxc/NAME/rootfs),
                          a Yocto/Buildroot rootfs, an unpacked firmware image
    --image REF           Docker, Podman or containerd image (local first, then the registry)
    --image registry:REF  pull straight from the registry (no daemon); credentials from
                          ~/.docker/config.json or SYFT_REGISTRY_AUTH_USERNAME / _PASSWORD
    --image docker-archive:app.tar | oci-archive:app.tar | oci-dir:path | singularity:app.sif
    --dockerfile FILE|DIR builds a Dockerfile or Containerfile with docker, podman or buildah,
                          scans the image, then removes it. Options: --context DIR,
                          --build-arg KEY=VALUE (repeatable), --builder docker|podman|buildah
  shawsec push --asset <slug> --version <version> [--branch-scan] [--file bom.cdx.json] [--name "Display name"] [--kind software|container|firmware|mobile|device]
  shawsec version

  shawsec login [--no-browser] [--name "my laptop"]
                        sign in as yourself: approve the code in ShawSec (browser). Kept in your config folder.
  shawsec whoami        who you are signed in as
  shawsec logout        end this sign-in
  shawsec mcp           an MCP server for VS Code, Claude, Cursor and other AI agents: Teelo AI and its
                        read-only look-ups, as you. Changes it proposes wait for approval in ShawSec.

  --asset is the slug of the repository or container image in ShawSec, e.g. ledger-pos; it is created on its
  first upload. --project and --product (SHAWSEC_PROJECT, SHAWSEC_PRODUCT) still work but are deprecated.

Environment:
  SHAWSEC_TOKEN    API key from ShawSec (Settings > API keys). Required for push.
  SHAWSEC_ASSET    default for --asset
  SHAWSEC_API_URL  API address (default ` + defaultAPI + `)

In GitHub Actions, push also writes the step's outputs and a job summary (see shawsec/scan-action).

Typical CI step:
  shawsec sbom . -o bom.cdx.json && shawsec push --asset ledger-pos --version "$GIT_TAG"
`

// defaultAPI is ShawSec's API; SHAWSEC_API_URL points the CLI elsewhere.
const defaultAPI = "https://api.shawsec.ai"

func main() { os.Exit(run(os.Args[1:])) }

func run(args []string) int {
	if len(args) == 0 {
		fmt.Fprint(os.Stderr, usage)
		return 2
	}
	switch args[0] {
	case "sbom":
		return cmdSBOM(args[1:])
	case "push":
		return cmdPush(args[1:])
	case "login":
		return cmdLogin(args[1:])
	case "logout":
		return cmdLogout(args[1:])
	case "whoami":
		return cmdWhoami(args[1:])
	case "mcp":
		return cmdMCP(args[1:])
	case "version", "--version", "-v":
		fmt.Println("shawsec", version)
		return 0
	case "help", "--help", "-h":
		fmt.Print(usage)
		return 0
	default:
		fmt.Fprintf(os.Stderr, "unknown command %q\n\n%s", args[0], usage)
		return 2
	}
}

func cmdSBOM(args []string) int {
	fs := flag.NewFlagSet("sbom", flag.ContinueOnError)
	out := fs.String("o", "bom.cdx.json", "output file (CycloneDX JSON)")
	tool := fs.String("tool", "", "force a generator: syft, cdxgen or trivy")
	image := fs.String("image", "", "scan a container image instead of a directory, e.g. ghcr.io/acme/app:1.2.0 or docker-archive:app.tar")
	dockerfile := fs.String("dockerfile", "", "with --image: the Dockerfile the image was built from (names the base image).\n"+
		"Alone: build this Dockerfile/Containerfile (or a folder holding one) and scan that image, for pipelines that build no image")
	asset := fs.String("asset", os.Getenv("SHAWSEC_ASSET"), "the repository's or container image's slug in ShawSec (default: $SHAWSEC_ASSET): with SHAWSEC_TOKEN, applies its scan policy")
	project := fs.String("project", "", "deprecated: use --asset")
	product := fs.String("product", "", "deprecated: use --asset")
	buildCtx := fs.String("context", "", "build context for --dockerfile (default: the file's folder)")
	builder := fs.String("builder", "", "force a builder for --dockerfile: docker, podman or buildah")
	var buildArgs multiFlag
	fs.Var(&buildArgs, "build-arg", "build argument for --dockerfile, KEY=VALUE (repeatable)")
	if err := fs.Parse(reorder(args)); err != nil {
		return 2
	}
	target := sbom.Target{Path: ".", Image: *image}
	if fs.NArg() > 0 {
		if *image != "" || *dockerfile != "" {
			fmt.Fprintln(os.Stderr, "error: give a path, --image or --dockerfile, not several")
			return 2
		}
		target.Path = fs.Arg(0)
	}
	pol := scanPolicy(assetRef(fs, *asset, *project, *product))
	if *image != "" {
		// the image the pipeline built: scan it as it is, and read its Dockerfile only for the base image
		hint := *dockerfile
		if hint == "" {
			found := sbom.FindDockerfiles(".")
			var left []string
			hint, left = sbom.PickDockerfile(found, pol.Dockerfile, pol.IgnoreDockerfiles)
			if hint == "" && len(left) > 1 {
				fmt.Fprintf(os.Stderr, "note: %d Dockerfiles found (%s). Choose the one that ships in ShawSec\n"+
					"(its Settings > Container security in ShawSec) or pass --dockerfile, to name the image's base layers.\n",
					len(left), strings.Join(left, ", "))
			}
		}
		if hint != "" {
			if _, err := os.Stat(hint); err != nil {
				fmt.Fprintf(os.Stderr, "note: Dockerfile %s not found; scanning the image without it\n", hint)
			} else {
				target.Dockerfile = filepath.ToSlash(hint)
				target.OwnSteps = sbom.OwnSteps(hint)
			}
		}
	} else if *dockerfile != "" {
		file := *dockerfile
		if st, err := os.Stat(file); err == nil && st.IsDir() {
			if file, err = sbom.FindContainerfile(file); err != nil {
				fmt.Fprintln(os.Stderr, "error:", err)
				return 1
			}
		}
		ctx := *buildCtx
		if ctx == "" {
			ctx = filepath.Dir(file)
		}
		ref, cleanup, err := sbom.BuildImage(file, ctx, *builder, buildArgs)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		defer cleanup()
		target.Image = ref
		target.OwnSteps = sbom.OwnSteps(file)
		target.FromDockerfile = true
		target.Dockerfile = filepath.ToSlash(file)
	} else {
		target.Exclude = pol.IgnorePaths
		if len(pol.IgnorePaths) > 0 {
			fmt.Fprintf(os.Stderr, "skipping %s (scan policy)\n", strings.Join(pol.IgnorePaths, ", "))
		}
	}
	used, err := sbom.Generate(target, *out, *tool)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	fmt.Printf("SBOM written to %s (generated with %s)\n", *out, used)
	if *dockerfile != "" {
		ctx := *buildCtx
		if ctx == "" {
			ctx = filepath.Dir(*dockerfile)
			if st, err := os.Stat(*dockerfile); err == nil && st.IsDir() {
				ctx = *dockerfile
			}
		}
		if hint := sbom.RustHint(ctx, *out); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
		if hint := sbom.GradleHint(ctx, *out); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
	} else if *image == "" {
		if hint := sbom.GradleHint(target.Path, *out); hint != "" {
			fmt.Fprintln(os.Stderr, hint)
		}
	}
	return 0
}

func cmdPush(args []string) int {
	fs := flag.NewFlagSet("push", flag.ContinueOnError)
	asset := fs.String("asset", os.Getenv("SHAWSEC_ASSET"), "the repository's or container image's slug in ShawSec, e.g. ledger-pos (created on its first upload; default: $SHAWSEC_ASSET)")
	project := fs.String("project", "", "deprecated: use --asset")
	product := fs.String("product", "", "deprecated: use --asset")
	ver := fs.String("version", "", "release version, e.g. v5.2.0")
	file := fs.String("file", "bom.cdx.json", "SBOM file (CycloneDX or SPDX JSON)")
	name := fs.String("name", "", "display name, used when ShawSec creates it on its first upload")
	kind := fs.String("kind", "", "optional: ShawSec detects what it is from the SBOM (image: container, firmware build SBOM: firmware)")
	secretsDir := fs.String("secrets-dir", ".", "source folder to check for secrets, when secret scanning is on")
	branchScan := fs.Bool("branch-scan", false, "with no --version (a push to a branch, not a tag): upload a scan of the branch instead of a release; ShawSec keeps it only for the watched branch, to confirm merged fixes")
	gateWait := fs.Duration("gate-timeout", 10*time.Minute, "how long to wait for ShawSec's verdict when a build gate is on")
	if err := fs.Parse(args); err != nil {
		return 2
	}
	token := os.Getenv("SHAWSEC_TOKEN")
	api := os.Getenv("SHAWSEC_API_URL")
	if api == "" {
		api = defaultAPI
	}
	ref := assetRef(fs, *asset, *project, *product)
	var missing []string
	if ref.Slug() == "" {
		missing = append(missing, "--asset")
	}
	if *ver == "" && !*branchScan {
		missing = append(missing, "--version")
	}
	if token == "" {
		missing = append(missing, "SHAWSEC_TOKEN")
	}
	if len(missing) > 0 {
		fmt.Fprintln(os.Stderr, "error: missing", strings.Join(missing, ", "))
		return 2
	}
	if err := client.CheckURL(api); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		return 2
	}
	c := client.New(api, token)
	pol, polErr := c.Policy(ref)
	if polErr != nil {
		var apiErr *client.APIError
		// 404: the token may not use this project (/api/v1 never says whether another one exists); 403: older APIs
		if errors.As(polErr, &apiErr) && (apiErr.Status == 403 || apiErr.Status == 404) {
			fmt.Fprintln(os.Stderr, "error:", apiErr.Detail)
			return 1
		}
		// a network hiccup: never block an upload because the policy is unreadable
		fmt.Fprintln(os.Stderr, "note: could not read the CI policy; uploading without it:", polErr)
		pol = &client.CIPolicy{Scan: client.ScanPolicy{Gate: "off"}}
	}
	if polErr == nil {
		for _, line := range scanSummary(*pol) {
			fmt.Fprintln(os.Stderr, line)
		}
	}
	scan := scanSecrets(pol.SecretPolicy(), *secretsDir, *file)
	if scan.failed {
		return 1
	}
	if *ver == "" { // --branch-scan with no version: this push is to a branch
		src := source.Detect(source.Getenv, *secretsDir)
		if src.Branch == "" {
			fmt.Fprintln(os.Stderr, "note: no --version and no branch found in the CI environment; nothing uploaded")
			return 0
		}
		if polErr != nil { // the project's id comes with its policy: without it the scan can't be sent
			fmt.Fprintln(os.Stderr, "error:", polErr)
			return 1
		}
		res, err := c.PushBranch(client.PushInput{Ref: ref, File: *file, Secrets: scan.report, Source: withIgnore(src, scan.ignore)}, pol.Asset, src.Branch)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error:", err)
			return 1
		}
		fmt.Println(res.Detail)
		writeGitHubOutputs(map[string]string{"asset": ref.Slug(), "status": res.Status, "gate": "off"})
		return 0 // a branch scan never fails the build
	}
	var infra []byte
	if pol.IacMode != "" && pol.IacMode != "off" {
		files := iac.Find(*secretsDir, pol.Scan.IgnorePaths, sbom.Match)
		infra = iac.JSON(files)
		if len(files) > 0 {
			fmt.Fprintf(os.Stderr, "checking %d infrastructure-as-code file(s) (secrets masked before upload)\n", len(files))
		}
	}
	// where the repository declares its dependencies: whether a vulnerable package is its own choice, and the line its
	// upgrade changes (an image's packages are fixed through its build, so none are sent for one)
	var declared []byte
	if *kind != "container" && !imageSBOM(*file) {
		files := manifests.Find(*secretsDir, pol.Scan.IgnorePaths, sbom.Match)
		declared = iac.JSON(files)
		if len(files) > 0 {
			fmt.Fprintf(os.Stderr, "reading %d dependency file(s) for the lines that name packages (secrets masked before upload)\n", len(files))
		}
	}
	res, err := c.PushSBOM(client.PushInput{
		Ref: ref, Version: *ver, File: *file, ProjectName: *name, Kind: *kind, Secrets: scan.report,
		Dockerfiles: sbom.FindDockerfiles(*secretsDir),
		Source:      withIgnore(source.Detect(source.Getenv, *secretsDir), scan.ignore),
		IaC:         infra,
		Manifests:   declared,
	})
	if err != nil {
		var apiErr *client.APIError
		if errors.As(err, &apiErr) && apiErr.Status == 401 {
			fmt.Fprintln(os.Stderr, "error: the API key was rejected. Create a new one in ShawSec under Settings > API keys.")
			return 1
		}
		fmt.Fprintln(os.Stderr, "error:", err)
		return 1
	}
	created := ""
	if res.ProjectCreated {
		created = " (new in ShawSec)"
	}
	fmt.Printf("Uploaded %s %s%s. Release %s is %s; ShawSec will match it against exploited vulnerabilities.\n",
		ref.Slug(), *ver, created, res.ReleaseID, res.Status)
	report := ghReport{Asset: ref.Slug(), Version: *ver, ReleaseID: res.ReleaseID, Status: res.Status, Gate: "off"}
	defer func() { writeGitHub(report) }()
	if scan.blocking > 0 {
		report.Gate, report.Secrets = "failed", scan.blocking
		fmt.Fprintf(os.Stderr, "error: %d secret(s) found with no exception, and your scanning rules fail the build.\n"+
			"Remove them (and rotate them: they are in your history), or add an exception in ShawSec\n"+
			"in its Settings > Secret scanning.\n", scan.blocking)
		return 1
	}
	if pol.WaitsForGate() {
		code, verdict := waitForGate(c, res.ReleaseID, *gateWait)
		report.Gate = verdict
		if verdict == "passed" || verdict == "failed" { // a verdict means ShawSec processed the release
			report.Status = "ready"
		}
		return code
	}
	return 0
}

// waitForGate waits for ShawSec to match the release, then fails the build if the build gate says so. The verdict
// is passed, failed, timeout or error (for the GitHub outputs).
func waitForGate(c *client.Client, releaseID string, timeout time.Duration) (int, string) {
	fmt.Fprintln(os.Stderr, "waiting for ShawSec's verdict (a build gate is on)...")
	deadline := time.Now().Add(timeout)
	for {
		g, err := c.Gate(releaseID)
		if err != nil {
			fmt.Fprintln(os.Stderr, "error: could not read the build gate:", err)
			return 1, "error"
		}
		if g.Ready {
			if g.Status == "failed" {
				fmt.Fprintln(os.Stderr, "error: ShawSec could not process the SBOM; see the release in ShawSec")
				return 1, "error"
			}
			if g.LicenseWarnings > 0 {
				fmt.Fprintf(os.Stderr, "note: %d component(s) have a licence to review or that your scanning rules deny (reported only). See Licences in ShawSec.\n", g.LicenseWarnings)
			}
			if g.IacWarnings > 0 {
				fmt.Fprintf(os.Stderr, "note: %d infrastructure-as-code issue(s) reported (not failing the build). See AI Code Analysis in ShawSec.\n", g.IacWarnings)
			}
			if g.Passed {
				fmt.Println("build gate passed")
				return 0, "passed"
			}
			if len(g.Licenses) > 0 {
				fmt.Fprintf(os.Stderr, "build gate failed: %d component(s) with a licence your scanning rules deny\n", len(g.Licenses))
				for _, l := range g.Licenses {
					fmt.Fprintf(os.Stderr, "  %-40s %s\n", l.Component, strings.Join(l.Licenses, ", "))
				}
				fmt.Fprintln(os.Stderr, "Replace them, or allow the package in ShawSec (Licences > the component > Allow).")
			}
			if len(g.Iac) > 0 {
				fmt.Fprintf(os.Stderr, "build gate failed: %d infrastructure-as-code issue(s)\n", len(g.Iac))
				for _, x := range g.Iac {
					fmt.Fprintf(os.Stderr, "  %-8s %s:%d  %s\n", x.Severity, x.File, x.Line, x.Title)
				}
				fmt.Fprintln(os.Stderr, "Fix them, or switch the check off in Settings > Scanning (or its own Settings > Security scanning).")
			}
			if len(g.Blocking) == 0 {
				return 1, "failed"
			}
			fmt.Fprintf(os.Stderr, "build gate failed: %d finding(s) to fix\n", len(g.Blocking))
			for _, f := range g.Blocking {
				sev, fix := "unknown", "no fixed version yet"
				if f.Severity != nil {
					sev = strings.ToLower(*f.Severity)
				}
				if f.FixedIn != nil {
					fix = "upgrade to " + *f.FixedIn
				}
				mark := ""
				if f.Exploited {
					mark = " EXPLOITED"
				}
				fmt.Fprintf(os.Stderr, "  %-18s %-8s%s  %s  (%s)\n", f.Name, sev, mark, f.Component, fix)
			}
			fmt.Fprintln(os.Stderr, "Fix them, or record a decision (not affected) in ShawSec. The gate is in Settings > Scanning, or its own Settings > Security scanning.")
			return 1, "failed"
		}
		if time.Now().After(deadline) {
			fmt.Fprintln(os.Stderr, "error: ShawSec did not finish matching in time; raise --gate-timeout or check the release in ShawSec")
			return 1, "timeout"
		}
		time.Sleep(5 * time.Second)
	}
}

// assetRef is the repository or container image to upload to: --asset (or SHAWSEC_ASSET). Without it, the
// deprecated --project / SHAWSEC_PROJECT, or --product / SHAWSEC_PRODUCT (with --project as the old sub-project
// inside it; the server maps the pair to one slug), still work and warn once on stderr.
func assetRef(fs *flag.FlagSet, asset, project, product string) client.Ref {
	if asset != "" {
		return client.Ref{Project: asset}
	}
	given := map[string]bool{}
	fs.Visit(func(f *flag.Flag) { given[f.Name] = true })
	from := "--project"
	if project == "" && !given["project"] {
		project, from = os.Getenv("SHAWSEC_PROJECT"), "SHAWSEC_PROJECT"
	}
	if product == "" && !given["project"] {
		product = os.Getenv("SHAWSEC_PRODUCT")
	}
	if product != "" {
		from = "--product"
		if !given["product"] {
			from = "SHAWSEC_PRODUCT"
		}
	}
	ref := client.Ref{Product: product, Project: project}
	if ref.Slug() != "" {
		fmt.Fprintf(os.Stderr, "warning: %s is deprecated; this uploads to %q, so use --asset %s instead\n", from, ref.Slug(), ref.Slug())
	}
	return ref
}

// scanPolicy reads the project's scan policy when a token and project are given; defaults otherwise.
func scanPolicy(ref client.Ref) client.ScanPolicy {
	token := os.Getenv("SHAWSEC_TOKEN")
	if token == "" || ref.Slug() == "" {
		return client.ScanPolicy{}
	}
	api := os.Getenv("SHAWSEC_API_URL")
	if api == "" {
		api = defaultAPI
	}
	if err := client.CheckURL(api); err != nil {
		fmt.Fprintln(os.Stderr, "note: not reading the scan policy:", err)
		return client.ScanPolicy{}
	}
	pol, err := client.New(api, token).Policy(ref)
	if err != nil {
		fmt.Fprintln(os.Stderr, "note: could not read the scan policy; using the defaults:", err)
		return client.ScanPolicy{}
	}
	return pol.Scan
}

// uploadSource is where the build comes from, with the repository's .shawsecignore patterns: ShawSec keeps them with
// the release and shows them in the repository's settings.
type uploadSource struct {
	source.Info
	SecretIgnore []string `json:"secret_ignore,omitempty"`
}

func withIgnore(src source.Info, patterns []string) uploadSource {
	return uploadSource{Info: src, SecretIgnore: patterns}
}

type secretScan struct {
	ignore   []string // the repository's .shawsecignore patterns, sent with the upload so ShawSec shows them
	report   []byte   // JSON for the upload; nil when scanning is off
	blocking int      // secrets without an exception, when the policy fails the build
	failed   bool     // could not scan although the policy asks for it
}

// scanSecrets applies the project's secret-scanning policy: off unless someone turned it on for the project.
func scanSecrets(pol secrets.Policy, dir, sbomFile string) secretScan {
	if !pol.Enabled {
		return secretScan{}
	}
	if v := strings.ToLower(os.Getenv("SHAWSEC_SECRET_CODE")); v == "off" || v == "0" || v == "false" {
		secrets.ContextLines = 0 // send no code around secrets, only rule, place, preview and fingerprint
	}
	for _, s := range secrets.UseCustom(pol.CustomRules) {
		fmt.Fprintln(os.Stderr, "warning: skipping your own secret pattern", s)
	}
	patterns, unusable, err := secrets.ReadIgnore(dir)
	if err != nil {
		fmt.Fprintf(os.Stderr, "warning: could not read %s: %v\n", secrets.IgnoreFile, err)
	}
	for _, u := range unusable {
		fmt.Fprintf(os.Stderr, "warning: %s: skipping %s\n", secrets.IgnoreFile, u)
	}
	found, _, err := secrets.ScanIgnoring(dir, secrets.CompileIgnore(patterns), sbomFile)
	if err != nil {
		fmt.Fprintln(os.Stderr, "error: secret scan failed:", err)
		return secretScan{failed: pol.FailBuild}
	}
	if len(patterns) > 0 {
		fmt.Fprintf(os.Stderr, "secret scan: leaving out what %s lists (%d pattern(s))\n", secrets.IgnoreFile, len(patterns))
	}
	found = pol.Wanted(found)
	now := time.Now()
	blocking := 0
	for _, f := range found {
		if exc := pol.Allowed(f, now); exc != nil {
			fmt.Fprintf(os.Stderr, "  allowed  %-22s %s:%d  %s  (exception: %s)\n", f.Rule, f.File, f.Line, f.Preview, exc.Reason)
			continue
		}
		blocking++
		fmt.Fprintf(os.Stderr, "  SECRET   %-22s %s:%d  %s\n", f.Rule, f.File, f.Line, f.Preview)
	}
	via := ""
	if pol.PolicyName != "" {
		via = " (policy: " + pol.PolicyName + ")"
	}
	fmt.Fprintf(os.Stderr, "secret scan%s: %d found, %d allowed by exceptions, %d to fix\n", via, len(found), len(found)-blocking, blocking)
	report, _ := json.Marshal(found)
	if found == nil {
		report = []byte("[]")
	}
	out := secretScan{report: report, ignore: patterns}
	if pol.FailBuild {
		out.blocking = blocking
	}
	return out
}

// multiFlag collects a repeatable string flag.
type multiFlag []string

func (m *multiFlag) String() string     { return strings.Join(*m, ",") }
func (m *multiFlag) Set(v string) error { *m = append(*m, v); return nil }

// reorder lets flags follow the positional path: "shawsec sbom . -o x.json".
func reorder(args []string) []string {
	var flags, pos []string
	for i := 0; i < len(args); i++ {
		if strings.HasPrefix(args[i], "-") {
			flags = append(flags, args[i])
			if !strings.Contains(args[i], "=") && i+1 < len(args) {
				flags = append(flags, args[i+1])
				i++
			}
		} else {
			pos = append(pos, args[i])
		}
	}
	return append(flags, pos...)
}

// imageSBOM reports whether the SBOM is a container image's: CycloneDX names what it describes in
// metadata.component.type, "container" for an image (as ShawSec tells an image from source).
func imageSBOM(path string) bool {
	f, err := os.Open(path)
	if err != nil {
		return false
	}
	defer f.Close()
	var doc struct {
		Metadata struct {
			Component struct {
				Type string `json:"type"`
			} `json:"component"`
		} `json:"metadata"`
	}
	if json.NewDecoder(f).Decode(&doc) != nil {
		return false
	}
	return doc.Metadata.Component.Type == "container"
}

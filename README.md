# shawsec-cli

The [ShawSec](https://shawsec.ai) command line for any CI pipeline: for each release it scans dependencies and OS
packages (SCA, through an SBOM), licences, secrets and infrastructure as code, and sends the results to ShawSec, so you
know what you ship and hear within minutes when part of it is exploited. Secret values never leave your runner.
Single static Go binary.

On GitHub Actions, use [shawsec/scan-action](https://github.com/shawsec/scan-action).

## Commands
```bash
shawsec sbom [path] -o bom.cdx.json     # uses syft, cdxgen or trivy if installed
shawsec push --asset ledger-pos --version v5.2.0 --file bom.cdx.json [--name "Ledger POS"]
shawsec version
```
`push` needs `SHAWSEC_TOKEN`, an API key with the CLI's scopes (create it in ShawSec under Settings > API keys). `SHAWSEC_API_URL` defaults to
`https://api.shawsec.ai`; for local development use `http://localhost:5004`. Plain `http://` is refused for any
other host, so the token is never sent unencrypted.

**API:** the CLI calls ShawSec's resource API, `/api/v1`: `GET /api/v1/ci-policy` before it scans, then
`POST /api/v1/evidence` for a release (`POST /api/v1/scans` for a branch scan), and `GET /api/v1/releases/{id}/gate`
while it waits for the build gate. Uploads carry an `Idempotency-Key`, and the CLI retries them with the same key
when the connection drops or ShawSec is busy (429, 502, 503, 504), so a retried upload is recorded once. A
`Warning` header from the API is printed on stderr (`Warning: …`), as kubectl does. CLI versions before this one called
the older `/v1` API, which ShawSec no longer serves (removed 2026-12-22): upgrade them.

Branch scans: add `--branch-scan` and pass an empty `--version` on pushes to a branch (the CI templates do this).
Tags upload a release; a push to the watched branch (set in ShawSec, default the repository's branch or
`main`) uploads a branch scan instead. It is not a release: it never shows in reports or VEX, and only confirms that
a merged fix removed the vulnerability before the next release ships it. Pushes to other branches are ignored, and a
branch scan never fails the build.

Firmware: generate the SBOM with your build system (Yocto `create-spdx`, Zephyr `west spdx`, `esp-idf-sbom`)
and pass it with `--file`. CycloneDX and SPDX JSON are accepted.

## Teelo AI in your editor and AI agents

Sign in as yourself (not an API key) and use Teelo AI and ShawSec's data from VS Code, Claude, Cursor or any
MCP client:

```sh
shawsec login            # approve the code in ShawSec; the sign-in is saved in your config folder (0600)
shawsec whoami
claude mcp add shawsec -- shawsec mcp   # Claude Code; other clients run the command "shawsec mcp" over stdio
shawsec logout
```

`shawsec mcp` gives Teelo AI's read-only look-ups (findings, packages, SBOMs, secrets, code issues, fixes,
Kubernetes workloads, runtime incidents) and `ask_teelo`. Changes Teelo AI proposes wait for approval in ShawSec.
A sign-in can call only Teelo AI and these look-ups; see and end your sign-ins in Settings > Profile. An editor that
cannot run `shawsec login` can put the sign-in's token in `SHAWSEC_TOKEN`.

The Claude skill in [`skills/shawsec`](skills/shawsec/SKILL.md) tells Claude when and how to use it: copy the folder
to `~/.claude/skills/`.

## What can be scanned
- **Source code:** `shawsec sbom .` (npm, Maven, Gradle, PyPI, Go, NuGet, Cargo, Composer…)
- **Container images (the usual case):** scan the image your pipeline already built, after the build step:
  `--image app:1.2` (Docker, Podman, containerd, then registry), `--image registry:...`, `docker-archive:`,
  `oci-archive:`, `oci-dir:`, `singularity:`. Add `--dockerfile Dockerfile.prod` to name the Dockerfile it was built
  from: nothing is built, it only tells base-image layers from your own. Without it, the CLI uses its
  scan policy, or the only Dockerfile in the repository.
- **No image in the pipeline:** `shawsec sbom --dockerfile Containerfile` (alone) builds the image with docker, podman
  or buildah, scans it and removes it. The image, not the file, says which package versions were installed.
- **LXC/LXD and other root filesystems** (Yocto/Buildroot rootfs, unpacked firmware): scan the folder.
- **Firmware SBOMs from the build** (Yocto `create-spdx`, Zephyr `west spdx`, esp-idf-sbom): upload with `shawsec push`.

Languages and package managers (lock files in source, installed packages in images): JavaScript (npm, Yarn, pnpm),
Python (pip, Poetry, Pipenv, uv, installed packages, wheel files), PHP (Composer, incl. Laravel and Symfony; PEAR/PECL;
WordPress plugins), Java/Kotlin/Scala (Maven, Gradle with dependency locking, JARs), Android (Gradle lock file), iOS and macOS (Swift Package
Manager, CocoaPods; CocoaPods is matched through NVD as OSV has no CocoaPods data), Flutter/Dart (pubspec.lock), Go (modules and compiled binaries), Rust (Cargo.lock;
binaries built with cargo-auditable), Ruby (Bundler, gems), .NET (NuGet, deps.json, assemblies), Swift, CocoaPods, Dart,
Elixir, Erlang, Haskell, C/C++ (Conan, vcpkg), Lua, R, Nix, OCaml, Homebrew.

Stripped and multi-stage images (tested):
- Multi-stage builds, slim, distroless and `scratch` images work as long as package metadata survives: installed Python
  packages, Composer's `vendor/composer/installed.json`, Go binaries (Go embeds its module list), `cargo-auditable` binaries.
- Python wheel files copied in but not installed are recognised from their file names.
- **Plain Rust binaries record no dependencies.** Build with `cargo auditable build`; `--dockerfile` warns when it sees a
  `Cargo.lock` but no crates in the image.
- **Gradle projects need dependency locking** (`dependencyLocking { lockAllConfigurations() }`, then
  `./gradlew dependencies --write-locks`); `shawsec sbom` warns when it sees a Gradle build without a lock file.
- Compiled mobile apps (APK, AAB, IPA) cannot be scanned for libraries: scan the source instead.
- **Deleting the OS package database** (`rm -rf /var/lib/dpkg`, `/lib/apk/db`, `/var/lib/rpm`) hides OS packages; only a
  few well-known binaries (busybox, curl, openssl and others) are still recognised and matched through NVD by CPE, but
  without the distro's backported fixes, so expect false alarms. Keep the database.

OS packages in images are matched per distro release: Alpine, Wolfi/Chainguard, Debian, Ubuntu, Red Hat (RHEL/UBI),
Rocky Linux, AlmaLinux, SUSE Linux Enterprise, openSUSE Leap and Tumbleweed.

## Scan policy and build gate
Set in ShawSec and read by the CLI with `SHAWSEC_TOKEN`: the Dockerfile in the repository's Settings > Container
security; the paths to skip and the build gate follow the organization's defaults, which a repository or container
image can change in its own Settings > Security scanning:
- **Dockerfile**: a path from the repository root such as `backend/Dockerfile` (a folder means its Dockerfile).
  Without one, `Dockerfile` at the root is used, or the only Dockerfile found. The build context is the Dockerfile's
  folder; ShawSec only reads the base image, nothing is built. For a repository that ships several images, give each
  `push` its own `--dockerfile`.
- **Paths to skip** (`test/**`, `examples/`): `sbom` skips them in source scans when `--asset` (or `SHAWSEC_ASSET`)
  is set.
- **Build gate:** `off`, `exploited` (fail on actively exploited vulnerabilities) or `critical_fixable` (also critical
  ones with a fixed version). With a gate, `push` waits for ShawSec's verdict (`--gate-timeout`, default 10m) and
  exits 1 listing what to fix. In GitHub Actions it also writes the step's outputs (`asset`, `version`,
  `release-id`, `status`, `gate`: off, passed, failed, timeout or error) and a job summary.

The kind (software, container, firmware) is detected from each upload; `--kind` is optional.

## CI templates
Every template does the same two steps on a release tag: generate an SBOM with [Syft](https://github.com/anchore/syft),
then `shawsec push` it. Each also keeps the SBOM as a build artifact (release evidence). Firmware builds pass the SBOM
from their build system instead (Yocto `create-spdx`, Zephyr `west spdx`, esp-idf-sbom).

| CI | File | How it runs |
|---|---|---|
| GitHub Actions | [shawsec/scan-action](https://github.com/shawsec/scan-action) | its own repository and Marketplace listing; Linux, macOS and Windows runners |
| GitLab CI | `ci/gitlab/shawsec.gitlab-ci.yml` | `ghcr.io/shawsec/cli` image |
| Bitbucket Pipelines | `ci/bitbucket/bitbucket-pipelines.yml` | `ghcr.io/shawsec/cli` image |
| CircleCI | `ci/circleci/config.yml` | `ghcr.io/shawsec/cli` image |
| Jenkins | `ci/jenkins/vars/shawsec.groovy` (shared library, built with `make jenkins-library`) | installs CLI + Syft on the agent, or the image with `useDocker: true` |
| Azure DevOps | `ci/azure-devops/shawsec.yml` (step template) | installs CLI + Syft on Linux/macOS agents |
| Anything else | `ci/install.sh --with-syft`, or `docker run ghcr.io/shawsec/cli:0.5.1` | |

Supply chain: third-party actions are pinned by commit SHA, Syft and the CLI are pinned to versions and checked
against their published SHA-256 checksums (`ci/install.sh`, `Dockerfile`), and nothing pipes a remote script into a shell.

## Release
`make release VERSION=v0.5.1` builds `dist/shawsec-<os>-<arch>` plus `dist/checksums.txt`; upload all of them to the
GitHub release `v0.5.1` (releases are immutable). `make image VERSION=v0.5.1` builds `ghcr.io/shawsec/cli:0.5.1`. When
bumping versions, update the defaults in `ci/install.sh`, the image tags in the templates and `cli-version` in
shawsec/scan-action.

## Develop
```bash
make test      # vet + tests
make build     # bin/shawsec
make release   # cross-compiled binaries in dist/
make image     # Docker image with syft included
```

## Secret scanning

If your plan includes secret scanning and it is turned on (a repository's or container image's Settings > Security
scanning in ShawSec), `shawsec push` first checks `--secrets-dir` (default `.`) for passwords, keys and
tokens. Secret values never leave CI: ShawSec receives the rule, file, line, a masked preview and a
fingerprint, plus, by default, up to 5 lines of code on each side of the secret (every secret found in the file
masked, private-key blocks blanked) to help whoever fixes it. Set `SHAWSEC_SECRET_CODE=off` to send no code. Placeholders (`changeme`, `${VAR}`, `<token>`) and low-randomness test values are ignored.
Exceptions (file patterns such as `.env.ci` or `tests/*`, a kind of secret, or one specific secret) are
managed in ShawSec. With "Fail the build", `push` uploads the SBOM and then exits 1 if a secret without
an exception was found.

To leave files out from the repository itself, commit a `.shawsecignore` at the root of `--secrets-dir`: one pattern
a line, `#` for comments. A pattern without `/` matches the file name in any folder (`*.example`, `.env.ci`); with `/`
it matches from the root, and `*` also crosses folders (`test/fixtures/*`); a trailing `/` covers a whole folder
(`testdata/`). Negations (`!`) are not supported. Files it covers are not scanned and nothing from them is sent;
ShawSec shows the patterns in the repository's settings, and its own scans of a connected repository read the same file.

```
# .shawsecignore
test/fixtures/
*.example
.env.ci
```

## Licences and infrastructure as code

Both follow the organization's defaults, and a repository or container image can change them in its own Settings > Security scanning: each off, report only or fail the build.

- **Licences**: ShawSec reads each component's licence from the SBOM and judges it by your scanning rules (licences or whole
  categories, such as strong copyleft, denied or to review; single packages allowed with a reason). With "Fail the
  build", `push` waits for the verdict and exits 1 on a denied licence.
- **Infrastructure as code** (AI Code Analysis in ShawSec): `push` also sends the repository's Terraform and OpenTofu
  (`*.tf`, `*.tofu`), Terragrunt (`terragrunt.hcl`), Helm charts, Pulumi YAML, Ansible playbooks, Azure Bicep and ARM
  templates, Kubernetes manifests and
  CloudFormation templates (YAML or JSON), at most 300 files and 6 MB, read from `--secrets-dir`. Secrets in them are
  masked in CI before upload, paths in the scanning rules' "paths to skip" are left out, and ShawSec keeps only what it
  found, never the files. Nothing is planned, applied or run. With "Fail the build", `push` exits 1 on an issue at the
  scanning rules' severity or worse, listing file, line and what to change.

.NET: besides `packages.lock.json` and `*.deps.json`, the CLI reads exact versions from `.csproj`,
`.fsproj`, `.vbproj`, `Directory.Packages.props` and `packages.config`. For full transitive coverage,
set `RestorePackagesWithLockFile` to `true`.

## Repositories and container images

Each repository or container image you ship is an asset in ShawSec. Push each from its own pipeline with `--asset`
(or `SHAWSEC_ASSET`) set to its slug; `--name` sets the display name when it is new. It is created on its first upload:

    shawsec push --asset ledger-pos-firmware    --version 5.2.0 --file bom.cdx.json --name "Ledger POS firmware"
    shawsec push --asset ledger-pos-android-app --version 3.1.0 --file bom.cdx.json

`--project` and `--product` (and `SHAWSEC_PROJECT`, `SHAWSEC_PRODUCT`) from older versions still work but are
deprecated and print a warning. ShawSec maps them to one slug: `--product ledger-pos` alone (or with `--project main`)
uploads to `ledger-pos`, and `--product ledger-pos --project firmware` to `ledger-pos-firmware`. Switch to `--asset`
with that slug.

## Licence

Apache License 2.0: see [LICENSE](LICENSE). Copyright 2026 ShawSec.

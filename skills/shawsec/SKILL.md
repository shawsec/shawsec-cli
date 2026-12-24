---
name: shawsec
description: Use when the user asks about the security of their code, dependencies, containers or Kubernetes clusters in ShawSec, such as findings, CVEs, vulnerable packages, SBOMs, leaked secrets, SAST or IaC issues, fix pull requests, CRA reports or runtime incidents, or asks what to fix first or how to fix a finding. Uses the shawsec MCP server (shawsec mcp) to read ShawSec's data and ask Teelo AI.
---

# ShawSec

ShawSec keeps the organization's security data: findings from dependency (SCA), code (SAST), secret and
infrastructure-as-code scans, SBOMs, licenses, Kubernetes workloads and runtime incidents, and the fixes made for them.

## Setup (once)

1. Install the shawsec CLI: download it from the shawsec-cli releases on GitHub, or run `ci/install.sh` from that
   repository (it checks the release's SHA-256 checksum).
2. Sign in as yourself: `shawsec login` (approve the code in the browser).
3. Add the MCP server, for example in Claude Code: `claude mcp add shawsec -- shawsec mcp`

If a tool says the sign-in ended or was revoked, ask the user to run `shawsec login` again.

## How to use it

- Facts first, from the look-ups: `list_projects` for the repositories and container images, `search_findings`
  and `get_finding` for vulnerabilities, `find_package` for "do we use X anywhere", `list_secrets`, `code_issues`,
  `sbom`, `list_fixes`, `cluster_workloads`, `runtime_incidents`. Each lists its arguments.
- `ask_teelo` for a worked answer: what is exploitable, what to fix first, how to fix one finding, a short report.
  Pass the `chat` it returns to ask a follow-up in the same chat.
- When working in a repository, match it to its ShawSec repository by name (`list_projects`), then look at its
  findings before suggesting dependency changes.
- Quote CVE ids, package versions and fixed versions exactly as the tools give them. Don't guess a fixed version.

## What it cannot do

Everything here reads. Teelo AI may propose a change, such as a fix pull request or an accepted risk. It lists the
change and links to ShawSec, and nothing happens until a person approves it there. Never tell the user a change was
made when it was only proposed. To change code locally, edit the files in the workspace as usual and let the user
review the diff.

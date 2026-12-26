// ShawSec step for Jenkins (shared library).
//
// Add this repository as a Global Pipeline Library named "shawsec" (Manage Jenkins > System),
// store your CI token as a "Secret text" credential with id "shawsec-token", then:
//
//   @Library('shawsec@v0.5.1') _
//   pipeline {
//     agent any
//     stages {
//       stage('SBOM') {
//         when { anyOf { buildingTag(); branch 'main' } }   // main: the branch ShawSec watches
//         steps { shawsec(asset: 'gateway-y', version: env.TAG_NAME) }
//
// On a tag it uploads a release. On a branch (no version) it uploads a branch scan: not a release, it confirms
// merged fixes, and ShawSec keeps it only for the watched branch.
//       }
//     }
//   }
//
// Firmware: shawsec(asset: 'gateway-y', kind: 'firmware', sbomFile: 'build/tmp/deploy/spdx/gateway.spdx.json')
// Image you built: shawsec(asset: 'gateway-y', scanImage: "registry/app:${env.TAG_NAME}", dockerfile: 'Dockerfile.prod')
//   (the Dockerfile is only a hint that names the base image)
// No image built: shawsec(asset: 'gateway-y', dockerfile: 'Dockerfile')  (built on the agent, scanned, removed)
// Container image: shawsec(asset: 'gateway-y', scanImage: "registry.acme.com/gateway:${env.TAG_NAME}")
//   (uses the agent's Docker/Podman images first, then pulls from the registry)
// By default installs the CLI and syft on the agent (Linux or macOS) with checksum checks.
// With useDocker: true it runs inside the ghcr.io/shawsec/cli image instead (needs the Docker Pipeline plugin).

def call(Map args = [:]) {
  String asset = args.asset ?: ''  // its slug in ShawSec, e.g. gateway-y (created on its first upload)
  String product = args.product ?: ''  // deprecated: use asset. Given, project is the old sub-project inside it
  String project = args.project ?: ''  // deprecated: use asset
  if (!asset && !project && !product) error('shawsec: asset is required')
  String name = args.name ?: ''  // optional: display name when it is new
  String version = args.version ?: env.TAG_NAME ?: ''  // empty: a branch scan, not a release
  String kind = args.kind ?: ''  // optional: ShawSec detects it from the SBOM
  String path = args.path ?: '.'
  String sbomFile = args.sbomFile ?: ''
  String scanImage = args.scanImage ?: ''
  String dockerfile = args.dockerfile ?: ''
  String apiUrl = args.apiUrl ?: 'https://api.shawsec.ai'
  String credentialsId = args.credentialsId ?: 'shawsec-token'
  String image = args.image ?: 'ghcr.io/shawsec/cli:0.5.1'
  String out = sbomFile ?: 'bom.cdx.json'

  // Values go through the environment, not string interpolation, so they are never parsed by the shell.
  def script = '''
    set -eu
    if [ -n "$SHAWSEC_SCAN_IMAGE" ]; then
      shawsec sbom --image "$SHAWSEC_SCAN_IMAGE" ${SHAWSEC_DOCKERFILE:+--dockerfile "$SHAWSEC_DOCKERFILE"} -o "$SHAWSEC_OUT"
    elif [ -n "$SHAWSEC_DOCKERFILE" ]; then shawsec sbom --dockerfile "$SHAWSEC_DOCKERFILE" -o "$SHAWSEC_OUT"
    elif [ -z "$SHAWSEC_SBOM_FILE" ]; then shawsec sbom "$SHAWSEC_PATH" -o "$SHAWSEC_OUT"; fi
    # it comes from SHAWSEC_ASSET (or the deprecated SHAWSEC_PROJECT / SHAWSEC_PRODUCT, mapped by ShawSec)
    shawsec push --version "$SHAWSEC_RELEASE" --branch-scan ${SHAWSEC_KIND:+--kind "$SHAWSEC_KIND"} ${SHAWSEC_NAME:+--name "$SHAWSEC_NAME"} --file "$SHAWSEC_OUT"
  '''
  withEnv(["SHAWSEC_ASSET=${asset}", "SHAWSEC_PRODUCT=${product}", "SHAWSEC_PROJECT=${project}", "SHAWSEC_NAME=${name}", "SHAWSEC_RELEASE=${version}", "SHAWSEC_KIND=${kind}",
           "SHAWSEC_PATH=${path}", "SHAWSEC_SBOM_FILE=${sbomFile}", "SHAWSEC_SCAN_IMAGE=${scanImage}", "SHAWSEC_DOCKERFILE=${dockerfile}", "SHAWSEC_OUT=${out}",
           "SHAWSEC_API_URL=${apiUrl}"]) {
    withCredentials([string(credentialsId: credentialsId, variable: 'SHAWSEC_TOKEN')]) {
      if (args.useDocker == true) {
        docker.image(image).inside('--entrypoint=') { sh script }
      } else {
        def installer = libraryResource('shawsec/install.sh')
        writeFile file: '.shawsec-install.sh', text: installer
        sh '''
          set -eu
          dir=$(SHAWSEC_INSTALL_DIR="$WORKSPACE/.shawsec/bin" sh .shawsec-install.sh --with-syft | tail -n 1)
          export PATH="$dir:$PATH"
        ''' + script
      }
    }
  }
  if (version) archiveArtifacts artifacts: out, fingerprint: true  // keep each release's SBOM as evidence
}

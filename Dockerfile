# CI image: the shawsec CLI plus syft for SBOM generation.
# Published as ghcr.io/shawsec/cli:<version>; used by the GitLab, Bitbucket, CircleCI and Jenkins templates.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY . .
ARG VERSION=dev
RUN CGO_ENABLED=0 go build -trimpath -ldflags "-s -w -X main.version=${VERSION}" -o /shawsec ./cmd/shawsec

FROM alpine:3.22
ARG SYFT_VERSION=1.57.2
ARG TARGETARCH
# syft at a fixed version, verified against its published checksums (no piped install script).
RUN apk add --no-cache ca-certificates curl git openssh-client \
 && arch="${TARGETARCH:-$(uname -m | sed 's/x86_64/amd64/;s/aarch64/arm64/')}" \
 && f="syft_${SYFT_VERSION}_linux_${arch}.tar.gz" \
 && base="https://github.com/anchore/syft/releases/download/v${SYFT_VERSION}" \
 && cd /tmp && curl -fsSLO "$base/$f" && curl -fsSL "$base/syft_${SYFT_VERSION}_checksums.txt" -o sums.txt \
 && grep " $f\$" sums.txt | sha256sum -c - \
 && tar -xzf "$f" -C /usr/local/bin syft && rm -f /tmp/*
LABEL org.opencontainers.image.source="https://github.com/shawsec/shawsec-cli" \
      org.opencontainers.image.description="ShawSec CLI with syft, for CI pipelines"
COPY --from=build /shawsec /usr/local/bin/shawsec
ENTRYPOINT ["shawsec"]

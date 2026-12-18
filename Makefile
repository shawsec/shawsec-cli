VERSION ?= $(shell git describe --tags --always 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)
TARGETS := linux/amd64 linux/arm64 darwin/arm64 darwin/amd64 windows/amd64

build:            ## build for this machine into bin/
	go build -trimpath -ldflags "$(LDFLAGS)" -o bin/shawsec ./cmd/shawsec

test:
	go vet ./... && go test ./...

release:          ## cross-compile for CI runners and developer machines into dist/
	@for t in $(TARGETS); do \
	  os=$${t%/*}; arch=$${t#*/}; ext=""; [ "$$os" = windows ] && ext=.exe; \
	  echo "building $$os/$$arch"; \
	  CGO_ENABLED=0 GOOS=$$os GOARCH=$$arch go build -trimpath -ldflags "$(LDFLAGS)" -o dist/shawsec-$$os-$$arch$$ext ./cmd/shawsec; \
	done
	cd ./dist && shasum -a 256 shawsec-* > checksums.txt   # ci/install.sh verifies against this

IMAGE ?= ghcr.io/shawsec/cli

image:            ## CI image (shawsec + syft) for GitLab, Bitbucket, CircleCI and Jenkins
	docker build --build-arg VERSION=$(VERSION) -t $(IMAGE):$(VERSION:v%=%) .

jenkins-library:  ## assemble the Jenkins shared library (vars/ + resources/) into dist/jenkins-library
	rm -rf dist/jenkins-library && mkdir -p dist/jenkins-library/resources/shawsec
	cp -R ci/jenkins/vars dist/jenkins-library/
	cp ci/install.sh dist/jenkins-library/resources/shawsec/install.sh

.PHONY: build test release image jenkins-library

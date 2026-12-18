# Jenkins shared library

Jenkins loads shared libraries from the repository root (`vars/`, `resources/`), so this folder is
published as its own small repository, `shawsec/jenkins-library`, by `make jenkins-library`
(it copies `ci/install.sh` into `resources/shawsec/install.sh`). Usage is in `vars/shawsec.groovy`.

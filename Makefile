CARGO ?= $(HOME)/.cargo/bin/cargo
LIFECYCLE_IMAGE ?= servctl-lifecycle-test:local
LIFECYCLE_EVIDENCE ?= $(CURDIR)/target/lifecycle-evidence
INSTALLER_IMAGE ?= servctl-installer-test:local
INSTALLER_EVIDENCE ?= $(CURDIR)/target/installer-evidence
PACKAGE_DEB ?= $(wildcard $(CURDIR)/target/packaging/artifacts/servctl_*_amd64.deb)

.PHONY: check package package-test lifecycle-test installer-test vm-test vm-validate

check:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings
	$(CARGO) test --workspace --locked
	$(CARGO) build --workspace --release --locked
	python3 -m unittest discover -s tests/vm -p 'test_*.py'
	python3 -m unittest discover -s tests/packaging -p 'test_*.py'

package:
	CARGO="$(CARGO)" python3 packaging/build_dev_package.py

package-test:
	python3 -m unittest discover -s tests/packaging -p 'test_*.py'

lifecycle-test:
	@test "$(words $(PACKAGE_DEB))" -eq 1 && test -f "$(PACKAGE_DEB)" || { echo "build exactly one amd64 Debian package first; see packaging/README.md" >&2; exit 2; }
	docker build --tag "$(LIFECYCLE_IMAGE)" --file packaging/Dockerfile.lifecycle packaging
	mkdir -p "$(LIFECYCLE_EVIDENCE)"
	docker run --rm --network none \
		-v "$(CURDIR)/packaging/lifecycle_test.py:/lifecycle_test.py:ro" \
		-v "$(CURDIR)/target/packaging/artifacts:/artifacts:ro" \
		-v "$(LIFECYCLE_EVIDENCE):/out" \
		-e SERVCTL_ALLOW_CONTAINER_LIFECYCLE=1 \
		"$(LIFECYCLE_IMAGE)" python3 /lifecycle_test.py --artifacts /artifacts --output /out
	docker run --rm --network none -v "$(LIFECYCLE_EVIDENCE):/evidence" \
		"$(LIFECYCLE_IMAGE)" chown -R "$$(id -u):$$(id -g)" /evidence

installer-test:
	@test "$(words $(PACKAGE_DEB))" -eq 1 && test -f "$(PACKAGE_DEB)" || { echo "build exactly one amd64 Debian package first; see packaging/README.md" >&2; exit 2; }
	docker build --tag "$(INSTALLER_IMAGE)" --file packaging/Dockerfile.lifecycle packaging
	mkdir -p "$(INSTALLER_EVIDENCE)"
	docker run --rm --network none \
		-v "$(CURDIR)/packaging/installer_test.py:/installer_test.py:ro" \
		-v "$(CURDIR)/packaging/install.sh:/install.sh:ro" \
		-v "$(CURDIR)/target/packaging/artifacts:/artifacts:ro" \
		-v "$(INSTALLER_EVIDENCE):/out" \
		"$(INSTALLER_IMAGE)" python3 /installer_test.py --artifacts /artifacts --installer /install.sh --output /out
	docker run --rm --network none -v "$(INSTALLER_EVIDENCE):/evidence" \
		"$(INSTALLER_IMAGE)" chown -R "$$(id -u):$$(id -g)" /evidence

vm-test:
	python3 -m unittest discover -s tests/vm -p 'test_*.py'

vm-validate:
	@test -n "$(MANIFEST)" || { echo "usage: make vm-validate MANIFEST=path/to/manifest.json" >&2; exit 2; }
	python3 tests/vm/vm_manifest.py "$(MANIFEST)"

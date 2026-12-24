CARGO ?= $(HOME)/.cargo/bin/cargo
LIFECYCLE_IMAGE ?= servctl-lifecycle-test:local
LIFECYCLE_EVIDENCE ?= $(CURDIR)/target/lifecycle-evidence

.PHONY: check package package-test lifecycle-test vm-test vm-validate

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
	@test -f target/packaging/artifacts/servctl_0.1.0_amd64.deb || { echo "build the Debian package first; see packaging/README.md" >&2; exit 2; }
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

vm-test:
	python3 -m unittest discover -s tests/vm -p 'test_*.py'

vm-validate:
	@test -n "$(MANIFEST)" || { echo "usage: make vm-validate MANIFEST=path/to/manifest.json" >&2; exit 2; }
	python3 tests/vm/vm_manifest.py "$(MANIFEST)"

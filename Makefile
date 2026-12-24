CARGO ?= $(HOME)/.cargo/bin/cargo

.PHONY: check vm-test vm-validate

check:
	$(CARGO) fmt --all -- --check
	$(CARGO) clippy --workspace --all-targets --locked -- -D warnings
	$(CARGO) test --workspace --locked
	$(CARGO) build --workspace --release --locked
	python3 -m unittest discover -s tests/vm -p 'test_*.py'

vm-test:
	python3 -m unittest discover -s tests/vm -p 'test_*.py'

vm-validate:
	@test -n "$(MANIFEST)" || { echo "usage: make vm-validate MANIFEST=path/to/manifest.json" >&2; exit 2; }
	python3 tests/vm/vm_manifest.py "$(MANIFEST)"

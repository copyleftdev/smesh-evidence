PYTHON ?= python3
export CARGO_TARGET_DIR := $(CURDIR)/engine/target

.PHONY: check
check:
	$(PYTHON) tools/check.py
	$(PYTHON) tools/gym_check.py
	cargo fmt --manifest-path engine/Cargo.toml --check
	cargo clippy --locked --quiet --manifest-path engine/Cargo.toml --all-targets -- -D warnings
	cargo test --locked --quiet --manifest-path engine/Cargo.toml
	$(PYTHON) tools/budget_check.py
	$(PYTHON) tools/m0_fixture.py
	$(PYTHON) tools/engine_gym.py
	$(PYTHON) tools/router_check.py
	$(PYTHON) -m unittest discover -s tools -p 'test_*.py'

PYTHON ?= python3
export CARGO_TARGET_DIR := $(CURDIR)/engine/target

.PHONY: check compare-tuning

# Development only. The holdout is run once per preregistration, by hand.
compare-tuning:
	$(PYTHON) tools/route_compare.py --split tuning --worlds 40

check:
	$(PYTHON) tools/check.py
	$(PYTHON) tools/gym_check.py
	cargo fmt --manifest-path engine/Cargo.toml --check
	cargo clippy --locked --quiet --manifest-path engine/Cargo.toml --all-targets -- -D warnings
	cargo test --locked --quiet --manifest-path engine/Cargo.toml
	$(PYTHON) tools/budget_check.py
	$(PYTHON) tools/m0_fixture.py
	$(PYTHON) tools/engine_gym.py
	$(PYTHON) tools/engine_gym.py --order scent
	$(PYTHON) tools/router_check.py
	$(PYTHON) tools/envelope_check.py
	$(PYTHON) tools/mesh_check.py
	$(PYTHON) tools/live_check.py
	$(PYTHON) tools/pacing_check.py
	$(PYTHON) tools/fault_check.py
	$(PYTHON) tools/archive_check.py
	$(PYTHON) tools/resume_check.py
	$(PYTHON) tools/lease_check.py
	$(PYTHON) tools/specialist_check.py
	$(PYTHON) tools/mesh_resume_check.py
	$(PYTHON) -m unittest discover -s tools -p 'test_*.py'

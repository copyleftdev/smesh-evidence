PYTHON ?= python3

.PHONY: check
check:
	$(PYTHON) tools/check.py
	$(PYTHON) -m unittest discover -s tools -p 'test_*.py'

# make install   create .venv and install smg into it
# make ui        add the graph viewer plug-in to .venv
# make test      run the unit tests
PYTHON ?= python3
VENV   ?= .venv

install:
	$(PYTHON) -m venv $(VENV)
	$(VENV)/bin/pip install --quiet --upgrade pip
	$(VENV)/bin/pip install --quiet -e .
	@echo
	@echo "Installed. Add it to your PATH for this shell:"
	@echo "  export PATH=$(CURDIR)/$(VENV)/bin:\$$PATH"
	@echo "Then configure this site with: smg init --help"

ui:
	$(VENV)/bin/pip install --quiet --upgrade "git+https://github.com/teddynyambe/sbom-meta-governance-ui.git"
	@echo "Graph viewer installed. Restart the daemon, then: smg ui"

test:
	$(VENV)/bin/pip install --quiet -e ".[test]"
	$(VENV)/bin/pytest -q

.PHONY: install ui test

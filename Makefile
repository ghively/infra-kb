PYTHON ?= python3

.PHONY: demo test check clean

demo:   ## build the store and answer the example question
	$(PYTHON) -m infra_kb demo

test:   ## run the test suite
	$(PYTHON) -m unittest discover -s tests -t . -v

check:  ## list every conflict and stale value
	$(PYTHON) -m infra_kb check

clean:
	rm -rf .kb

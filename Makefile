.PHONY: test benchmark demo-audit mcp-check clean

PYTHONPATH := src

test:
	PYTHONPATH=$(PYTHONPATH) python3 -m unittest discover -s tests -v

benchmark:
	PYTHONPATH=$(PYTHONPATH) python3 benchmarks/run_latency_benchmark.py

demo-audit:
	PYTHONPATH=$(PYTHONPATH) python3 -m codebase_auditor.cli audit \
		--repo examples/vulnerable_service \
		--query "Audit authentication, order lookup SQL, and file download handlers for critical vulnerabilities"

mcp-check:
	PYTHONPATH=$(PYTHONPATH) python3 -m codebase_auditor.cli mcp-selfcheck \
		--repo examples/vulnerable_service

clean:
	find . -type d -name "__pycache__" -exec rm -rf {} +

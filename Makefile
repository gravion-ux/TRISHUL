.PHONY: test lint

test:
	python -m pytest -q

lint:
	python -m ruff check .

coverage:
	python -m pytest -q --cov-report=term-missing

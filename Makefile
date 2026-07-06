.PHONY: format lint type test check

format:
	ruff format .

lint:
	ruff check .

type:
	mypy src

test:
	pytest

check: lint type test

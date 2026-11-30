# Tareas de desarrollo de WIRON.
# En el host Windows no hay Python: usa los targets `docker-*` que ejecutan todo
# dentro de la imagen Kali.

IMAGE ?= wiron:dev

.PHONY: help install test lint type cov run docker-build docker-test docker-smoke docker-shell

help:
	@echo "Targets:"
	@echo "  install       pip install -e .[dev] (en host con Python)"
	@echo "  test          pytest"
	@echo "  lint          ruff check"
	@echo "  type          mypy"
	@echo "  cov           pytest con cobertura"
	@echo "  docker-build  construir imagen de desarrollo Kali"
	@echo "  docker-test   ejecutar la suite de tests en Docker"
	@echo "  docker-smoke  smoke-test de la CLI en Docker"
	@echo "  docker-shell  shell interactiva en el contenedor"

install:
	pip install -e ".[dev]"

test:
	pytest -q

lint:
	ruff check .

type:
	mypy wiron

cov:
	pytest --cov=wiron --cov-report=term-missing

docker-build:
	docker build -t $(IMAGE) .

docker-test: docker-build
	docker run --rm $(IMAGE) pytest -q

docker-smoke: docker-build
	docker run --rm $(IMAGE) sh -c "wiron --no-banner --version && wiron --no-banner tools && wiron --no-banner interfaces"

docker-shell: docker-build
	docker run --rm -it $(IMAGE) bash

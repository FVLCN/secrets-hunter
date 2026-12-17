ARG PYTHON_VERSION=3.13

FROM python:${PYTHON_VERSION}-slim AS builder
WORKDIR /build

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN python -m pip install --upgrade pip build

COPY pyproject.toml README.md LICENSE /build/

COPY src/ /build/src/

RUN python -m build --wheel

FROM python:${PYTHON_VERSION}-slim AS runtime

ENV PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PIP_NO_CACHE_DIR=1 \
    PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

RUN apt-get update \
 && apt-get install -y --no-install-recommends git \
 && rm -rf /var/lib/apt/lists/*

RUN useradd -m -u 10001 appuser \
 && mkdir -p /work \
 && chown -R appuser:appuser /work

RUN --mount=type=bind,from=builder,source=/build/dist,target=/wheels \
    python -m pip install --no-index /wheels/*.whl

USER appuser
WORKDIR /work

ENTRYPOINT ["secrets-hunter"]
CMD ["--help"]
